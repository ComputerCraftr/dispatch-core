# SPDX-License-Identifier: BSD-3-Clause
"""Bounded mTLS intake of allowlisted, HMAC-authenticated queue receipts.

Only caller-supplied commit handlers can be addressed. TLS keys and
peer certificate pins are provisioned by the caller; this module installs no
listener or service by itself. ACKs authenticate the exact delivered packet.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
import struct
import threading
from collections.abc import Callable

MAX_PACKET = 1_048_576
MAX_FRAMED_REPLY = 67_000


class Reply(bytes):
    """Length-framed discovery response with a request-bound authenticator."""


Handler = Callable[[bytes], bytes]


def _read(connection: ssl.SSLSocket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise ValueError("truncated receipt")
        chunks.extend(chunk)
    return bytes(chunks)


def serve_one(
    connection: ssl.SSLSocket,
    peers: dict[str, tuple[Handler, ...]],
    *,
    wake: threading.Event | None = None,
) -> bytes:
    """Read one frame and deliver only an exact preconfigured peer/ticket."""
    options, packet = _request(connection, peers)
    return _deliver(connection, options, packet, wake)


def _request(
    connection: ssl.SSLSocket, peers: dict[str, tuple[Handler, ...]]
) -> tuple[tuple[Handler, ...], bytes]:
    cert = connection.getpeercert(binary_form=True)
    if not cert:
        raise ValueError("peer certificate missing")
    options = peers.get(hashlib.sha256(cert).hexdigest())
    if not options or len(options) > 128:
        raise ValueError("peer is not allowlisted")
    size = struct.unpack("!I", _read(connection, 4))[0]
    if not 0 < size <= MAX_PACKET:
        raise ValueError("invalid frame length")
    packet = _read(connection, size)
    return options, packet


def _deliver(
    connection: ssl.SSLSocket,
    options: tuple[Handler, ...],
    packet: bytes,
    wake: threading.Event | None,
) -> bytes:
    for option in options:
        try:
            ack = option(packet)
            if isinstance(ack, Reply) and 32 <= len(ack) <= MAX_FRAMED_REPLY:
                ack = struct.pack("!I", len(ack)) + ack
            elif type(ack) is not bytes or len(ack) != 32:
                raise ValueError("invalid acknowledgement")
        except (ValueError, TypeError, KeyError):
            continue
        if wake is not None:
            wake.set()
        connection.sendall(ack)
        return ack
    raise ValueError("receipt did not match an allowed attempt")


class Intake:
    """Explicitly started, bounded service with cooperative stop and wake event."""

    def __init__(
        self,
        context: ssl.SSLContext,
        listener: socket.socket,
        peers: dict[str, tuple[Handler, ...]],
        *,
        isolated_prefix: bytes | None = None,
    ) -> None:
        if context.verify_mode != ssl.CERT_REQUIRED or not peers:
            raise ValueError("mutual TLS and peer allowlist required")
        if any(not options or len(options) > 128 for options in peers.values()):
            raise ValueError("invalid intake handler count")
        if isolated_prefix == b"":
            raise ValueError("empty isolated frame prefix")
        self.isolated_prefix = isolated_prefix
        self.verifier: threading.Thread | None = None
        self.context, self.listener, self.peers = (
            context,
            listener,
            peers,
        )
        self.stop_event = threading.Event()
        self.wake = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        if self.thread is not None:
            raise RuntimeError("intake already started")
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(
            target=self._run, name="receipt-intake", daemon=False
        )
        self.thread.start()

    def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                raw, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                raw.settimeout(2)
                connection = self.context.wrap_socket(raw, server_side=True)
                self._dispatch(connection)
            except (OSError, ValueError, ssl.SSLError):
                raw.close()

    def _dispatch(self, connection: ssl.SSLSocket) -> None:
        handed_off = False
        try:
            options, packet = _request(connection, self.peers)
            if self.isolated_prefix is None or not packet.startswith(
                self.isolated_prefix
            ):
                _deliver(connection, options, packet, self.wake)
                return
            if self.verifier is not None and self.verifier.is_alive():
                raise ValueError("review already in progress")
            self.verifier = threading.Thread(
                target=self._verify,
                args=(connection, options, packet),
                name="source-review",
                daemon=False,
            )
            self.verifier.start()
            handed_off = True
        finally:
            if not handed_off:
                connection.close()

    def _verify(
        self, connection: ssl.SSLSocket, options: tuple[Handler, ...], packet: bytes
    ) -> None:
        with connection:
            try:
                _deliver(connection, options, packet, self.wake)
            except (OSError, ValueError):
                return

    def stop(self) -> None:
        self.stop_event.set()
        self.listener.close()
        if self.thread is not None:
            self.thread.join(timeout=4)
            if self.thread.is_alive():
                raise RuntimeError("intake did not stop")
        if self.verifier is not None:
            self.verifier.join(timeout=4)
            if self.verifier.is_alive():
                raise RuntimeError("review verification still in progress")


def transmit(
    address: tuple[str, int],
    context: ssl.SSLContext,
    server_name: str,
    server_pin: str,
    packet: bytes,
    *,
    timeout: float = 5,
    framed: bool = False,
) -> bytes:
    """Send an existing spool packet to a pinned server; caller verifies ACK."""
    if context.verify_mode != ssl.CERT_REQUIRED or not 0 < len(packet) <= MAX_PACKET:
        raise ValueError("verified TLS and bounded packet required")
    if not 0 < timeout <= 30:
        raise ValueError("invalid transport timeout")
    with (
        socket.create_connection(address, timeout=timeout) as raw,
        context.wrap_socket(raw, server_hostname=server_name) as connection,
    ):
        cert = connection.getpeercert(binary_form=True)
        if not cert or hashlib.sha256(cert).hexdigest() != server_pin:
            raise ValueError("server certificate pin mismatch")
        connection.sendall(struct.pack("!I", len(packet)) + packet)
        if framed:
            size = struct.unpack("!I", _read(connection, 4))[0]
            if not 32 <= size <= MAX_FRAMED_REPLY:
                raise ValueError("invalid reply")
            return _read(connection, size)
        return _read(connection, 32)
