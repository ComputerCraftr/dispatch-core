# SPDX-License-Identifier: BSD-3-Clause
"""Process-scoped OpenSSL policy for the installed mailbox endpoints."""

import os
import ssl
import stat
from pathlib import Path

PROFILE = b"""config_diagnostics = 1
openssl_conf = dispatch_init
[dispatch_init]
ssl_conf = dispatch_tls
[dispatch_tls]
system_default = dispatch_defaults
[dispatch_defaults]
Groups = X25519MLKEM768
MinProtocol = TLSv1.3
MaxProtocol = TLSv1.3
"""


def required(config: dict[str, object]) -> bool:
    if "required_tls_group" not in config:
        return False
    if config["required_tls_group"] != "X25519MLKEM768":
        raise ValueError("unsupported TLS group policy")
    return True


def verify(config: dict[str, object], context: ssl.SSLContext, *, server: bool) -> None:
    """Reject missing startup configuration and ignored SSL_CONF settings.

    Use the real context against an in-memory classical-only opposite peer.
    Stop at group negotiation, before certificate exchange or application I/O.
    """
    if not required(config):
        return
    path = Path(os.environ.get("OPENSSL_CONF", ""))
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or not ssl.OPENSSL_VERSION.startswith("OpenSSL ")
        or ssl.OPENSSL_VERSION_INFO < (3, 5)
        or context.minimum_version != ssl.TLSVersion.TLSv1_3
        or context.maximum_version != ssl.TLSVersion.TLSv1_3
        or context.verify_mode != ssl.CERT_REQUIRED
    ):
        raise ValueError("required OpenSSL TLS profile unavailable")
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
        or info.st_size != len(PROFILE)
        or path.read_bytes() != PROFILE
    ):
        raise ValueError("unexpected OpenSSL TLS profile")
    opposite = ssl.SSLContext(
        ssl.PROTOCOL_TLS_CLIENT if server else ssl.PROTOCOL_TLS_SERVER
    )
    opposite.minimum_version = ssl.TLSVersion.TLSv1_3
    opposite.set_ecdh_curve("prime256v1")
    if not server:
        opposite.load_cert_chain(str(config["certificate"]), str(config["key"]))
    client, listener = (opposite, context) if server else (context, opposite)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    probe = client.wrap_bio(incoming, outgoing, server_hostname="localhost")
    accept = listener.wrap_bio(outgoing, incoming, server_side=True)
    try:
        probe.do_handshake()
    except ssl.SSLWantReadError:
        pass
    try:
        accept.do_handshake()
    except ssl.SSLError as error:
        if error.reason == "NO_SUITABLE_KEY_SHARE":
            return
        raise ValueError("inconclusive TLS group check") from error
    raise ValueError("classical TLS peer accepted")
