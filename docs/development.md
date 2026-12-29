# Development and validation

Use Python 3.12 or newer on POSIX. Initialize the pinned submodule before
running the checkout controls:

```sh
git submodule update --init
python3 -B tests/run.py
```

The test runner authenticates its test inventory and reports missing or failed
coverage. The round-trip control creates temporary certificates and a loopback
listener. It does not require an external service. Individual tests and their
platform prerequisites are in [tests](../tests).

For the shared quality gate, use an isolated environment with the versions in
`verified_tooling/requirements-quality.txt` and Node 26.15.1:

```sh
python3 -B -m verified_tooling.quality --gitlink verified_tooling
```

Review code, configuration and pinned dependencies before building or installing
wheels. A local test or reviewed commit does not prove that either host has
installed that commit or that an authenticated connection is working. Follow the
[installation guide](setup.md) for deployment and retain the journals when
stopping or upgrading a service.
