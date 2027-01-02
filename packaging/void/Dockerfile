# The architecture-specific manifest is published by Void Linux at GHCR.
FROM --platform=linux/amd64 ghcr.io/void-linux/void-glibc@sha256:f13b1db4f2ed8ea5413a67faf3bb1796abe5e6bcc084550e2150966124ff393e

# XBPS authenticates repository metadata and packages with its trusted keys.
# This layer uses the current signed Void repositories, not a pinned snapshot.
RUN xbps-install -Sy python3 python3-pip python3-setuptools python3-wheel \
      runit git coreutils shadow ca-certificates \
    && python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' \
    && python3 -m venv --without-pip /tmp/venv-check \
    && groupadd -g 45124 mira-ci \
    && useradd -u 45123 -g 45124 -m -d /home/mira-ci -s /bin/sh mira-ci \
    && mkdir -p /opt/wheels

# The caller supplies a source-only build context with the exact reviewed VT
# checkout at verified_tooling/; neither Git metadata nor credentials belong in it.
COPY . /opt/source/
RUN test ! -e /opt/source/.git && test ! -e /opt/source/verified_tooling/.git

# Disable networking as well as package index access for wheel construction.
RUN --network=none PIP_CONFIG_FILE=/dev/null PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 \
    python3 -m pip wheel --no-build-isolation --no-deps --no-cache-dir \
    --wheel-dir /opt/wheels /opt/source/verified_tooling /opt/source \
    && cd /opt/wheels && set -- ./*.whl && test "$#" -eq 2 \
    && LC_ALL=C sha256sum *.whl > SHA256SUMS

ENV HOME=/home/mira-ci
USER 45123:45124
WORKDIR /home/mira-ci
ENTRYPOINT ["python3", "-IB", "/opt/source/tests/void_install.py"]
