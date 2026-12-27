# Multi-stage non-root Debian (trixie-slim) image for Vaelway (Blood).
# Build from the repo root:
#   docker build -f examples/Dockerfile -t vaelway:0.0.0-alpha.1-debian .
#
# For the smaller Alpine (musl) image, use examples/Dockerfile.alpine instead.
#
# Privileged ports are bound by file capability cap_net_bind_service on the
# binary. Do not set no-new-privileges if you rely on that file capability.

FROM debian:trixie-slim AS builder
ARG BLOOD_VERSION=0.0.19
ARG BLOOD_INSTALLER_REF=3c889b769cdcdf0b42da387940485d4677b5fd9b
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates clang curl git tar xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error \
       "https://raw.githubusercontent.com/neotales/blood-lang/${BLOOD_INSTALLER_REF}/install.sh" \
       -o /tmp/install-blood.sh \
    && BLOOD_VERSION="${BLOOD_VERSION}" BLOOD_INSTALL_DIR=/usr/local/bin BLOOD_TOOLCHAIN_DIR=/opt/blood-toolchains \
       bash /tmp/install-blood.sh \
    && rm -f /tmp/install-blood.sh

WORKDIR /src
COPY workspace.blood package.lock ./
COPY pkgs ./pkgs
RUN blood pkg fetch \
    && mkdir -p /out && BLOOD_CPU=generic blood build vaelway.cli.main -o /out/vaelway

FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 65532 vaelway \
    && useradd --system --uid 65532 --gid 65532 --home-dir /var/lib/vaelway --shell /usr/sbin/nologin vaelway \
    && mkdir -p /var/lib/vaelway /etc/vaelway \
    && chown -R vaelway:vaelway /var/lib/vaelway

COPY --from=builder /out/vaelway /usr/local/bin/vaelway
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/vaelway

USER 65532:65532
WORKDIR /var/lib/vaelway
EXPOSE 80 443 5432 3306 6379 9090

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["vaelway", "healthcheck"]

ENTRYPOINT ["vaelway"]
CMD ["serve", "--config", "/etc/vaelway/vaelway.ucl"]
