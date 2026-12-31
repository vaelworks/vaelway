# Multi-stage non-root Debian (trixie-slim) image for Vaelway (Blood).
# Build from the repo root:
#   docker build -f examples/Dockerfile -t vaelway:0.0.0-alpha.1-debian .
#
# For the smaller Alpine (musl) image, use examples/Dockerfile.alpine instead.
#
# Privileged ports are bound by file capability cap_net_bind_service on the
# binary. Do not set no-new-privileges if you rely on that file capability.

FROM debian:trixie-slim AS builder
ARG BUILDARCH=amd64
ARG BLOOD_VERSION=0.0.28
ARG BLOOD_SHA256_AMD64=6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b
ARG BLOOD_SHA256_ARM64=657610f36a2c0b04148a651f2f1308f58ef304e11f2991a4b7e0ad2207db1bce
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates clang curl git tar; \
    rm -rf /var/lib/apt/lists/*; \
    case "${BUILDARCH}" in \
        amd64) BLOOD_ARCH="x86_64"; BLOOD_SHA256="${BLOOD_SHA256_AMD64}" ;; \
        arm64) BLOOD_ARCH="arm64"; BLOOD_SHA256="${BLOOD_SHA256_ARM64}" ;; \
        *) echo "Unsupported BUILDARCH: ${BUILDARCH}" >&2; exit 1 ;; \
    esac; \
    archive="blood-${BLOOD_VERSION}-linux-${BLOOD_ARCH}.tar.gz"; \
    curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error --retry 3 --retry-delay 2 \
        "https://github.com/anomalyco/blood/releases/download/v${BLOOD_VERSION}/${archive}" \
        -o "/tmp/${archive}"; \
    echo "${BLOOD_SHA256}  /tmp/${archive}" | sha256sum --check --strict; \
    mkdir -p /opt/blood; \
    tar -xzf "/tmp/${archive}" -C /opt/blood; \
    rm -f "/tmp/${archive}"
ENV PATH="/opt/blood:${PATH}"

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
