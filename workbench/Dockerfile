# PQC Workbench image. Build from the repository root:
#   docker build -f workbench/Dockerfile -t pqc-workbench .
ARG BASE_IMAGE=debian:trixie-slim
FROM ${BASE_IMAGE}

ARG S6_OVERLAY_VERSION=3.2.3.2
ARG S6_ARCH=x86_64
# SHA-256 of the s6-overlay ${S6_OVERLAY_VERSION} release files (from the .sha256 files published with the release).
# The build stops if a download doesn't match. Update these together with S6_OVERLAY_VERSION.
ARG S6_SHA256_NOARCH=5379750ed30a84bbd2e2dd74847ba6b5bd29cd0b2e3ea2ec58049b57eb2eda12
ARG S6_SHA256_X86_64=e6befcc96a437a3831386ecfc51808c5d3e939dc5fe3c02ae9284599e8aa2408
ARG S6_SHA256_AARCH64=b17f17a82e7a515c682a91edaf2ffdabb73f891981b6c1fd712115693a2f8b4c
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx fcgiwrap python3 openssl ca-certificates tzdata xz-utils \
 && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/default

ADD https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}/s6-overlay-noarch.tar.xz /tmp/
ADD https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}/s6-overlay-${S6_ARCH}.tar.xz /tmp/
RUN set -e; \
    case "${S6_ARCH}" in \
      x86_64) arch_sum="${S6_SHA256_X86_64}" ;; \
      aarch64) arch_sum="${S6_SHA256_AARCH64}" ;; \
      *) echo "No pinned checksum for S6_ARCH=${S6_ARCH}; add one above." >&2; exit 1 ;; \
    esac; \
    printf '%s  %s\n' "${S6_SHA256_NOARCH}" /tmp/s6-overlay-noarch.tar.xz "${arch_sum}" "/tmp/s6-overlay-${S6_ARCH}.tar.xz" \
      | sha256sum -c -; \
    tar -C / -Jxpf /tmp/s6-overlay-noarch.tar.xz; \
    tar -C / -Jxpf "/tmp/s6-overlay-${S6_ARCH}.tar.xz"; \
    rm /tmp/s6-overlay-*.tar.xz

RUN groupadd --system pqc \
 && useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --gid pqc pqcscan \
 && usermod -aG pqc www-data

# the CLI toolkit, unchanged
COPY ssh/ /opt/pqc/ssh/
COPY tls/ /opt/pqc/tls/
COPY ipsec/ /opt/pqc/ipsec/
COPY pqc_report.py /opt/pqc/
# the workbench
COPY workbench/pqcwb/ /opt/pqc-workbench/pqcwb/
COPY workbench/api/ /opt/pqc-workbench/api/
COPY workbench/runner/ /opt/pqc-workbench/runner/
COPY workbench/ui/ /opt/pqc-workbench/ui/
COPY workbench/migrations/ /opt/pqc-workbench/migrations/
COPY workbench/rootfs/ /

# Normalise permissions: the build context may have restrictive modes (e.g. 0600), but nginx, the API
# (www-data) and the scheduler (pqcscan) must be able to read the code.
RUN rm -rf /opt/pqc/*/examples /opt/pqc/*/__pycache__ \
 && chmod -R u=rwX,go=rX /opt/pqc /opt/pqc-workbench /etc/nginx /etc/s6-overlay \
 && chmod 755 /opt/pqc-workbench/api/api.py /opt/pqc-workbench/api/mcp.py /opt/pqc-workbench/runner/*.py /opt/pqc-workbench/runner/start.sh \
          /etc/s6-overlay/s6-rc.d/*/run \
 && python3 -m compileall -q /opt/pqc /opt/pqc-workbench

ENV PQC_DATA=/data \
    PQC_HOME=/opt/pqc-workbench \
    PQC_TOOLS=/opt/pqc \
    PQC_HTTPS_PORT=443 \
    S6_BEHAVIOUR_IF_STAGE2_FAILS=2 \
    S6_CMD_WAIT_FOR_SERVICES_MAXTIME=0 \
    S6_KEEP_ENV=1

VOLUME /data
EXPOSE 443 2222 8443
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s \
  CMD python3 -c "import os,ssl,urllib.request as u; c=ssl._create_unverified_context(); u.urlopen('https://127.0.0.1:%s/api/setup/status' % os.environ.get('PQC_HTTPS_PORT','443'), context=c, timeout=5)"
ENTRYPOINT ["/init"]
