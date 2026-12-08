# CrowdSec image used for LAPI, AppSec and (optional) agent pods.
# The upstream (non-slim) image already ships a Hub snapshot, so the collections below are
# installed by the entrypoint from local content, without reaching the Hub at startup.
# The pinned image tag therefore pins the OWASP CRS version as well.
ARG CROWDSEC_VERSION=v1.8.2
FROM crowdsecurity/crowdsec:${CROWDSEC_VERSION}

LABEL org.opencontainers.image.title="crowdsec-waf-crowdsec" \
      org.opencontainers.image.description="CrowdSec with OWASP CRS (in-band), virtual patching and Traefik/HTTP scenarios preselected"

# Agent (behavioral detection from proxy access logs): Traefik log parser, base HTTP scenarios and
# HTTP CVE scenarios. Installed at build time because several scenarios need data files that cscli
# downloads on install; this keeps agent pods from reaching the Hub at runtime (standalone mode).
# The image keeps its config and data under /staging, which the entrypoint copies or links into
# /etc/crowdsec and /var/lib/crowdsec/data on start. Install through temporary symlinks so the
# installed items point at their runtime paths.
ARG AGENT_COLLECTIONS="crowdsecurity/traefik"
RUN set -eux; \
    had_etc=0; had_data=0; \
    if [ -e /etc/crowdsec ]; then rmdir /etc/crowdsec; had_etc=1; fi; \
    if [ -e /var/lib/crowdsec/data ]; then rmdir /var/lib/crowdsec/data; had_data=1; fi; \
    mkdir -p /var/lib/crowdsec; \
    ln -s /staging/etc/crowdsec /etc/crowdsec; \
    ln -s /staging/var/lib/crowdsec/data /var/lib/crowdsec/data; \
    cscli collections install ${AGENT_COLLECTIONS}; \
    cscli collections list; \
    rm /etc/crowdsec /var/lib/crowdsec/data; \
    if [ "$had_etc" = 1 ]; then mkdir /etc/crowdsec; fi; \
    if [ "$had_data" = 1 ]; then mkdir /var/lib/crowdsec/data; fi

# Blocking-capable CRS (crs-inband) and virtual patching. Whether requests are actually blocked
# is decided by the chart (waf.mode), not by the rule set.
ENV COLLECTIONS="crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-crs-inband"
