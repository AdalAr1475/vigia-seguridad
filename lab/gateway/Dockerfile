# VIGÍA gateway: OWASP CRS (ModSecurity v3 + nginx) + nftables. Only path from lab_edge to the targets (D-012).
FROM owasp/modsecurity-crs:4.25.2-nginx-lts@sha256:39d4a4efbba75bcab738048b1a3c4bf6253f9bf69dda5b704c9ef91b16ec7962

USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables \
 && rm -rf /var/lib/apt/lists/*

COPY nftables.conf /etc/vigia/nftables.conf
COPY templates/setup.conf.template /etc/nginx/templates/modsecurity.d/setup.conf.template
COPY templates/default.conf.template /etc/nginx/templates/conf.d/default.conf.template
COPY templates/logging.conf.template /etc/nginx/templates/conf.d/logging.conf.template
COPY vigia_proxy.conf /etc/nginx/vigia_proxy.conf
COPY rules/ /etc/modsecurity.d/vigia/
COPY vigia-entrypoint.sh /usr/local/bin/vigia-entrypoint.sh

RUN chmod 0755 /usr/local/bin/vigia-entrypoint.sh \
 && mkdir -p /var/log/vigia \
 && chown -R nginx:nginx /var/log/vigia /etc/modsecurity.d/vigia \
 # The stock image symlinks these to the container's stdio, which is root-owned because we start as root:
 && rm -f /var/log/nginx/access.log /var/log/nginx/error.log \
 && chown nginx:nginx /var/log/nginx

ENV MODSEC_AUDIT_LOG=/var/log/vigia/modsec_audit.json \
    MODSEC_AUDIT_LOG_FORMAT=JSON \
    MODSEC_AUDIT_ENGINE=RelevantOnly \
    MODSEC_RULE_ENGINE=on \
    ERRORLOG=/var/log/vigia/error.log

# Starts as root only to load nftables, then drops to the unprivileged nginx user (see entrypoint).
ENTRYPOINT ["/usr/local/bin/vigia-entrypoint.sh"]
CMD ["nginx", "-g", "daemon off;"]
