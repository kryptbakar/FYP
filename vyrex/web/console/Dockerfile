# SOC Central analyst console — dependency-free static SPA on nginx.
# No build step, no npm, no CDN: every asset is in this image, so it runs fully
# air-gapped (see docs/DECISIONS.md D-044). nginx also reverse-proxies /api -> FastAPI.
FROM nginx:1.27-alpine

# unprivileged-friendly listen port 8080 (see nginx.conf)
# Installed as a TEMPLATE: the stock nginx entrypoint renders /etc/nginx/templates/*.template
# into conf.d at start, substituting only variables that are set (see nginx.conf /api/).
COPY web/console/nginx.conf /etc/nginx/templates/default.conf.template
ENV API_UPSTREAM=api:8000
# PROXY_SHARED_SECRET defaults to empty at START (05-vyrex-defaults.envsh), not as an image
# ENV: a secret-named ENV invites baking a real value into the image (scan finding DS031).
COPY web/console/05-vyrex-defaults.envsh /docker-entrypoint.d/05-vyrex-defaults.envsh
# Unprivileged: nginx runs as its own user (uid 101). It writes only its rendered config,
# its cache and its pid file, so those are the only paths it owns (read-only root in K3s).
# apk upgrade: take the base's patched packages at build time. The bundle's vulnerability
# gate (FR-AIR-02) found fixable CRITICALs in nginx:1.27-alpine's libssl3/libcrypto3/brotli.
RUN apk upgrade --no-cache \
 && chmod 0755 /docker-entrypoint.d/05-vyrex-defaults.envsh \
 && chown -R nginx:nginx /var/cache/nginx /etc/nginx/conf.d \
 && sed -i -e 's,^pid .*,pid /tmp/nginx.pid;,' -e '/^user /d' /etc/nginx/nginx.conf \
 && rm -f /etc/nginx/conf.d/default.conf.bak
USER nginx

COPY web/console/index.html /usr/share/nginx/html/index.html
COPY web/console/assets/    /usr/share/nginx/html/assets/
# VYREX City, the open house show (docs/OPEN-HOUSE.md)
COPY web/console/city/      /usr/share/nginx/html/city/

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=4s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1
