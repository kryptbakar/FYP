# The way into a sealed VYREX: the one program with a leg outside (docs/AIRGAP.md).
# It passes incoming connections on and cannot start one outwards.
FROM nginx:1.27-alpine
RUN apk upgrade --no-cache && apk add --no-cache nftables su-exec \
 && rm -f /etc/nginx/conf.d/default.conf
COPY deploy/door/door.sh /door.sh
ENTRYPOINT ["/bin/sh", "/door.sh"]
HEALTHCHECK --interval=15s --timeout=4s --retries=3 CMD wget -qO- http://127.0.0.1:9900/ >/dev/null 2>&1 || exit 1
