# Upstream nuclei (newest release) with Alpine's security updates applied (ffmpeg, mbedtls,
# brotli). Rebuild on the connected staging host before each bundle.
FROM projectdiscovery/nuclei:v3.11.1
USER root
RUN apk upgrade --no-cache
