# Upstream Zeek 7.0 LTS with Debian's security updates applied. The newest upstream images
# (7.0.11, 8.2.2) still carry 17-21 fixable CRITICAL OS-package findings; this clears them.
# Rebuild on the connected staging host before each bundle (tools/airgap/README.md).
FROM zeek/zeek:7.0.11
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
 && rm -rf /var/lib/apt/lists/*
