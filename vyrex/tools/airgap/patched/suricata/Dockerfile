# Upstream Suricata 7.0 with AlmaLinux's security updates applied (ca-certificates).
# Rebuild on the connected staging host before each bundle.
FROM jasonish/suricata:7.0.17
USER root
RUN dnf -y upgrade --refresh && dnf clean all
