# Attack-simulation attacker (item 49): a separate host that drives the Atomic Red Team tests
# on the victim over SSH and serves the payload / exfiltration endpoint.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client python3 python3-yaml \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["python3", "-u", "/sim/attacker/runner.py"]
