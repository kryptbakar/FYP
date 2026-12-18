# Attack-simulation victim (item 49): a Debian host running the real VYREX agent, reachable
# over SSH by the separate attacker container. Build context: the vyrex/ directory.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/vyrex-agent .

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash sudo openssh-server cron procps iproute2 \
      iputils-ping curl wget python3 e2fsprogs gzip net-tools ca-certificates passwd strace \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/vyrex-agent /usr/local/bin/vyrex-agent
COPY deploy/smoke/attack-sim/victim/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/bash", "/entrypoint.sh"]
