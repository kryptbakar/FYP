# nuclei2suricata (D2): the compiler, the dummy target and the capture, in one small image.
#   docker build -t vyrex-n2s:local tools/nuclei2suricata
FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tcpdump >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir -q pyyaml==6.0.2 pytest==8.3.4
WORKDIR /n2s
COPY *.py ./
