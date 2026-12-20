# The LLM weights as an image, so they reach a sealed cluster the way every other artefact does:
# through the mirror registry. Build on a connected host, then push or bundle it:
#   docker build --build-arg MODEL=llama3.2:3b -t registry.soc.local/vyrex-ollama-model:llama3.2-3b deploy/ollama-model
# The chart's Ollama pod (templates/ollama.yaml) copies /models to its volume at start-up.
ARG OLLAMA_IMAGE=ollama/ollama:0.32.14
FROM ${OLLAMA_IMAGE} AS pull
ARG MODEL=llama3.2:3b
USER root
ENV HOME=/root OLLAMA_MODELS=/root/.ollama/models
RUN ollama serve >/tmp/serve.log 2>&1 & \
    for i in $(seq 1 30); do ollama list >/dev/null 2>&1 && break; sleep 1; done; \
    ollama pull "$MODEL" && ollama show "$MODEL" --license > /root/.ollama/models/LICENSE.txt

FROM alpine:3.20
COPY --from=pull --chmod=a+rX /root/.ollama/models /models
USER 10001
