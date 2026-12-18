FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DEFAULT_TIMEOUT=180 PIP_RETRIES=10
WORKDIR /app
COPY services/intel-enricher/requirements.txt .
# pySigma is required: without it no Sigma rule compiles (the old optional install hid a
# non-existent pin for weeks). pytest is only for the test suite (scripts/test-live.sh intel).
RUN pip install --no-cache-dir -r requirements.txt \
 && python -c "import sigma.backends.opensearch, sigma.processing.pipeline"
COPY services/intel-enricher/ ./
# Unprivileged, like api/workers/enrichment (security scan finding DS002).
RUN useradd --uid 10001 appuser
USER appuser
ENTRYPOINT ["python", "main.py"]
