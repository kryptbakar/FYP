# risk-engine: composite scoring + XGBoost/SHAP. Build context = ml/ dir.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# libgomp1 is needed by the XGBoost runtime.
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
# Split installs so each large wheel caches independently across rebuilds (the link
# here is slow/flaky); raise pip's socket timeout + retries.
ENV PIP_DEFAULT_TIMEOUT=180 PIP_RETRIES=10 PIP_PREFER_BINARY=1
RUN pip install --no-cache-dir numpy==1.26.4 scipy==1.13.1
RUN pip install --no-cache-dir "psycopg[binary]==3.2.3"
# CPU-only xgboost 2.x (see requirements.txt): loads ml/models/exploit-model-v3/ (and v2).
RUN pip install --no-cache-dir xgboost-cpu==2.1.3
COPY . ./
# default: train when there is no model, then score whatever has no score (serve.py)
# Unprivileged, like api/workers/enrichment (security scan finding DS002).
RUN useradd --uid 10001 appuser \
 && mkdir -p /models && chown appuser /models
USER appuser
ENTRYPOINT ["python", "run.py"]
CMD ["serve"]
