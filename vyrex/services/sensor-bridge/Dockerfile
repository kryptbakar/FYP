FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY services/sensor-bridge/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/sensor-bridge/ ./
# Unprivileged, like api/workers/enrichment (security scan finding DS002).
RUN useradd --uid 10001 appuser \
 && mkdir -p /var/lib/sensor-bridge && chown appuser /var/lib/sensor-bridge
USER appuser
ENTRYPOINT ["python", "bridge.py"]
