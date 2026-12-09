FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY tools/fake-producer/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY tools/fake-producer/ ./
# Unprivileged, like api/workers/enrichment (security scan finding DS002).
RUN useradd --uid 10001 appuser
USER appuser
ENTRYPOINT ["python", "produce.py"]
