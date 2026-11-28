FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && adduser --disabled-password --gecos "" soc
COPY config ./config
COPY prompts ./prompts
COPY examples ./examples
COPY scripts ./scripts
RUN mkdir -p /app/data && chown -R soc:soc /app/data
USER soc
EXPOSE 8000
VOLUME ["/app/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"
CMD ["uvicorn", "soc_alert_analyst.main:app", "--host", "0.0.0.0", "--port", "8000"]
