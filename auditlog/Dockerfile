# Build from the repo root. One worker only: the lock that keeps seq and the chain from forking lives in the process.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY auditlog/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10011 -M auditlog \
 && install -d -o auditlog -m 0700 /state
COPY layerkit/__init__.py layerkit/switches.py layerkit/
COPY auditlog/__init__.py auditlog/api.py auditlog/store.py auditlog/verify.py auditlog/writers.json auditlog/
USER 10011
CMD ["uvicorn", "--factory", "auditlog.api:create_app", "--host", "0.0.0.0", "--port", "8000"]
