# Build from the repo root. dlp-api holds no secret: only the hashed list in index.json, mounted read-only.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY dlp/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10018 -M dlp
COPY layerkit/__init__.py layerkit/logclient.py layerkit/switches.py layerkit/
COPY dlp/__init__.py dlp/api.py dlp/detect.py dlp/secrets_index.py dlp/split.py dlp/policy.json dlp/
USER 10018
CMD ["uvicorn", "--factory", "dlp.api:create_app", "--host", "0.0.0.0", "--port", "8000"]
