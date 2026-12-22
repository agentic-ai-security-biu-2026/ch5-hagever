# Build from the repo root. enc-keys holds wrapped keys in /state and no patient data: it mounts no database.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY enc/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10012 -M enc && install -d -o 10012 -g 10012 -m 0700 /state
COPY layerkit/__init__.py layerkit/logclient.py layerkit/switches.py layerkit/usertoken.py layerkit/svcclients.py layerkit/
COPY enc/__init__.py enc/fields.py enc/crypto.py enc/keystore.py enc/policy.py enc/api.py enc/policy.json enc/
USER 10012
HEALTHCHECK --interval=5s --timeout=3s --retries=20 CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
CMD ["uvicorn", "--factory", "enc.api:create_app", "--host", "0.0.0.0", "--port", "8000"]
