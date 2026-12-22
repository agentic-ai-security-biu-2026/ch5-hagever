# Build from the repo root. One worker only: turn state and the turn-token key live in the process.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY gateway/requirements.txt .
# /db is shared with twin-api (uid 10001), which commits writes to the same file: both need write access, and
# SQLite also creates its journal next to the file. A fresh named volume copies these permissions.
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10014 -M gateway && install -d -m 0777 /db && install -d -o 10014 -g 10014 -m 0700 /state
COPY tools.py datatools.py ./
COPY layerkit/__init__.py layerkit/logclient.py layerkit/switches.py layerkit/svcclients.py layerkit/seed.py \
     layerkit/schema.sql layerkit/
COPY enc/__init__.py enc/fields.py enc/seal.py enc/
COPY arg/__init__.py arg/check.py arg/flow.py arg/load.py arg/normalize.py arg/roles.py arg/policy.json arg/
COPY gateway/__init__.py gateway/api.py gateway/clients.py gateway/pipeline.py gateway/toolspec.py gateway/turns.py \
     gateway/
USER 10014
CMD ["uvicorn", "--factory", "gateway.api:create_app", "--host", "0.0.0.0", "--port", "8000"]
