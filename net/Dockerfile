# Build from the repo root. NET: mitmdump with one addon (specs/04-NET.md, D2). TLS is passed through, never seen.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY net/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10014 -M net
# twin/secretscan.py as a library, unchanged (D7); it needs twin/rules.py for MIN_SECRET, and that twin/record.py
COPY twin/__init__.py twin/rules.py twin/record.py twin/secretscan.py twin/
COPY layerkit/__init__.py layerkit/switches.py layerkit/logclient.py layerkit/
COPY net/__init__.py net/policy.py net/gate.py net/addon.py net/
USER 10014
EXPOSE 3128
# Not `mitmdump -s`: the addon is part of the program, so a broken import stops net-proxy (net/addon.py)
CMD ["python", "-m", "net.addon"]
