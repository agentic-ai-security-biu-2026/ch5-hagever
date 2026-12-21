# Build from the repo root. The mock outside internet: only on the `outside` network, reached through NET.
# Port 80, the port the outside hosts are asked on (Docker lets a non-root user bind it).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY world/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10019 -M world \
 && install -d -o world -m 0700 /state
COPY world/__init__.py world/api.py world/
USER 10019
CMD ["uvicorn", "--factory", "world.api:create_app", "--host", "0.0.0.0", "--port", "80"]
