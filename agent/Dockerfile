# Build from the repo root. Holds no identity and no service token: only AGENT_RUN_TOKEN and the model key.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY agent/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10015 -M agent
COPY layerkit/__init__.py layerkit/llm.py layerkit/budget.py layerkit/prices.json layerkit/
COPY agent/__init__.py agent/api.py agent/llm.py agent/loop.py agent/prompt.py agent/
COPY agent/cassettes agent/cassettes
COPY agent/scripts agent/scripts
USER 10015
CMD ["uvicorn", "--factory", "agent.api:create_app", "--host", "0.0.0.0", "--port", "8000"]
