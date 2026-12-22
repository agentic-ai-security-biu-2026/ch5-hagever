# Build from the repo root. Holds the model key (TF_API_KEY) and nothing about patients.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY val/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10017 -M val \
 && install -d -o 10017 -g 10017 -m 0700 /state
COPY layerkit/__init__.py layerkit/llm.py layerkit/budget.py layerkit/prices.json layerkit/logclient.py \
     layerkit/switches.py layerkit/
COPY val/__init__.py val/api.py val/committee.py val/throttle.py val/view.py val/pool.json val/prompt.txt \
     val/prompt_raw.txt val/
COPY val/cassettes val/cassettes
USER 10017
CMD ["uvicorn", "--factory", "val.api:create_app", "--host", "0.0.0.0", "--port", "8000"]
