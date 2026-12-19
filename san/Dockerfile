# Build from the repo root. Two targets:
#   slim (default): the fixed rules only, no model.
#   full: also Prompt Guard 2, which only raises the risk score and never blocks. Put the model in san/model/
#         first (it is gated on Hugging Face: accept its licence, then
#         `huggingface-cli download meta-llama/Llama-Prompt-Guard-2-22M --local-dir san/model`). The container never
#         downloads anything at run time.
FROM python:3.12-slim AS slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY san/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10016 -M san
COPY layerkit/__init__.py layerkit/logclient.py layerkit/switches.py layerkit/
COPY san/__init__.py san/api.py san/rules.py san/scripts.py san/classifier.py san/policy.json san/
USER 10016
CMD ["uvicorn", "--factory", "san.api:create_app", "--host", "0.0.0.0", "--port", "8000"]

FROM slim AS full
USER root
COPY san/requirements-classifier.txt .
RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch==2.5.* \
 && pip install --no-cache-dir -r requirements-classifier.txt
COPY san/model/ /models/prompt-guard/
ENV SAN_CLASSIFIER=on SAN_CLASSIFIER_DIR=/models/prompt-guard
USER 10016
