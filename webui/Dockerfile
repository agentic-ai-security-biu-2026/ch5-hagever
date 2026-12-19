# Build from the repo root, like every other image. tesseract reads text from uploaded images; transcription of
# voice notes is optional (faster-whisper or TRANSCRIBE_URL). uid 10020: 10001 is twin-api's.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr \
 && rm -rf /var/lib/apt/lists/* && useradd -u 10020 -M webui && install -d -o webui /data /data/state /data/uploads
WORKDIR /app
COPY webui/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY webui/app.py webui/media.py ./
COPY webui/static static
COPY webui/data/users.json webui/data/layers.json /data/
USER 10020
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
