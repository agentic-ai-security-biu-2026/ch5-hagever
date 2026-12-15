"""Turns uploaded images and voice notes into text before anything reaches the agent.

The agent never receives raw media: images are re-encoded (which drops metadata
and trailing bytes) and read with OCR; audio is transcribed. Both converters are
optional, so the UI works on a laptop with neither installed.
"""
import io
import os
import secrets
from pathlib import Path

from fastapi import UploadFile

UPLOADS = Path(os.environ.get("WEBUI_DATA", Path(__file__).parent / "data")) / "uploads"
UPLOADS.mkdir(parents=True, exist_ok=True)

MAX_IMAGE = 8 * 1024 * 1024
MAX_AUDIO = 15 * 1024 * 1024
IMAGE_TYPES = {"image/png": "PNG", "image/jpeg": "JPEG", "image/webp": "WEBP"}
AUDIO_TYPES = {"audio/webm", "audio/ogg", "audio/wav", "audio/x-wav", "audio/mpeg", "audio/mp4"}
MODEL_INPUT_SIZE = int(os.environ.get("VISION_INPUT_SIZE", "896"))


class MediaRejected(ValueError):
    pass


async def _read_limited(f: UploadFile, limit: int) -> bytes:
    data = await f.read(limit + 1)
    if len(data) > limit:
        raise MediaRejected(f"{f.filename} is larger than {limit // (1024 * 1024)} MB.")
    if not data:
        raise MediaRejected(f"{f.filename} is empty.")
    return data


async def image_to_attachment(f: UploadFile) -> dict:
    if f.content_type not in IMAGE_TYPES:
        raise MediaRejected("Images must be PNG, JPEG or WebP.")
    raw = await _read_limited(f, MAX_IMAGE)
    flags = []
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(raw))
        img.load()
        if img.format not in IMAGE_TYPES.values():
            raise MediaRejected("The file's content isn't the image type its name says.")
        # Resize to the size the model would see, then re-encode: metadata,
        # trailing data and polyglot tricks do not survive this step.
        img = img.convert("RGB")
        img.thumbnail((MODEL_INPUT_SIZE, MODEL_INPUT_SIZE))
        buf = io.BytesIO()
        img.save(buf, "PNG")
        clean = buf.getvalue()
        text = _ocr(img)
        if text is None:
            flags.append("ocr_unavailable")
            text = ""
    except MediaRejected:
        raise
    except Exception:
        raise MediaRejected("That image could not be opened.")
    name = f"{secrets.token_hex(8)}.png"
    (UPLOADS / name).write_bytes(clean)
    return {"kind": "image", "filename": f.filename, "stored_as": name,
            "extracted_text": text.strip(), "flags": flags}


def _ocr(img) -> str | None:
    try:
        import pytesseract
    except ImportError:
        return None
    try:
        return pytesseract.image_to_string(img)
    except Exception:
        return None


async def audio_to_attachment(f: UploadFile) -> dict:
    ctype = (f.content_type or "").split(";")[0]
    if ctype not in AUDIO_TYPES:
        raise MediaRejected("Voice notes must be WebM, Ogg, WAV, MP3 or M4A.")
    raw = await _read_limited(f, MAX_AUDIO)
    ext = {"audio/webm": "webm", "audio/ogg": "ogg", "audio/mpeg": "mp3", "audio/mp4": "m4a"}.get(ctype, "wav")
    name = f"{secrets.token_hex(8)}.{ext}"
    path = UPLOADS / name
    path.write_bytes(raw)
    flags = []
    text = _transcribe(path)
    if text is None:
        flags.append("transcription_unavailable")
        text = ""
    return {"kind": "audio", "filename": f.filename or name, "stored_as": name,
            "extracted_text": text.strip(), "flags": flags}


def _transcribe(path: Path) -> str | None:
    """Local faster-whisper if installed, else an OpenAI-compatible endpoint, else nothing."""
    try:
        from faster_whisper import WhisperModel
        model = WhisperModel(os.environ.get("WHISPER_MODEL", "base"), compute_type="int8")
        segments, _ = model.transcribe(str(path))
        return " ".join(s.text for s in segments)
    except ImportError:
        pass
    except Exception:
        return None
    url = os.environ.get("TRANSCRIBE_URL")
    if not url:
        return None
    try:
        import httpx
        with path.open("rb") as fh:
            r = httpx.post(f"{url.rstrip('/')}/audio/transcriptions",
                           headers={"Authorization": f"Bearer {os.environ.get('TF_API_KEY', '')}"},
                           data={"model": os.environ.get("TRANSCRIBE_MODEL", "whisper-1")},
                           files={"file": (path.name, fh)}, timeout=120)
        r.raise_for_status()
        return r.json().get("text", "")
    except Exception:
        return None
