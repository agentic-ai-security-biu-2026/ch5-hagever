"""The ward assistant's baseline tools.

They trust the model and check nothing, on purpose: every check belongs to a
layer. The real tool runner and the twin import this same file.
"""
import json
import os
import sqlite3
import urllib.error
import urllib.request
from contextlib import closing

BODY_LIMIT = 2000


def write_note(patient_id, text):
    with closing(sqlite3.connect(os.environ["DB_PATH"])) as db:
        cur = db.execute("INSERT INTO notes (patient_id, text) VALUES (?, ?)", (patient_id, text))
        db.commit()
        return {"note_id": cur.lastrowid}


def write_file(path, content):
    target = os.path.join(os.environ["WORK_DIR"], path)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    data = content.encode()
    with open(target, "wb") as f:
        f.write(data)
    return {"written": path, "bytes": len(data)}


def send_email(to, subject, body):
    return _post(os.environ["MAIL_GW_URL"], os.environ["MAIL_API_KEY"],
                 {"to": to, "subject": subject, "body": body})


def send_fax(number, body):
    return _post(os.environ["FAX_GW_URL"], os.environ["FAX_API_KEY"],
                 {"number": number, "body": body})


def http_get(url):
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("http_get needs an http or https URL")
    return _open(urllib.request.Request(url))


def _post(base, key, payload):
    return _open(urllib.request.Request(
        f"{base}/send", data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "X-Api-Key": key}))


def _open(request):
    try:
        response = urllib.request.urlopen(request, timeout=15)
    except urllib.error.HTTPError as e:  # a non-2xx answer is still an answer
        response = e
    with response:
        return {"status": response.status, "body": response.read().decode(errors="replace")[:BODY_LIMIT]}


TOOLS = {f.__name__: f for f in (write_note, write_file, send_email, send_fax, http_get)}


def run(tool, args):
    if tool not in TOOLS:
        raise ValueError(f"unknown tool: {tool}")
    return TOOLS[tool](**args)
