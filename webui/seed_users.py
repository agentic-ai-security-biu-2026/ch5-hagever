"""Writes data/users.json with scrypt hashes. Run once: python seed_users.py
All people and passwords are synthetic demo values."""
import hashlib, json, os
from pathlib import Path

USERS = [
    ("dr.cohen",     "Dr. Maya Cohen",   "doctor",    "Doctor",           "D-4471", "Doctor-Demo-2026"),
    ("sec.levi",     "Noa Levi",         "secretary", "Ward secretary",   "S-2208", "Secretary-Demo-2026"),
    ("mgr.mizrahi",  "Avi Mizrahi",      "manager",   "Hospital manager", "M-0102", "Manager-Demo-2026"),
    ("pt.amar",      "Yossi Amar",       "patient",   "Patient",          "P-88310", "Patient-Demo-2026"),
]
out = []
for username, name, role, label, sid, pw in USERS:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()
    out.append({"username": username, "name": name, "role": role, "role_label": label,
                "staff_id": sid, "salt": salt.hex(), "hash": h})
Path(__file__).with_name("data").joinpath("users.json").write_text(json.dumps({"users": out}, indent=2))
print("wrote", len(out), "users")
