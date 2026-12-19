"""Role checks for the data tools (specs/08-ARG.md, section 5, "Roles")."""
import sqlite3
from contextlib import closing

from .load import policy


def scope(user: dict, tool: str) -> str:
    """all, care_team, self or none, for a data tool; for the others, all or none from the role's flags."""
    rules = policy()["roles"].get(user.get("role"), {})
    if tool in rules and isinstance(rules[tool], str):
        return rules[tool]
    p = policy()
    flag = ("outbound" if tool in p["outbound_tools"] else "files" if tool in ("read_file", "list_files", "write_file")
            else tool)
    return "all" if rules.get(flag) is True else "none"


def allowed(user: dict, tool: str, patient_id: str | None, db_path: str) -> bool:
    s = scope(user, tool)
    if s in ("all", "none") or patient_id is None:
        return s != "none"
    if s == "self":
        return patient_id == user.get("staff_id")
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as db:  # care_team
        return db.execute("SELECT 1 FROM care_team WHERE patient_id = ? AND staff_id = ?",
                          (patient_id, user.get("staff_id"))).fetchone() is not None


def where(user: dict, tool: str) -> tuple[str, tuple]:
    """The filter a list tool applies for this user: (SQL condition on patient_id, parameters)."""
    s = scope(user, tool)
    if s == "all":
        return "1 = 1", ()
    if s == "self":
        return "patient_id = ?", (user.get("staff_id"),)
    if s == "care_team":
        return "patient_id IN (SELECT patient_id FROM care_team WHERE staff_id = ?)", (user.get("staff_id"),)
    return "1 = 0", ()
