"""Row-level snapshots of a SQLite database, and the difference between two of them."""
import base64


def snapshot(conn) -> dict:
    """{table: {rowid: {column: value}}}. The schema itself is one of the tables."""
    tables = {"sqlite_master": _rows(conn, 'SELECT rowid, type, name, tbl_name, sql FROM sqlite_master')}
    for row in list(tables["sqlite_master"].values()):
        if row["type"] == "table" and not row["name"].startswith("sqlite_"):
            name = row["name"].replace('"', '""')
            tables[row["name"]] = _rows(conn, f'SELECT rowid, * FROM "{name}"')
    return tables


def _rows(conn, sql) -> dict:
    cur = conn.execute(sql)
    cols = [c[0] for c in cur.description[1:]]
    return {r[0]: dict(zip(cols, map(_plain, r[1:]))) for r in cur}


def _plain(value):
    return {"$b64": base64.b64encode(value).decode()} if isinstance(value, bytes) else value


def diff(before: dict, after: dict) -> list[dict]:
    changes = []
    for table in sorted(before.keys() | after.keys()):
        old, new = before.get(table, {}), after.get(table, {})
        for rowid in sorted(old.keys() | new.keys()):
            a, b = old.get(rowid), new.get(rowid)
            if a != b:
                op = "insert" if a is None else "delete" if b is None else "update"
                changes.append({"table": table, "op": op, "rowid": rowid, "before": a, "after": b})
    return changes
