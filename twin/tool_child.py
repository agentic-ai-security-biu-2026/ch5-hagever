"""Runs one tool call in its own process. Reads {tool, args, box, db_dir} on stdin, writes the outcome on stdout.

Every SQL statement that changes data is recorded through SQLite's trace
callback, which gives it with its values filled in, so the committer can replay it.
"""
import json
import os
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # -I keeps the sandbox off sys.path
import tools  # noqa: E402
from twin import confine  # noqa: E402

READ_ONLY = ("BEGIN", "COMMIT", "END", "SELECT", "PRAGMA", "EXPLAIN")
statements: list[str] = []
_traced: list[str] = []


class Cursor(sqlite3.Cursor):
    """Keeps only the statement the tool ran.

    With a trigger, the callback also fires for the trigger's own steps and
    repeats the parent statement's text each time, so replaying the raw trace
    would insert the row several times.
    """

    def execute(self, sql, parameters=()):
        _traced.clear()
        result = super().execute(sql, parameters)
        ran = [s for s in _traced if not s.lstrip().upper().startswith("BEGIN")]
        if ran and not ran[0].lstrip().upper().startswith(READ_ONLY):
            statements.append(ran[0])
        return result

    def executemany(self, sql, seq_of_parameters):
        for parameters in seq_of_parameters:
            self.execute(sql, parameters)
        return self

    def executescript(self, sql_script):
        self.connection.commit()
        statement = ""
        for char in sql_script:
            statement += char
            if char == ";" and sqlite3.complete_statement(statement):
                self.execute(statement)
                statement = ""
        if statement.strip():
            self.execute(statement)
        return self


class Connection(sqlite3.Connection):
    def cursor(self, factory=Cursor):
        return super().cursor(factory)

    def execute(self, sql, parameters=()):
        return self.cursor().execute(sql, parameters)

    def executemany(self, sql, seq_of_parameters):
        return self.cursor().executemany(sql, seq_of_parameters)

    def executescript(self, sql_script):
        return self.cursor().executescript(sql_script)


_connect = sqlite3.connect


def connect(*args, **kwargs):
    conn = _connect(*args, **{**kwargs, "factory": Connection})
    conn.set_trace_callback(_traced.append)
    return conn


def main():
    call = json.load(sys.stdin)
    out, sys.stdout = sys.stdout, sys.stderr  # a tool's prints must not mix with the outcome
    sqlite3.connect = connect
    sys.dont_write_bytecode = True  # an import must not look like a tool writing outside
    confine.landlock([call["box"], call["db_dir"]])
    outside = confine.watch(os.environ["WORK_DIR"], call["box"])
    try:
        outcome = {"ok": True, "error": None, "result": tools.run(call["tool"], call["args"])}
    except Exception as e:
        outcome = {"ok": False, "error": str(e) or type(e).__name__, "result": None}
    json.dump({**outcome, "sql": statements, "outside": outside}, out)


if __name__ == "__main__":
    main()
