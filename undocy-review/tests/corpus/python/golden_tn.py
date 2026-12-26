"""Golden True-Negative Python fixtures that should stay free of false positives."""

import html
from typing import Optional


def safe_with_file(path):
    with open(path, "r") as fh:
        return fh.read()


def safe_try_finally(path):
    fh = open(path, "r")
    try:
        return fh.read()
    finally:
        fh.close()


def safe_parameterized_sql(conn, user_id):
    query = "SELECT * FROM users WHERE id = ?"
    conn.execute(query, (user_id,))


def safe_diamond_xss(cond):
    raw = input()
    if cond:
        val = html.escape(raw)
    else:
        val = html.escape(raw)
    return render_template_string(val)


def safe_division(a, b):
    if b != 0:
        return a / b
    return 0


def safe_optional_guard(val: Optional[str]):
    if val is not None:
        return val.upper()
    return ""


def safe_name_compare(username):
    return username == "alice"
