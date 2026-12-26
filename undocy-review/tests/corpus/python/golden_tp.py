"""Golden True-Positive Python fixtures covering taint, leaks, effects, and bugs."""

import html
import os
import pickle
import sqlite3
import subprocess
import time
from typing import Optional


def bad_mutable_default(items=[]):
    items.append(1)
    return items


def bad_swallowed_except():
    try:
        return 1 / 0
    except:
        pass


def bad_leaked_file(path):
    fh = open(path, "r")
    return fh.read()


def bad_sqli(conn):
    user_id = input()
    sql = f"SELECT * FROM users WHERE id = {user_id}"
    conn.execute(sql)


def bad_diamond_xss(cond):
    raw = input()
    if cond:
        val = html.escape(raw)
    else:
        val = raw
    return render_template_string(val)


def bad_cmd_and_deser():
    cmd = os.getenv("CMD")
    subprocess.run(cmd, shell=True)
    data = input()
    return pickle.loads(data)


def bad_eval_exec(expr):
    eval(expr)
    exec(expr)


def helper_sleep():
    time.sleep(1)


async def async_calls_blocking():
    helper_sleep()


def maybe_user() -> Optional[str]:
    return None


def unguarded_none():
    user = maybe_user()
    return user.upper()


def timing_bug(password, given):
    return password == given


def clone_one(xs):
    total = 0
    count = 0
    for item in xs:
        if item > 0:
            total = total + item * 2
            count = count + 1
        else:
            total = total - item
    if count != 0:
        return total / count
    return 0


def clone_two(ys):
    acc = 0
    seen = 0
    for elem in ys:
        if elem > 0:
            acc = acc + elem * 2
            seen = seen + 1
        else:
            acc = acc - elem
    if seen != 0:
        return acc / seen
    return 0
