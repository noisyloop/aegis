"""Append-only, hash-chained audit log. Editing or deleting a row breaks verify()."""
import hashlib
import time

from .db import dumps

GENESIS = "0" * 64


def _digest(prev, seq, ts, actor, action, target, detail):
    body = dumps([prev, seq, ts, actor, action, target, detail])
    return hashlib.sha256(body.encode()).hexdigest()


def append(db, actor, action, target=None, detail=None):
    """Join the caller's transaction if one is open, so state change and audit entry commit together."""
    with db.tx():
        last = db.one("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")
        prev = last["hash"] if last else GENESIS
        seq = (last["seq"] + 1) if last else 1
        ts = round(time.time(), 6)
        detail_s = dumps(detail) if detail is not None else None
        h = _digest(prev, seq, ts, actor, action, target, detail_s)
        db.x("INSERT INTO audit(seq,ts,actor,action,target,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)",
             (seq, ts, actor, action, target, detail_s, prev, h))
    return seq


def verify(db):
    """Return (ok, first_bad_seq_or_None, rows_checked)."""
    prev, n = GENESIS, 0
    expect = 1
    for r in db.q("SELECT * FROM audit ORDER BY seq"):
        n += 1
        if r["seq"] != expect or r["prev_hash"] != prev or \
           r["hash"] != _digest(prev, r["seq"], r["ts"], r["actor"], r["action"], r["target"], r["detail"]):
            return False, r["seq"], n
        prev, expect = r["hash"], expect + 1
    return True, None, n


def head(db):
    """(seq, hash) of the newest entry. Record it outside this database: a chain alone cannot reveal
    a rewrite of the whole table, but a previously recorded head can."""
    last = db.one("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")
    return (last["seq"], last["hash"]) if last else (0, GENESIS)
