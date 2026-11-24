"""Users, password hashing (scrypt), bearer tokens and role-based access control."""
import base64
import hashlib
import hmac
import secrets
import time

from . import audit

ROLES = {"viewer": 1, "analyst": 2, "approver": 3, "admin": 4}
# permission -> minimum role
PERMS = {
    "read": "viewer",
    "finding.write": "analyst",
    "shield.write": "analyst",
    "shield.validate": "analyst",
    "shield.approve": "approver",
    "shield.deploy": "approver",
    "shield.rollback": "approver",
    "host.manage": "admin",
    "user.manage": "admin",
}
TOKEN_TTL = 8 * 3600
MAX_FAILS, FAIL_WINDOW = 5, 900
MIN_PASSWORD = 12


class AuthError(Exception):
    status = 401


class Forbidden(AuthError):
    status = 403


def hash_password(pw, n=2 ** 14, r=8, p=1):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    return "scrypt$%d$%d$%d$%s$%s" % (n, r, p, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def check_password(pw, stored):
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(got, base64.b64decode(dk))
    except Exception:
        return False


def sha(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Auth:
    def __init__(self, db):
        self.db = db
        self.fails = {}  # username -> [timestamps]

    def create_user(self, username, password, role, actor="system"):
        if role not in ROLES:
            raise ValueError("unknown role")
        if len(password) < MIN_PASSWORD:
            raise ValueError("password must be at least %d characters" % MIN_PASSWORD)
        if not username or not username.replace("_", "").replace("-", "").replace(".", "").isalnum():
            raise ValueError("invalid username")
        with self.db.tx():
            uid = self.db.x("INSERT INTO users(username,pw_hash,role,created) VALUES(?,?,?,?)",
                            (username, hash_password(password), role, time.time()))
            audit.append(self.db, actor, "user.create", username, {"role": role})
        return uid

    def login(self, username, password, now=None):
        now = now or time.time()
        recent = [t for t in self.fails.get(username, []) if now - t < FAIL_WINDOW]
        self.fails[username] = recent
        if len(recent) >= MAX_FAILS:
            audit.append(self.db, "anonymous", "login.locked", username)
            raise AuthError("too many failed attempts; try later")
        u = self.db.one("SELECT * FROM users WHERE username=?", (username,))
        # Hash even for unknown users so timing does not reveal which usernames exist.
        ok = check_password(password, u["pw_hash"] if u else hash_password("x" * 12, n=2 ** 14))
        if not (u and ok) or u["disabled"]:
            self.fails[username].append(now)
            audit.append(self.db, "anonymous", "login.fail", username)
            raise AuthError("invalid credentials")
        self.fails.pop(username, None)
        token = secrets.token_urlsafe(32)
        self.db.x("INSERT INTO tokens(hash,user_id,expires) VALUES(?,?,?)", (sha(token), u["id"], now + TOKEN_TTL))
        audit.append(self.db, username, "login.ok", username)
        return token, {"username": username, "role": u["role"]}

    def logout(self, token):
        self.db.x("DELETE FROM tokens WHERE hash=?", (sha(token),))

    def user_for(self, token, now=None):
        row = self.db.one("SELECT u.username, u.role, u.disabled, t.expires FROM tokens t JOIN users u ON u.id=t.user_id "
                          "WHERE t.hash=?", (sha(token or ""),))
        if not row or row["disabled"] or row["expires"] < (now or time.time()):
            raise AuthError("invalid or expired token")
        return {"username": row["username"], "role": row["role"]}

    @staticmethod
    def require(user, perm):
        if ROLES[user["role"]] < ROLES[PERMS[perm]]:
            raise Forbidden("role '%s' lacks permission '%s'" % (user["role"], perm))

    def host_for(self, token):
        row = self.db.one("SELECT * FROM hosts WHERE token_hash=?", (sha(token or ""),))
        if not row:
            raise AuthError("invalid host token")
        return row
