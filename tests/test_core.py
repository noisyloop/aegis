import unittest

from aegis import audit, health
from aegis.auth import Auth, AuthError, Forbidden, MAX_FAILS
from aegis.db import DB


class AuditTests(unittest.TestCase):
    def test_chain_detects_edit_delete_and_insert(self):
        db = DB()
        for i in range(5):
            audit.append(db, "u", "act", str(i), {"i": i})
        self.assertEqual(audit.verify(db), (True, None, 5))
        db.x("UPDATE audit SET actor='mallory' WHERE seq=3")
        self.assertEqual(audit.verify(db)[:2], (False, 3))
        db.x("UPDATE audit SET actor='u' WHERE seq=3")
        db.x("DELETE FROM audit WHERE seq=2")
        self.assertFalse(audit.verify(db)[0])

    def test_rollback_discards_audit_with_state(self):
        db = DB()
        with self.assertRaises(RuntimeError):
            with db.tx():
                audit.append(db, "u", "x")
                raise RuntimeError
        self.assertEqual(audit.verify(db)[2], 0)


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.db = DB()
        self.a = Auth(self.db)

    def test_password_policy_and_hash_not_plaintext(self):
        with self.assertRaises(ValueError):
            self.a.create_user("bob", "short", "viewer")
        self.a.create_user("bob", "correct horse battery", "viewer")
        self.assertNotIn("correct", self.db.one("SELECT pw_hash FROM users")["pw_hash"])

    def test_login_lockout_and_audit(self):
        self.a.create_user("bob", "correct horse battery", "viewer")
        for _ in range(MAX_FAILS):
            with self.assertRaises(AuthError):
                self.a.login("bob", "wrong password!!")
        with self.assertRaises(AuthError):  # even the right password is refused while locked
            self.a.login("bob", "correct horse battery")
        self.assertTrue(self.db.one("SELECT 1 FROM audit WHERE action='login.locked'"))

    def test_token_expiry_logout_and_roles(self):
        self.a.create_user("bob", "correct horse battery", "analyst")
        tok, user = self.a.login("bob", "correct horse battery", now=1000)
        self.assertEqual(self.a.user_for(tok, now=1001)["role"], "analyst")
        with self.assertRaises(AuthError):
            self.a.user_for(tok, now=1000 + 9 * 3600)
        Auth.require(user, "shield.validate")
        with self.assertRaises(Forbidden):
            Auth.require(user, "shield.approve")
        tok2, _ = self.a.login("bob", "correct horse battery")
        self.a.logout(tok2)
        with self.assertRaises(AuthError):
            self.a.user_for(tok2)


class HealthTests(unittest.TestCase):
    P = health.Policy(min_samples=3)

    def test_ok_and_each_breach(self):
        base = {"cpu": 10, "mem": 40}
        calm = [{"cpu": 12, "mem": 41}] * 3
        self.assertTrue(health.evaluate(base, calm, {"status": "ok"}, self.P).ok)
        self.assertFalse(health.evaluate(base, [{"cpu": 50, "mem": 41}] * 3, None, self.P).ok)   # delta
        self.assertFalse(health.evaluate(base, [{"cpu": 95, "mem": 41}] * 3, None, self.P).ok)   # absolute
        self.assertFalse(health.evaluate(base, [{"cpu": 12, "mem": 97}] * 3, None, self.P).ok)
        v = health.evaluate(base, calm, {"status": "tampered", "reason": "x"}, self.P)
        self.assertFalse(v.ok)
        self.assertIn("tampered", v.reasons[0])

    def test_needs_min_samples_before_resource_verdict(self):
        self.assertTrue(health.evaluate({"cpu": 1, "mem": 1}, [{"cpu": 99, "mem": 99}] * 2, None, self.P).ok)


if __name__ == "__main__":
    unittest.main()
