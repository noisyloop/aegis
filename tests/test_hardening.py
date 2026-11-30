import unittest

from aegis import audit
from aegis.agent import Client
from aegis.db import DB
from aegis.notify import Notifier
from tests.helpers import Server


class AgentTransport(unittest.TestCase):
    def test_cleartext_to_non_loopback_is_refused_by_default(self):
        for url in ("http://10.0.2.2:8443", "http://aegis.example:8443", "http://192.168.1.5"):
            with self.assertRaisesRegex(ValueError, "cleartext"):
                Client(url, "t")

    def test_loopback_https_and_explicit_opt_in_are_allowed(self):
        for url in ("http://127.0.0.1:8443", "http://localhost:8443", "http://[::1]:8443", "https://aegis.example"):
            Client(url, "t")
        Client("http://10.0.2.2:8443", "t", allow_insecure=True)

    def test_malformed_urls_rejected(self):
        for url in ("ftp://x", "http://", "aegis.example"):
            with self.assertRaises(ValueError):
                Client(url, "t")


class AuditHead(unittest.TestCase):
    def test_head_detects_whole_table_rewrite_against_a_recorded_head(self):
        db = DB()
        self.assertEqual(audit.head(db)[0], 0)
        for i in range(3):
            audit.append(db, "u", "a", str(i))
        recorded = audit.head(db)
        # attacker rewrites the entire table consistently: the chain still verifies ...
        rows = db.q("SELECT * FROM audit ORDER BY seq")
        db.x("DELETE FROM audit")
        prev = audit.GENESIS
        for r in rows:
            h = audit._digest(prev, r["seq"], r["ts"], "mallory", r["action"], r["target"], r["detail"])
            db.x("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?)", (r["seq"], r["ts"], "mallory", r["action"], r["target"], r["detail"], prev, h))
            prev = h
        self.assertTrue(audit.verify(db)[0])
        # ... but the head no longer matches the one recorded earlier
        self.assertNotEqual(audit.head(db), recorded)

    def test_verify_endpoint_returns_head(self):
        s = Server()
        self.addCleanup(s.close)
        tok = s.user("alice", "viewer")
        r = s.call("GET", "/api/audit/verify", None, tok)[1]
        self.assertTrue(r["ok"])
        self.assertEqual((r["head_seq"], len(r["head_hash"])), (r["rows"], 64))


class StreamCap(unittest.TestCase):
    def test_subscriber_cap(self):
        n = Notifier(DB())
        qs = [n.subscribe() for _ in range(Notifier.MAX_SUBSCRIBERS)]
        self.assertTrue(all(q is not None for q in qs))
        self.assertIsNone(n.subscribe())
        n.unsubscribe(qs[0])
        self.assertIsNotNone(n.subscribe())          # a freed slot is reusable


if __name__ == "__main__":
    unittest.main()
