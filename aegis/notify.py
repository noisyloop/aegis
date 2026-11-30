"""Alerts: persisted, streamed to dashboards (SSE) and optionally POSTed to signed webhooks."""
import hashlib
import hmac
import json
import queue
import sys
import threading
import time
import urllib.request

from .db import dumps


class Notifier:
    def __init__(self, db, webhooks=None, secret=None):
        self.db, self.webhooks, self.secret = db, webhooks or [], (secret or "").encode()
        self.subs, self.lock = [], threading.Lock()

    MAX_SUBSCRIBERS = 100

    def subscribe(self):
        """Returns a queue, or None when the cap is reached (each stream holds a server thread)."""
        q = queue.Queue(maxsize=200)
        with self.lock:
            if len(self.subs) >= self.MAX_SUBSCRIBERS:
                return None
            self.subs.append(q)
        return q

    def unsubscribe(self, q):
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)

    def publish(self, event, data):
        msg = {"event": event, "data": data}
        with self.lock:
            for q in list(self.subs):
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass  # slow consumer: drop rather than block the engine

    def alert(self, severity, title, detail=None, host_id=None):
        aid = self.db.x("INSERT INTO alerts(ts,severity,title,detail,host_id) VALUES(?,?,?,?,?)",
                        (time.time(), severity, title, detail, host_id))
        data = {"id": aid, "severity": severity, "title": title, "detail": detail, "host_id": host_id}
        self.publish("alert", data)
        for url in self.webhooks:
            threading.Thread(target=self._post, args=(url, data), daemon=True).start()
        return aid

    def _post(self, url, data):
        body = dumps(data).encode()
        headers = {"Content-Type": "application/json"}
        if self.secret:
            headers["X-Aegis-Signature"] = "sha256=" + hmac.new(self.secret, body, hashlib.sha256).hexdigest()
        try:
            urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=10).read()
        except Exception as e:  # noqa: BLE001 - delivery is best effort, the alert row is the record
            print("webhook delivery to %s failed: %s" % (url, e), file=sys.stderr)
