"""Local-only educational gateway. Never forwards traffic to external hosts."""
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs
from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager
import argparse, errno, json, sqlite3
from classifier import Model
import vulnerable_app

ROOT = Path(__file__).resolve().parent
MODEL = Model()
DB = ROOT / "events.sqlite3"
# Only these host names may address the server. This blocks DNS-rebinding attacks,
# where a malicious website makes its own domain resolve to 127.0.0.1.
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/style.css": ("style.css", "text/css"),
          "/app.js": ("app.js", "application/javascript")}


@contextmanager
def connect():
    """Open a connection, commit on success, and always close it."""
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    try:
        with con:
            yield con
    finally:
        con.close()


def init():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, stamp TEXT, target TEXT, score REAL, decision TEXT, signals TEXT);
        CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1), threshold REAL, mode TEXT);
        INSERT OR IGNORE INTO settings VALUES(1,0.5,'enforce');
        """)


def policy():
    with connect() as db:
        return dict(db.execute("SELECT threshold,mode FROM settings WHERE id=1").fetchone())


def classify(target):
    result = MODEL.analyze(target)
    p = policy()
    flagged = result["score"] >= p["threshold"]
    decision = "BLOCKED" if flagged and p["mode"] == "enforce" else "MONITORED" if flagged else "ALLOWED"
    # Educational sample logging; do not send sensitive inputs.
    with connect() as db:
        db.execute("INSERT INTO events(stamp,target,score,decision,signals) VALUES(?,?,?,?,?)",
                   (datetime.now(timezone.utc).isoformat(), target[:500], result["score"], decision,
                    json.dumps(result["signals"])))
    return {**result, "decision": decision, "threshold": p["threshold"], "mode": p["mode"], "target": target}


def dashboard():
    with connect() as db:
        totals = {r["decision"]: r["n"] for r in db.execute("SELECT decision,count(*) n FROM events GROUP BY decision")}
        events = [dict(r) for r in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 100")]
    for r in events:
        r["signals"] = json.loads(r["signals"])
    p = policy()
    return {"counts": {k: totals.get(k, 0) for k in ("ALLOWED", "BLOCKED", "MONITORED")},
            "events": events, "policy": p, "metrics": MODEL.metrics(p["threshold"])}


def host_allowed(host):
    """Accept a missing Host (HTTP/1.0) or one of ALLOWED_HOSTS with any port."""
    if not host:
        return True
    name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    return name.lower() in ALLOWED_HOSTS


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, data, content_type="application/json"):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; "
                                                    "connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def check_host(self):
        if host_allowed(self.headers.get("Host")):
            return True
        self.reply(421, {"error": "Unknown host. Open the dashboard at http://127.0.0.1"})
        return False

    def do_GET(self):
        if not self.check_host():
            return
        path = urlsplit(self.path).path
        if path in STATIC:
            filename, mime = STATIC[path]
            return self.reply(200, (ROOT / "static" / filename).read_bytes(), mime)
        if path == "/api/dashboard":
            return self.reply(200, dashboard())
        if path == "/api/health":
            return self.reply(200, {"status": "online", "engine": "Logistic regression (indicators + character n-grams)"})
        if path == "/protected" or path.startswith("/protected/"):
            return self.gate(self.path)
        if path == "/direct/search":
            # Attack demo: the SAME vulnerable search, reached WITHOUT the gateway.
            result = vulnerable_app.search(self.search_term())
            return self.reply(200, {"protected": False, "message": "Vulnerable app reached directly (no gateway).",
                                    "data": result})
        return self.reply(404, {"error": "Not found"})

    def search_term(self):
        return parse_qs(urlsplit(self.path).query).get("q", [""])[0]

    def gate(self, target):
        if len(target) > 8192:
            return self.reply(413, {"error": "Request too large"})
        r = classify(target)
        if r["decision"] == "BLOCKED":
            return self.reply(403, {**r, "message": "Gateway denied access before protected application execution."})
        if urlsplit(target.split(" ", 1)[0]).path == "/protected/search" and self.command == "GET":
            # Attack demo: the request passed the gateway, so the vulnerable search runs.
            return self.reply(200, {**r, "protected": True, "message": "Passed the gateway; vulnerable search executed.",
                                    "data": vulnerable_app.search(self.search_term())})
        # Other protected paths return fictional catalogue data without running any query.
        return self.reply(200, {**r, "message": "Protected application reached.",
                                "data": {"service": "Demo catalogue", "items": ["Notebook", "Keyboard", "Monitor"]}})

    def do_POST(self):
        if not self.check_host():
            return
        # No cross-origin form or JSON actions.
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{self.headers.get('Host')}":
            return self.reply(403, {"error": "Cross-origin requests not permitted"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 0 or size > 16384:
                return self.reply(413, {"error": "Request too large"})
            body = self.rfile.read(size).decode("utf-8")
        except (ValueError, UnicodeError):
            return self.reply(400, {"error": "Invalid request"})
        path = urlsplit(self.path).path
        if path == "/protected" or path.startswith("/protected/"):
            return self.gate(self.path + " " + body)
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self.reply(415, {"error": "Expected JSON"})
        try:
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError()
        except (ValueError, TypeError):
            return self.reply(400, {"error": "Invalid JSON object"})
        if path == "/api/scan":
            target = data.get("target")
            if not isinstance(target, str) or not target.strip() or len(target) > 8192:
                return self.reply(400, {"error": "Enter a non-empty URL or request (max 8192 characters)."})
            return self.reply(200, classify(target.strip()))
        if path == "/api/policy":
            threshold = data.get("threshold")
            mode = data.get("mode")
            if type(threshold) not in (float, int) or not .1 <= threshold <= .95 or mode not in ("enforce", "monitor"):
                return self.reply(400, {"error": "Invalid policy"})
            with connect() as db:
                db.execute("UPDATE settings SET threshold=?,mode=? WHERE id=1", (threshold, mode))
            return self.reply(200, policy())
        if path == "/api/clear":
            with connect() as db:
                db.execute("DELETE FROM events")
            return self.reply(200, {"ok": True})
        return self.reply(404, {"error": "Not found"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    init()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as error:
        if error.errno in (errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", -1)):
            raise SystemExit(
                f"Port {args.port} is already in use: WebSentinel is probably running already.\n"
                f"Open http://127.0.0.1:{args.port}, or stop the other copy (Ctrl+C in its terminal),\n"
                f"or start on another port: python3 server.py --port {args.port + 1}"
            )
        raise
    print(f"WebSentinel running at http://127.0.0.1:{args.port}  (press Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nWebSentinel stopped.")
