"""CHECK POINT — verify a Nigeria Police officer by force number and file a report.

Run:    python3 app.py                      -> http://localhost:8000
Test:   python3 app.py test
Data:   officers.csv (badge,name,rank,force,station,status) is loaded on every start.
Env:    HOST (default 127.0.0.1; 0.0.0.0 on a server), PORT (8000), DB_PATH (checkpoint.db),
        ADMIN_PASSWORD (enables /admin; unset = admin disabled),
        TRUST_PROXY=1 (behind a host's HTTPS proxy: rate-limit by X-Forwarded-For).
"""
import base64, csv, hmac, html, json, os, re, sqlite3, sys, threading, time
from collections import defaultdict, deque
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).parent
STATUSES = ("active", "suspended", "retired", "dismissed")


def norm(badge):
    # "AP/No. 12345", "ap no 12345" and "AP12345" are the same force number
    s = re.sub(r"[^A-Z0-9]", "", str(badge).upper())[:32]
    return re.sub(r"^(AP|F)NO(?=\d)", r"\1", s)


def connect(path):
    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(f"""
        CREATE TABLE IF NOT EXISTS officers(
          badge TEXT PRIMARY KEY, name TEXT, rank TEXT, force TEXT, station TEXT,
          status TEXT CHECK(status IN {STATUSES}));
        CREATE TABLE IF NOT EXISTS reports(
          id INTEGER PRIMARY KEY, badge TEXT NOT NULL, verified INTEGER NOT NULL,
          incident_date TEXT NOT NULL, location TEXT NOT NULL, description TEXT NOT NULL,
          created TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    return db


def load_csv(db, path):
    with open(path, newline="") as f:
        rows = [{**r, "badge": norm(r["badge"]), "status": r["status"].strip().lower()}
                for r in csv.DictReader(f)]
    db.executemany("INSERT OR REPLACE INTO officers VALUES(:badge,:name,:rank,:force,:station,:status)", rows)
    db.commit()
    return len(rows)


def lookup(db, badge):
    row = db.execute("SELECT * FROM officers WHERE badge=?", (norm(badge),)).fetchone()
    if not row:
        return None
    n = db.execute("SELECT COUNT(*) FROM reports WHERE badge=?", (row["badge"],)).fetchone()[0]
    return {**dict(row), "reports": n}


def add_report(db, data):
    badge = norm(data.get("badge", ""))
    loc = str(data.get("location", "")).strip()
    desc = str(data.get("description", "")).strip()
    when = str(data.get("incident_date", ""))
    if not badge:
        return "Force number is required."
    try:
        if date.fromisoformat(when) > date.today():
            return "Incident date can't be in the future."
    except ValueError:
        return "Incident date is required (YYYY-MM-DD)."
    if not (2 <= len(loc) <= 200):
        return "Location must be 2–200 characters."
    if not (20 <= len(desc) <= 5000):
        return "Description must be 20–5000 characters."
    verified = lookup(db, badge) is not None
    db.execute("INSERT INTO reports(badge,verified,incident_date,location,description) VALUES(?,?,?,?,?)",
               (badge, verified, when, loc, desc))
    db.commit()
    return None


class RateLimit:
    # ponytail: in-memory, per process — resets on restart; move to Redis/DB if running >1 instance
    def __init__(self, limit, window):
        self.limit, self.window, self.hits, self.lock = limit, window, defaultdict(deque), threading.Lock()

    def allow(self, key, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self.hits) > 100_000:  # bound memory under a flood of distinct IPs
                self.hits = defaultdict(deque, {k: v for k, v in self.hits.items() if v})
            return True


def admin_page(db, badge=""):
    rows = db.execute(
        "SELECT * FROM reports WHERE (?='' OR badge=?) ORDER BY id DESC LIMIT 500", (badge, badge)).fetchall()
    e = lambda v: html.escape(str(v))
    trs = "".join(
        f"<tr><td>{r['id']}</td><td>{e(r['created'])}</td><td><a href='?badge={e(r['badge'])}'>{e(r['badge'])}</a>"
        f"{'' if r['verified'] else ' <b>(unverified)</b>'}</td><td>{e(r['incident_date'])}</td>"
        f"<td>{e(r['location'])}</td><td style='white-space:pre-wrap'>{e(r['description'])}</td></tr>"
        for r in rows)
    return f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CHECK POINT admin</title><style>body{{font:14px system-ui;margin:16px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:6px;vertical-align:top;text-align:left}}</style>
<h1>Reports{' for ' + e(badge) if badge else ''}</h1>
<form><input name="badge" value="{e(badge)}" placeholder="Filter by force number"> <button>Filter</button> <a href="/admin">All</a></form>
<p>{len(rows)} shown (newest first, max 500)</p>
<table><tr><th>#</th><th>Filed (UTC)</th><th>Force no.</th><th>Incident</th><th>Location</th><th>Description</th></tr>{trs}</table>"""


class Handler(BaseHTTPRequestHandler):
    db = None
    admin_password = ""
    trust_proxy = False
    lookups = RateLimit(30, 60)       # 30 lookups/min per IP — stops roster scraping
    reports = RateLimit(5, 3600)      # 5 reports/hour per IP

    def ip(self):
        fwd = self.headers.get("X-Forwarded-For", "")
        # the host's proxy appends the real client IP last; earlier entries are client-supplied
        return fwd.split(",")[-1].strip() if self.trust_proxy and fwd else self.client_address[0]

    def send(self, code, body, ctype="application/json", headers=()):
        data = body if isinstance(body, bytes) else body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def authed(self):
        if not self.admin_password:
            return False
        auth = self.headers.get("Authorization", "")
        try:
            _, _, pw = base64.b64decode(auth.removeprefix("Basic ")).decode().partition(":")
        except ValueError:
            return False
        return auth.startswith("Basic ") and hmac.compare_digest(pw.encode(), self.admin_password.encode())

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/":
            return self.send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if url.path == "/api/officer":
            if not self.lookups.allow(self.ip()):
                return self.send(429, {"error": "Too many checks. Wait a minute and try again."})
            hit = lookup(self.db, q.get("q", ""))
            return self.send(200, hit) if hit else self.send(404, {"error": "No officer with that number."})
        if url.path == "/admin":
            if not self.admin_password:
                return self.send(404, {"error": "Not found"})
            if not self.authed():
                time.sleep(1)  # slow down password guessing
                return self.send(401, "Login required", "text/plain",
                                 [("WWW-Authenticate", 'Basic realm="CHECK POINT admin"')])
            return self.send(200, admin_page(self.db, norm(q.get("badge", ""))), "text/html; charset=utf-8",
                             [("Cache-Control", "no-store")])
        self.send(404, {"error": "Not found"})

    def do_POST(self):
        if self.path != "/api/report":
            return self.send(404, {"error": "Not found"})
        size = int(self.headers.get("Content-Length", 0))
        if size > 20_000:
            return self.send(413, {"error": "Report too large."})
        try:
            data = json.loads(self.rfile.read(size))
        except ValueError:
            return self.send(400, {"error": "Bad JSON."})
        if data.get("website"):  # honeypot: hidden field only bots fill in; pretend success
            return self.send(201, {"ok": True})
        if not self.reports.allow(self.ip()):
            return self.send(429, {"error": "Too many reports from this connection. Try again in an hour."})
        err = add_report(self.db, data)
        self.send(400, {"error": err}) if err else self.send(201, {"ok": True})


def test():
    db = connect(":memory:")
    db.execute("INSERT INTO officers VALUES('AP12345','T','ASP','NPF','S','active')")
    for spelling in ("AP/No. 12345", "ap no 12345", "AP12345", "AP. No. 12-345"):
        assert norm(spelling) == "AP12345", spelling
    assert norm("F/No. 123456") == "F123456"
    assert lookup(db, "AP/No.12345")["reports"] == 0
    assert lookup(db, "nope") is None
    ok = {"badge": "AP/No. 12345", "incident_date": "2026-01-01", "location": "Lekki", "description": "x" * 25}
    assert add_report(db, ok) is None
    assert lookup(db, "AP12345")["reports"] == 1
    assert add_report(db, {**ok, "incident_date": "2999-01-01"})
    assert add_report(db, {**ok, "description": "short"})
    assert add_report(db, {**ok, "badge": "  "})
    assert add_report(db, {**ok, "badge": "ZZ9"}) is None  # unverified numbers still reportable
    assert db.execute("SELECT verified FROM reports WHERE badge='ZZ9'").fetchone()[0] == 0

    rl = RateLimit(2, 60)
    assert rl.allow("a", 0) and rl.allow("a", 1) and not rl.allow("a", 2)
    assert rl.allow("b", 2)          # other IPs unaffected
    assert rl.allow("a", 61)         # window slides

    db.execute("INSERT INTO reports(badge,verified,incident_date,location,description) VALUES('X',0,'2026-01-01','<script>','d')")
    page = admin_page(db)
    assert "<script>" not in page and "&lt;script&gt;" in page
    print("ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["test"]:
        test()
    else:
        Handler.db = connect(os.environ.get("DB_PATH", HERE / "checkpoint.db"))
        Handler.admin_password = os.environ.get("ADMIN_PASSWORD", "")
        Handler.trust_proxy = os.environ.get("TRUST_PROXY") == "1"
        if (HERE / "officers.csv").exists():
            print(f"loaded {load_csv(Handler.db, HERE / 'officers.csv')} officers")
        host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", 8000))
        print(f"CHECK POINT on http://{host}:{port}" + ("" if Handler.admin_password else " (admin disabled)"))
        ThreadingHTTPServer((host, port), Handler).serve_forever()
