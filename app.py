"""CHECK POINT — verify a police officer by badge/force number and file a report.

Run:   python3 app.py            -> http://localhost:8000
Test:  python3 app.py test
Data:  officers.csv (badge,name,rank,force,station,status) is loaded on every start.
"""
import csv, json, sqlite3, sys
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
DB = HERE / "checkpoint.db"
FIELDS = ("badge", "name", "rank", "force", "station", "status")


def norm(badge):
    # "ap 12-345" and "AP12345" are the same number
    return "".join(c for c in str(badge).upper() if c.isalnum())[:32]


def connect(path=DB):
    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS officers(
          badge TEXT PRIMARY KEY, name TEXT, rank TEXT, force TEXT, station TEXT,
          status TEXT CHECK(status IN ('active','suspended','retired','dismissed')));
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
        return "Badge/force number is required."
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


class Handler(BaseHTTPRequestHandler):
    db = None

    def send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            return self.send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if path == "/api/officer":
            q = dict(p.split("=", 1) for p in query.split("&") if "=" in p).get("q", "")
            from urllib.parse import unquote_plus
            hit = lookup(self.db, unquote_plus(q))
            return self.send(200, hit) if hit else self.send(404, {"error": "No officer with that number."})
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
        err = add_report(self.db, data)
        self.send(400, {"error": err}) if err else self.send(201, {"ok": True})


def test():
    db = connect(":memory:")
    db.execute("INSERT INTO officers VALUES('AP12345','T','Sgt','F','S','active')")
    assert norm("ap 12-345") == "AP12345"
    assert lookup(db, "ap-12345")["reports"] == 0
    assert lookup(db, "nope") is None
    ok = {"badge": "AP12345", "incident_date": "2026-01-01", "location": "Main St",
          "description": "x" * 25}
    assert add_report(db, ok) is None
    assert lookup(db, "AP12345")["reports"] == 1
    assert add_report(db, {**ok, "incident_date": "2999-01-01"})
    assert add_report(db, {**ok, "description": "short"})
    assert add_report(db, {**ok, "badge": "  "})
    assert add_report(db, {**ok, "badge": "ZZ9"}) is None  # unverified numbers still reportable
    assert db.execute("SELECT verified FROM reports WHERE badge='ZZ9'").fetchone()[0] == 0
    print("ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["test"]:
        test()
    else:
        Handler.db = connect()
        if (HERE / "officers.csv").exists():
            print(f"loaded {load_csv(Handler.db, HERE / 'officers.csv')} officers")
        print("CHECK POINT on http://localhost:8000")
        ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
