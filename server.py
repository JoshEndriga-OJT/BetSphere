from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).parent
DEFAULT_DB = Path("/tmp/betsphere.sqlite3") if os.environ.get("VERCEL") else ROOT / "betsphere.sqlite3"
DB_PATH = Path(os.environ.get("BETSPHERE_DB", DEFAULT_DB))
HOST = os.environ.get("BETSPHERE_HOST", "127.0.0.1")
PORT = int(os.environ.get("BETSPHERE_PORT", "8080"))
SESSIONS: dict[str, dict] = {}

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('bettor','organizer','admin')),
 balance REAL NOT NULL DEFAULT 0, deposit_limit REAL, status TEXT NOT NULL DEFAULT 'active',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS tournaments(
 id INTEGER PRIMARY KEY, organizer_id INTEGER REFERENCES users(id), name TEXT NOT NULL,
 description TEXT NOT NULL, sport TEXT NOT NULL, location TEXT NOT NULL, start_date TEXT NOT NULL,
 end_date TEXT NOT NULL, participants TEXT NOT NULL, rules TEXT NOT NULL, markets_json TEXT NOT NULL,
 image_url TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
 rejection_reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS bets(
 id INTEGER PRIMARY KEY, bettor_id INTEGER NOT NULL REFERENCES users(id), tournament_id INTEGER NOT NULL REFERENCES tournaments(id),
 stake REAL NOT NULL, potential_return REAL NOT NULL, selection TEXT NOT NULL, odds REAL NOT NULL,
 status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, settled_at TEXT
);
CREATE TABLE IF NOT EXISTS transactions(
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), kind TEXT NOT NULL,
 amount REAL NOT NULL, status TEXT NOT NULL DEFAULT 'completed', note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_logs(
 id INTEGER PRIMARY KEY, actor_id INTEGER REFERENCES users(id), action TEXT NOT NULL, detail TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


@contextlib.contextmanager
def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        yield con
        con.commit()
    finally:
        con.close()


def init_db():
    with db() as con:
        con.executescript(SCHEMA)
        columns = {row[1] for row in con.execute("PRAGMA table_info(users)")}
        if "username" not in columns:
            con.execute("ALTER TABLE users ADD COLUMN username TEXT")
            con.execute("UPDATE users SET username=LOWER(email) WHERE username IS NULL OR username='' ")
        con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)")


def ensure_demo_accounts():
    """Create the three local test accounts without creating business data."""
    accounts = (("user", "Demo Bettor", "bettor"), ("org", "Demo Organizer", "organizer"), ("admin", "Demo Administrator", "admin"))
    with db() as con:
        for username, name, role in accounts:
            con.execute("INSERT OR IGNORE INTO users(email,username,name,password_hash,role) VALUES(?,?,?,?,?)", (username, username, name, password_hash("pass123"), role))


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 180_000)
    return f"{salt.hex()}${digest.hex()}"


def password_ok(password: str, encoded: str) -> bool:
    try:
        salt, digest = encoded.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 180_000).hex()
        return hmac.compare_digest(actual, digest)
    except (ValueError, TypeError):
        return False


def public_user(row):
    return {"id": row["id"], "username": row["username"], "name": row["name"], "role": row["role"], "balance": row["balance"], "deposit_limit": row["deposit_limit"], "status": row["status"]}


def public_tournament(row):
    data = dict(row)
    try:
        data["markets"] = json.loads(data.pop("markets_json"))
    except (TypeError, json.JSONDecodeError):
        data["markets"] = []
    raw_participants = data["participants"]
    try:
        data["participants"] = json.loads(raw_participants)
    except (TypeError, json.JSONDecodeError):
        data["participants"] = ([{"name": raw_participants, "type": "Player / Team"}]
                                 if str(raw_participants or "").strip() else [])
    return data


def json_body(handler):
    length = int(handler.headers.get("Content-Length", "0"))
    if length > 1_000_000: raise ValueError("Request too large")
    raw = handler.rfile.read(length) if length else b"{}"
    return json.loads(raw.decode())


class App(BaseHTTPRequestHandler):
    server_version = "BetSphere/2.0"

    def send_json(self, payload, status=200):
        data = json.dumps(payload).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "null"); self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def send_file(self, path):
        data = Path(path).read_bytes()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204); self.send_header("Access-Control-Allow-Origin", "null"); self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Headers", "Content-Type"); self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,OPTIONS"); self.end_headers()

    def session_user(self):
        cookie = SimpleCookie(self.headers.get("Cookie", "")); token = cookie.get("session")
        if not token or token.value not in SESSIONS: return None
        with db() as con: return con.execute("SELECT * FROM users WHERE id=?", (SESSIONS[token.value]["user_id"],)).fetchone()

    def require(self, roles=None):
        user = self.session_user()
        if not user: self.send_json({"error": "Authentication required"}, 401); return None
        if user["status"] != "active": self.send_json({"error": "Account is suspended"}, 403); return None
        if roles and user["role"] not in roles: self.send_json({"error": "You do not have permission for this action"}, 403); return None
        return user

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"): return self.send_file(ROOT / "index.html")
        if path == "/portal.html": return self.send_file(ROOT / "portal.html")
        if path == "/api/me":
            user = self.session_user(); return self.send_json({"user": public_user(user) if user else None})
        if path == "/api/tournaments":
            with db() as con: rows = con.execute("SELECT * FROM tournaments WHERE status='approved' ORDER BY start_date,id").fetchall()
            return self.send_json({"tournaments": [public_tournament(r) for r in rows]})
        if path == "/api/bets": return self.bets()
        if path == "/api/transactions": return self.transactions()
        if path == "/api/organizer/tournaments": return self.organizer_tournaments()
        if path == "/api/admin/summary": return self.admin_summary()
        if path == "/api/admin/audit": return self.admin_audit()
        self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        try: body = json_body(self)
        except (ValueError, json.JSONDecodeError): return self.send_json({"error": "Invalid JSON"}, 400)
        routes = {"/api/register": self.register, "/api/login": self.login, "/api/logout": self.logout, "/api/deposit": self.deposit,
                  "/api/withdraw": self.withdraw, "/api/limits": self.limits, "/api/bets": self.place_bet,
                  "/api/organizer/tournaments": self.create_tournament, "/api/organizer/tournaments/edit": self.edit_tournament, "/api/admin/tournaments/action": self.tournament_action, "/api/profile": self.update_profile,
                  "/api/admin/settle": self.settle, "/api/admin/users/action": self.user_action}
        if path in routes: return routes[path](body)
        self.send_json({"error": "Not found"}, 404)

    def start_session(self, uid):
        token = secrets.token_urlsafe(32); SESSIONS[token] = {"user_id": uid, "created": time.time()}
        with db() as con: user = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        data = json.dumps({"user": public_user(user)}).encode(); self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "null"); self.send_header("Access-Control-Allow-Credentials", "true"); self.send_header("Set-Cookie", f"session={token}; HttpOnly; SameSite=Lax; Path=/"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def register(self, body):
        role = body.get("role", "bettor"); username = str(body.get("username", "")).strip().lower(); name = str(body.get("name", "")).strip(); password = str(body.get("password", "")); email = str(body.get("email", "")).strip().lower() or f"{username}@local.invalid"
        if role not in ("bettor", "organizer") or not name or not username.replace("_", "").replace("-", "").isalnum() or len(username) < 3 or len(password) < 8: return self.send_json({"error": "Choose Bettor or Organizer; provide a valid username and password of at least 8 characters"}, 400)
        try:
            with db() as con: cur = con.execute("INSERT INTO users(email,username,name,password_hash,role) VALUES(?,?,?,?,?)", (email, username, name, password_hash(password), role)); uid = cur.lastrowid
        except sqlite3.IntegrityError: return self.send_json({"error": "Email already registered"}, 409)
        return self.start_session(uid)

    def login(self, body):
        with db() as con: user = con.execute("SELECT * FROM users WHERE username=?", (str(body.get("username", body.get("email", ""))).strip().lower(),)).fetchone()
        if not user or not password_ok(str(body.get("password", "")), user["password_hash"]): return self.send_json({"error": "Invalid email or password"}, 401)
        return self.start_session(user["id"])

    def update_profile(self, body):
        user = self.require()
        if not user: return
        name = str(body.get("name", "")).strip(); username = str(body.get("username", "")).strip().lower(); new_password = str(body.get("new_password", "")); current_password = str(body.get("current_password", ""))
        if not name or not username or not username.replace("_", "").replace("-", "").isalnum() or len(username) < 3: return self.send_json({"error": "Provide a valid name and username"}, 400)
        if new_password and (len(new_password) < 8 or not password_ok(current_password, user["password_hash"])): return self.send_json({"error": "Current password is required to set a new password of at least 8 characters"}, 400)
        try:
            with db() as con:
                if new_password:
                    con.execute("UPDATE users SET name=?,username=?,password_hash=? WHERE id=?", (name, username, password_hash(new_password), user["id"]))
                else:
                    con.execute("UPDATE users SET name=?,username=? WHERE id=?", (name, username, user["id"]))
                con.execute("INSERT INTO audit_logs(actor_id,action,detail) VALUES(?,?,?)", (user["id"], "update_profile", f"User {user['id']} updated profile"))
        except sqlite3.IntegrityError: return self.send_json({"error": "That username is already in use"}, 409)
        with db() as con: fresh = con.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
        return self.send_json({"user": public_user(fresh)})

    def logout(self, _body):
        cookie = SimpleCookie(self.headers.get("Cookie", "")); token = cookie.get("session")
        if token: SESSIONS.pop(token.value, None)
        self.send_response(200); self.send_header("Access-Control-Allow-Origin", "null"); self.send_header("Access-Control-Allow-Credentials", "true"); self.send_header("Set-Cookie", "session=; Max-Age=0; Path=/"); self.send_header("Content-Length", "0"); self.end_headers()

    def bets(self):
        user = self.require(["bettor"])
        if not user: return
        with db() as con: rows = con.execute("SELECT b.*,t.name tournament_name FROM bets b JOIN tournaments t ON t.id=b.tournament_id WHERE bettor_id=? ORDER BY b.id DESC", (user["id"],)).fetchall()
        return self.send_json({"bets": [dict(r) for r in rows]})

    def transactions(self):
        user = self.require(["bettor"])
        if not user: return
        with db() as con: rows = con.execute("SELECT * FROM transactions WHERE user_id=? ORDER BY id DESC", (user["id"],)).fetchall()
        return self.send_json({"transactions": [dict(r) for r in rows]})

    def deposit(self, body):
        user = self.require(["bettor"])
        if not user: return
        amount = float(body.get("amount", 0))
        if amount <= 0: return self.send_json({"error": "Enter a positive amount"}, 400)
        with db() as con:
            con.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, user["id"])); con.execute("INSERT INTO transactions(user_id,kind,amount,note) VALUES(?,?,?,?)", (user["id"], "deposit", amount, "Demo wallet credit")); con.commit()
        return self.send_json({"ok": True})

    def withdraw(self, body):
        user = self.require(["bettor"])
        if not user: return
        amount = float(body.get("amount", 0))
        with db() as con:
            fresh = con.execute("SELECT balance FROM users WHERE id=?", (user["id"],)).fetchone()["balance"]
            if amount <= 0 or amount > fresh: return self.send_json({"error": "Withdrawal exceeds available balance"}, 400)
            con.execute("UPDATE users SET balance=balance-? WHERE id=?", (amount, user["id"])); con.execute("INSERT INTO transactions(user_id,kind,amount,status,note) VALUES(?,?,?,?,?)", (user["id"], "withdrawal", -amount, "pending", "Demo withdrawal request")); con.commit()
        return self.send_json({"ok": True, "status": "pending"})

    def limits(self, body):
        user = self.require(["bettor"])
        if not user: return
        limit = body.get("deposit_limit"); limit = float(limit) if limit not in (None, "") else None
        if limit is not None and limit < 0: return self.send_json({"error": "Limit cannot be negative"}, 400)
        with db() as con: con.execute("UPDATE users SET deposit_limit=? WHERE id=?", (limit, user["id"])); con.commit()
        return self.send_json({"ok": True})

    def place_bet(self, body):
        user = self.require(["bettor"])
        if not user: return
        tid = int(body.get("tournament_id", 0)); stake = float(body.get("stake", 0)); selection = str(body.get("selection", "")).strip(); odds = float(body.get("odds", 0))
        with db() as con:
            tournament = con.execute("SELECT * FROM tournaments WHERE id=? AND status='approved'", (tid,)).fetchone(); fresh = con.execute("SELECT balance FROM users WHERE id=?", (user["id"],)).fetchone()["balance"]
            if not tournament: return self.send_json({"error": "Tournament is unavailable"}, 400)
            if stake <= 0 or not selection or odds <= 1: return self.send_json({"error": "Stake, selection, and valid odds are required"}, 400)
            if stake > fresh: return self.send_json({"error": "Insufficient balance"}, 400)
            potential = stake * odds; cur = con.execute("INSERT INTO bets(bettor_id,tournament_id,stake,potential_return,selection,odds) VALUES(?,?,?,?,?,?)", (user["id"], tid, stake, potential, selection, odds)); con.execute("UPDATE users SET balance=balance-? WHERE id=?", (stake, user["id"])); con.execute("INSERT INTO transactions(user_id,kind,amount,note) VALUES(?,?,?,?)", (user["id"], "bet", -stake, f"Bet #{cur.lastrowid}")); con.commit()
        return self.send_json({"ok": True, "bet_id": cur.lastrowid, "potential_return": potential})

    def create_tournament(self, body):
        user = self.require(["organizer"])
        if not user: return
        required = ["name", "description", "sport", "location", "start_date", "end_date", "participants", "rules"]
        if any(not str(body.get(k, "")).strip() for k in required): return self.send_json({"error": "All tournament fields are required"}, 400)
        participants = body.get("participants") or []
        markets = body.get("markets") or []
        if not isinstance(participants, list) or not participants or any(not str(p.get("name", "")).strip() for p in participants if isinstance(p, dict)):
            return self.send_json({"error": "Add at least one participant name or esports organization"}, 400)
        if not isinstance(markets, list) or not markets or any(not isinstance(m, dict) or not str(m.get("label", "")).strip() or float(m.get("odds", 0)) <= 1 for m in markets):
            return self.send_json({"error": "Add at least one market with valid odds"}, 400)
        with db() as con:
            cur = con.execute("INSERT INTO tournaments(organizer_id,name,description,sport,location,start_date,end_date,participants,rules,markets_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (user["id"], body["name"], body["description"], body["sport"], body["location"], body["start_date"], body["end_date"], json.dumps(participants), body["rules"], json.dumps(markets))); con.execute("INSERT INTO audit_logs(actor_id,action,detail) VALUES(?,?,?)", (user["id"], "submit_tournament", f"Tournament {cur.lastrowid}")); con.commit()
        return self.send_json({"ok": True, "tournament_id": cur.lastrowid})

    def edit_tournament(self, body):
        user = self.require(["organizer"])
        if not user: return
        tid = int(body.get("tournament_id", 0)); participants = body.get("participants") or []; markets = body.get("markets") or []
        if not isinstance(participants, list) or not participants or not isinstance(markets, list) or not markets:
            return self.send_json({"error": "Participants and markets are required"}, 400)
        with db() as con:
            tournament = con.execute("SELECT * FROM tournaments WHERE id=? AND organizer_id=?", (tid, user["id"])).fetchone()
            if not tournament: return self.send_json({"error": "Tournament not found or not owned by you"}, 404)
            if tournament["status"] not in ("pending", "rejected"): return self.send_json({"error": "Only pending or rejected tournaments can be edited"}, 400)
            fields = ["name", "description", "sport", "location", "start_date", "end_date", "rules"]
            if any(not str(body.get(k, "")).strip() for k in fields): return self.send_json({"error": "All tournament fields are required"}, 400)
            con.execute("UPDATE tournaments SET name=?,description=?,sport=?,location=?,start_date=?,end_date=?,participants=?,rules=?,markets_json=?,status='pending',rejection_reason='' WHERE id=?", (*[body[k] for k in fields], json.dumps(participants), json.dumps(markets), tid)); con.execute("INSERT INTO audit_logs(actor_id,action,detail) VALUES(?,?,?)", (user["id"], "resubmit_tournament", f"Tournament {tid}")); con.commit()
        return self.send_json({"ok": True})

    def organizer_tournaments(self):
        user = self.require(["organizer"])
        if not user: return
        with db() as con: rows = con.execute("SELECT * FROM tournaments WHERE organizer_id=? ORDER BY id DESC", (user["id"],)).fetchall()
        return self.send_json({"tournaments": [public_tournament(r) for r in rows]})

    def tournament_action(self, body):
        user = self.require(["admin"])
        if not user: return
        tid = int(body.get("tournament_id", 0)); action = body.get("action"); allowed = {"approve": "approved", "reject": "rejected", "suspend": "suspended", "archive": "archived", "publish": "approved"}
        if action not in allowed and action != "delete": return self.send_json({"error": "Invalid tournament action"}, 400)
        if action == "delete":
            with db() as con: con.execute("DELETE FROM tournaments WHERE id=?", (tid,)); con.execute("INSERT INTO audit_logs(actor_id,action,detail) VALUES(?,?,?)", (user["id"], "tournament_delete", f"Tournament {tid}")); con.commit()
        else:
            with db() as con: con.execute("UPDATE tournaments SET status=?,rejection_reason=? WHERE id=?", (allowed[action], str(body.get("reason", "")), tid)); con.execute("INSERT INTO audit_logs(actor_id,action,detail) VALUES(?,?,?)", (user["id"], f"tournament_{action}", f"Tournament {tid}")); con.commit()
        return self.send_json({"ok": True})

    def settle(self, body):
        user = self.require(["admin"])
        if not user: return
        bid = int(body.get("bet_id", 0)); status = body.get("status")
        if status not in ("won", "lost", "cancelled"): return self.send_json({"error": "Invalid settlement status"}, 400)
        with db() as con:
            bet = con.execute("SELECT * FROM bets WHERE id=? AND status='open'", (bid,)).fetchone()
            if not bet: return self.send_json({"error": "Open bet not found"}, 404)
            payout = bet["potential_return"] if status == "won" else bet["stake"] if status == "cancelled" else 0
            con.execute("UPDATE bets SET status=?,settled_at=CURRENT_TIMESTAMP WHERE id=?", (status, bid)); con.execute("UPDATE users SET balance=balance+? WHERE id=?", (payout, bet["bettor_id"])); con.execute("INSERT INTO transactions(user_id,kind,amount,note) VALUES(?,?,?,?)", (bet["bettor_id"], "settlement", payout, f"Bet #{bid} {status}")); con.execute("INSERT INTO audit_logs(actor_id,action,detail) VALUES(?,?,?)", (user["id"], "settle_bet", f"Bet {bid}: {status}")); con.commit()
        return self.send_json({"ok": True, "payout": payout})

    def user_action(self, body):
        user = self.require(["admin"])
        if not user: return
        uid = int(body.get("user_id", 0)); action = body.get("action")
        if action not in ("suspend", "reactivate", "warn", "delete"): return self.send_json({"error": "Invalid account action"}, 400)
        with db() as con:
            if action == "delete": con.execute("DELETE FROM users WHERE id=? AND role!='admin'", (uid,))
            elif action == "warn": pass
            else: con.execute("UPDATE users SET status=? WHERE id=? AND role!='admin'", ("suspended" if action == "suspend" else "active", uid))
            con.execute("INSERT INTO audit_logs(actor_id,action,detail) VALUES(?,?,?)", (user["id"], f"user_{action}", f"User {uid}")); con.commit()
        return self.send_json({"ok": True})

    def admin_summary(self):
        user = self.require(["admin"])
        if not user: return
        with db() as con:
            stats = {"bettors": con.execute("SELECT COUNT(*) n FROM users WHERE role='bettor'").fetchone()["n"], "organizers": con.execute("SELECT COUNT(*) n FROM users WHERE role='organizer'").fetchone()["n"], "tournaments": con.execute("SELECT COUNT(*) n FROM tournaments").fetchone()["n"], "pending": con.execute("SELECT COUNT(*) n FROM tournaments WHERE status='pending'").fetchone()["n"], "bets": con.execute("SELECT COUNT(*) n FROM bets").fetchone()["n"]}
            users = [public_user(r) for r in con.execute("SELECT * FROM users WHERE role!='admin' ORDER BY id DESC").fetchall()]
            tournaments = [public_tournament(r) for r in con.execute("SELECT * FROM tournaments ORDER BY id DESC").fetchall()]
            bets = [dict(r) for r in con.execute("SELECT b.*,u.email,t.name tournament_name FROM bets b JOIN users u ON u.id=b.bettor_id JOIN tournaments t ON t.id=b.tournament_id ORDER BY b.id DESC").fetchall()]
        return self.send_json({"stats": stats, "users": users, "tournaments": tournaments, "bets": bets})

    def admin_audit(self):
        user = self.require(["admin"])
        if not user: return
        with db() as con: rows = [dict(r) for r in con.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()]
        return self.send_json({"logs": rows})

    def log_message(self, fmt, *args): pass


handler = App

if os.environ.get("VERCEL"):
    init_db()
    ensure_demo_accounts()

if __name__ == "__main__":
    init_db()
    ensure_demo_accounts()
    print(f"BetSphere running at http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), App).serve_forever()
