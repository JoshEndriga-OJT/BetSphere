import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import server


class BetSphereApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        server.DB_PATH = Path(cls.temp.name) / "test.sqlite3"
        server.SESSIONS.clear(); server.init_db()
        with server.db() as con:
            con.execute("INSERT INTO users(email,username,name,password_hash,role) VALUES(?,?,?,?,?)", ("admin@test.local", "admin", "Admin", server.password_hash("Admin123!"), "admin"))
        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.App)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown(); cls.httpd.server_close(); cls.temp.cleanup()

    def request(self, path, payload=None, cookie=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method="POST" if payload is not None else "GET")
        if data: req.add_header("Content-Type", "application/json")
        if cookie: req.add_header("Cookie", cookie)
        try:
            with urllib.request.urlopen(req) as response:
                return response.status, json.loads(response.read() or b"{}"), response.headers.get("Set-Cookie", "")
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read()), ""

    def test_clean_initial_state(self):
        status, body, _ = self.request("/api/tournaments")
        self.assertEqual(status, 200); self.assertEqual(body["tournaments"], [])

    def test_bettor_registration_and_empty_views(self):
        status, body, cookie = self.request("/api/register", {"name": "Bettor", "username": "bettor", "password": "Bettor123!", "role": "bettor"})
        self.assertEqual(status, 200); self.assertEqual(body["user"]["role"], "bettor")
        status, body, _ = self.request("/api/bets", cookie=cookie)
        self.assertEqual(status, 200); self.assertEqual(body["bets"], [])
        status, body, _ = self.request("/api/transactions", cookie=cookie)
        self.assertEqual(status, 200); self.assertEqual(body["transactions"], [])

    def test_organizer_submission_and_admin_approval(self):
        status, body, organizer_cookie = self.request("/api/register", {"name": "Organizer", "username": "organizer", "password": "Organizer123!", "role": "organizer"})
        self.assertEqual(status, 200); self.assertEqual(body["user"]["role"], "organizer")
        payload = {"name": "Local Cup", "description": "A tournament", "sport": "Chess", "location": "Online", "start_date": "2027-01-01", "end_date": "2027-01-02", "participants": [{"name": "Player One", "type": "Player / Team"}], "rules": "Swiss", "markets": [{"label": "Winner", "odds": 2.0}]}
        status, body, _ = self.request("/api/organizer/tournaments", payload, organizer_cookie)
        self.assertEqual(status, 200)
        _, _, admin_cookie = self.request("/api/login", {"username": "admin", "password": "Admin123!"})
        status, body, _ = self.request("/api/admin/summary", cookie=admin_cookie)
        self.assertEqual(status, 200); self.assertEqual(body["stats"]["pending"], 1)
        status, _, _ = self.request("/api/admin/tournaments/action", {"tournament_id": body["tournaments"][0]["id"], "action": "approve"}, admin_cookie)
        self.assertEqual(status, 200)

    def test_role_boundaries(self):
        _, _, bettor_cookie = self.request("/api/register", {"name": "Second", "username": "second", "password": "Second123!", "role": "bettor"})
        status, _, _ = self.request("/api/admin/summary", cookie=bettor_cookie)
        self.assertEqual(status, 403)

    def test_profile_update_and_username_login(self):
        _, _, cookie = self.request("/api/register", {"name": "Profile User", "username": "profileuser", "password": "Profile123!", "role": "bettor"})
        status, body, _ = self.request("/api/profile", {"name": "Updated Name", "username": "updateduser", "current_password": "Profile123!", "new_password": "Updated123!"}, cookie)
        self.assertEqual(status, 200); self.assertEqual(body["user"]["username"], "updateduser"); self.assertEqual(body["user"]["name"], "Updated Name")
        status, body, _ = self.request("/api/login", {"username": "updateduser", "password": "Updated123!"})
        self.assertEqual(status, 200); self.assertEqual(body["user"]["name"], "Updated Name")


if __name__ == "__main__": unittest.main()
