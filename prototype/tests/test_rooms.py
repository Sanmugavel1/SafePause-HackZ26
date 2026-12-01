"""Demo rooms: two visitors clicking at once must not see or change each other's demo.
Run from prototype/:  python3 -m unittest -v tests.test_rooms"""
import http.cookiejar, json, os, socket, subprocess, sys, tempfile, time, unittest, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
KAMALA = dict(customer_id=1, name="Unknown Person", account="91827364550011", ifsc="XXXX0001",
              amount=480000, device=dict(on_call=True, caller_unknown=True, confirm_ms=40000))

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class Visitor:
    """A browser: keeps its own cookies, like a judge's laptop or phone."""
    def __init__(self, base):
        self.base = base
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, path):
        with self.op.open(self.base + path) as f:
            body = f.read()
            return json.loads(body) if path.startswith("/api/") else body

    def post(self, path, body, token=None):
        h = {"Content-Type": "application/json"}
        if token: h["Authorization"] = "Bearer " + token
        r = urllib.request.Request(self.base + path, data=json.dumps(body).encode(), headers=h)
        try:
            with self.op.open(r) as f: return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

class Rooms(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        port = free_port()
        env = dict(os.environ, PORT=str(port), SAFEPAUSE_DB=os.path.join(cls.tmp, "t.db"),
                   SAFEPAUSE_KEYS=os.path.join(cls.tmp, "keys"), DEMO_SPEED="60")
        cls.proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try: urllib.request.urlopen(cls.base + "/api/state"); break
            except Exception: time.sleep(.2)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate(); cls.proc.wait()

    def new_visitor(self):
        v = Visitor(self.base); v.get("/index.html"); return v

    def test_two_visitors_are_isolated(self):
        a, b = self.new_visitor(), self.new_visitor()
        ra, rb = a.get("/api/state")["room"], b.get("/api/state")["room"]
        self.assertNotEqual(ra, rb)
        self.assertNotEqual(ra, "default")
        code, r = a.post("/api/pay", KAMALA)
        self.assertIn(r["status"], ("paused", "held"))
        self.assertEqual(len(a.get("/api/state")["payments"]), 1)
        self.assertEqual(len(b.get("/api/state")["payments"]), 0, "visitor B must not see A's payment")
        b.post("/api/reset", {})                      # B's reset must not wipe A's demo
        self.assertEqual(len(a.get("/api/state")["payments"]), 1)

    def test_phone_joins_room_by_link(self):
        a = self.new_visitor()
        room = a.get("/api/state")["room"]
        a.post("/api/pay", KAMALA)
        phone = Visitor(self.base); phone.get(f"/contact.html?room={room}")
        s = phone.get("/api/state")
        self.assertEqual(s["room"], room)
        self.assertEqual(len(s["payments"]), 1)

    def test_officer_token_is_bound_to_its_room(self):
        a, b = self.new_visitor(), self.new_visitor()
        _, pay = a.post("/api/pay", KAMALA)
        _, login = b.post("/api/officer/login", dict(officer_id="OFF-101", pin="4821"))
        code, _ = a.post("/api/officer", dict(payment_id=pay["id"], action="stop"), token=login["token"])
        self.assertEqual(code, 401, "a login from another room must not act on this room's payment")

    def test_api_without_room_uses_default(self):
        s = json.loads(urllib.request.urlopen(self.base + "/api/state").read())
        self.assertEqual(s["room"], "default")

if __name__ == "__main__":
    unittest.main()
