"""Attacks the running prototype and checks each defence. Run from prototype/:  python3 -m unittest -v tests.test_security"""
import json, os, socket, subprocess, sys, tempfile, time, unittest, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class Proto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.port = free_port()
        env = dict(os.environ, PORT=str(cls.port), SAFEPAUSE_DB=os.path.join(cls.tmp, "t.db"),
                   SAFEPAUSE_KEYS=os.path.join(cls.tmp, "keys"), DEMO_SPEED="60")
        cls.proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try: cls.get("/api/state"); break
            except Exception: time.sleep(.2)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate(); cls.proc.wait()

    @classmethod
    def req(cls, path, body=None, token=None):
        h = {"Content-Type": "application/json"}
        if token: h["Authorization"] = "Bearer " + token
        r = urllib.request.Request(f"http://127.0.0.1:{cls.port}{path}", data=None if body is None else json.dumps(body).encode(), headers=h)
        try:
            with urllib.request.urlopen(r) as f: return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    @classmethod
    def get(cls, path): return cls.req(path)[1]
    def post(self, path, body, token=None): return self.req(path, body, token)

    def setUp(self):
        self.post("/api/reset", {})

    def scam(self, amount=480000, account="91827364550011"):
        return self.post("/api/pay", dict(customer_id=1, name="RBI Safe Custody Acct", account=account, ifsc="XXXX0001",
                                          amount=amount, device=dict(on_call=True, caller_unknown=True, pasted=True, confirm_ms=4000)))[1]

    def login(self, oid="OFF-101", pin="4821"):
        return self.post("/api/officer/login", dict(officer_id=oid, pin=pin))[1]["token"]

    def alert(self):
        a = self.get("/api/state")["alerts"][0]
        return a, self.get("/api/inbox?contact_id=1")[str(a["id"])]

    # ---------------- family reply links
    def test_genuine_link_works_once(self):
        p = self.scam(); self.assertEqual(p["status"], "paused")
        a, link = self.alert()
        code, r = self.post("/api/contact", dict(link=link, answer="not_expected")); self.assertEqual(code, 200)
        code, r = self.post("/api/contact", dict(link=link, answer="expected"))      # replay
        self.assertEqual(code, 403); self.assertEqual(r["error"], "link already used")
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "held")     # still held, not released

    def test_old_style_alert_id_is_rejected(self):
        self.scam(); a, _ = self.alert()
        code, r = self.post("/api/contact", dict(alert_id=a["id"], answer="expected"))
        self.assertEqual(code, 403)
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "paused")

    def test_forged_signature_rejected_and_locks_after_3(self):
        self.scam(); a, link = self.alert()
        forged = link.rsplit(".", 1)[0] + ".AAAAAAAAAAAAAAAAAAAAAA"
        for _ in range(3):
            code, r = self.post("/api/contact", dict(link=forged, answer="expected"))
            self.assertEqual(code, 403); self.assertEqual(r["error"], "bad signature")
        st = self.get("/api/state")
        self.assertEqual(st["alerts"][0]["status"], "locked")
        self.assertEqual(st["payments"][0]["status"], "held")       # sent to an officer, not released
        code, r = self.post("/api/contact", dict(link=link, answer="expected"))   # real link no longer works either
        self.assertEqual(code, 403)

    def test_changed_expiry_breaks_signature(self):
        self.scam(); a, link = self.alert()
        aid, cid, exp, sig = link.split(".")
        code, r = self.post("/api/contact", dict(link=f"{aid}.{cid}.{int(exp) + 99999}.{sig}", answer="expected"))
        self.assertEqual((code, r["error"]), (403, "bad signature"))

    # ---------------- cooling-off on a changed trusted contact
    def test_new_contact_cannot_release(self):
        self.post("/api/contact/change", dict(customer_id=1, name="'Inspector' Sharma", relation="Friend", phone="+91 9XXXX XXX99"))
        p = self.scam()
        self.assertIn(p["tier"], ("high",))
        st = self.get("/api/state"); pay = st["payments"][0]
        self.assertIn("Trusted contact was changed", pay["rule"] or "")
        a, link = self.alert()
        self.post("/api/contact", dict(link=link, answer="expected"))
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "held")

    # ---------------- officer access
    def test_officer_action_needs_login(self):
        self.scam(); pid = self.get("/api/state")["payments"][0]["id"]
        code, r = self.post("/api/officer", dict(payment_id=pid, action="release"))
        self.assertEqual(code, 401)
        code, r = self.post("/api/officer", dict(payment_id=pid, action="release"), token="made-up-token")
        self.assertEqual(code, 401)
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "paused")
        code, r = self.post("/api/officer", dict(payment_id=pid, action="stop"), token=self.login())
        self.assertEqual(code, 200)
        st = self.get("/api/state")["payments"][0]
        self.assertEqual((st["status"], st["resolved_by"]), ("stopped", "bank officer OFF-101"))

    def test_wrong_pin_locks_after_5(self):
        for _ in range(5):
            code, _ = self.post("/api/officer/login", dict(officer_id="OFF-101", pin="0000")); self.assertEqual(code, 401)
        code, _ = self.post("/api/officer/login", dict(officer_id="OFF-101", pin="4821"))
        self.assertEqual(code, 423)        # right PIN refused while locked

    # ---------------- maker-checker (dual control on large releases)
    def test_large_release_needs_second_officer(self):
        self.scam(480000); pid = self.get("/api/state")["payments"][0]["id"]
        t1, t2 = self.login(), self.login("OFF-102", "7356")
        code, r = self.post("/api/officer", dict(payment_id=pid, action="release"), token=t1)
        self.assertEqual((code, r.get("pending")), (202, True))
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "paused")     # no money moved
        code, r = self.post("/api/officer", dict(payment_id=pid, action="release"), token=t1)
        self.assertEqual(code, 403)                                                      # cannot approve own request
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "paused")
        code, r = self.post("/api/officer", dict(payment_id=pid, action="release"), token=t2)
        self.assertEqual(code, 200)
        st = self.get("/api/state")["payments"][0]
        self.assertEqual(st["status"], "paid")
        self.assertIn("OFF-101", st["resolved_by"]); self.assertIn("OFF-102", st["resolved_by"])

    def test_small_release_needs_one_officer(self):
        p = self.scam(150000, account="39200178451226"); self.assertIn(p["status"], ("paused", "held"))   # risk-listed payee: always held
        pid = self.get("/api/state")["payments"][0]["id"]
        code, r = self.post("/api/officer", dict(payment_id=pid, action="release"), token=self.login())
        self.assertEqual(code, 200)
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "paid")

    def test_stop_needs_one_officer_even_after_release_request(self):
        self.scam(480000); pid = self.get("/api/state")["payments"][0]["id"]
        t1 = self.login()
        self.assertEqual(self.post("/api/officer", dict(payment_id=pid, action="release"), token=t1)[0], 202)
        code, r = self.post("/api/officer", dict(payment_id=pid, action="stop"), token=t1)
        self.assertEqual(code, 200)
        self.assertEqual(self.get("/api/state")["payments"][0]["status"], "stopped")

    # ---------------- audit log
    def test_audit_chain_detects_edit(self):
        self.scam(); a, link = self.alert()
        self.post("/api/contact", dict(link=link, answer="not_expected"))
        pid = self.get("/api/state")["payments"][0]["id"]
        self.post("/api/officer", dict(payment_id=pid, action="stop"), token=self.login())
        v = self.get("/api/audit/verify"); self.assertTrue(v["ok"]); self.assertGreater(v["checked"], 10)
        r = self.post("/api/demo/tamper", {})[1]
        v = self.get("/api/audit/verify")
        self.assertFalse(v["ok"]); self.assertEqual(v["first_bad"], r["edited_row"])

    def test_genuine_payment_unaffected(self):
        p = self.post("/api/pay", dict(customer_id=2, name="Fresh Mart", account="77880011223", amount=900, device={}))[1]
        self.assertEqual(p["status"], "paid")

if __name__ == "__main__":
    unittest.main()
