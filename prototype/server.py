"""
SafePause prototype server. Python 3 standard library only (no installs).

    python3 server.py            -> http://localhost:8600
    DEMO_SPEED=60 (default): 1 real second = 1 demo minute, so a 30-minute
    pause lasts 30 s and a 4-hour hold lasts 4 min in the video.

Screens:
    /                 demo stage (all four screens side by side, for the video)
    /app.html         customer's bank app (phone)
    /contact.html     trusted family member's phone
    /officer.html     bank officer console
    /pipeline.html    live pipeline log
    /dashboard.html   bank manager's dashboard
API:
    POST /api/pay            {customer_id, name, account, ifsc, amount, device:{...}}
    GET  /api/state          everything the screens need
    POST /api/officer        {payment_id, action: release|stop, note}
    POST /api/contact        {alert_id, answer: expected|not_expected|call_me}
    POST /api/reset          reseed the demo data
    POST /api/score          {customer_id, ...} -> score only, nothing stored (for integration tests)

Demo rooms: every browser gets its own private copy of the demo (cookie sp_room), so several judges can
    click at once. Add ?room=CODE to any page to join a room from another device. ROOMS=0 turns this off.

Security (HackZ'26, see engine/security.py):
    POST /api/officer/login  {officer_id, pin} -> {token}; /api/officer and /api/call need "Authorization: Bearer <token>"
    POST /api/contact        {link, answer}: link is the HMAC-signed one-time link from the family member's SMS
    GET  /api/inbox?contact_id=1   DEMO ONLY: stands in for the SMS gateway delivering links to the contact's phone
    GET  /api/audit/verify   re-checks the HMAC chain over the whole audit log
    DEMO_MODE=0 switches off reset / inbox / tamper and the other demo controls.
Demo officers: OFF-101 / PIN 4821 and OFF-102 / PIN 7356 (demo data only).
    Maker-checker: an officer release of Rs 2,00,000 or more needs a second, different officer to approve.
"""
import hashlib, json, os, re, secrets, sys, threading, time
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from engine import pipeline as P
from engine import security as SEC
DEMO_MODE = os.environ.get("DEMO_MODE", "1") == "1"
ROOMS_ON = os.environ.get("ROOMS", "1") == "1"   # private demo room per browser (see engine/pipeline.py)
ROOM_RE = re.compile(r"^[A-Za-z0-9]{4,24}$")
SESSIONS = {}          # sha256(token) -> (officer_id, expiry, room)

SCHEMA = """
drop table if exists customers; drop table if exists payees; drop table if exists payments;
drop table if exists trusted_contacts; drop table if exists alerts; drop table if exists events;
drop table if exists fd_events; drop table if exists credits; drop table if exists risk_list;
create table customers(id integer primary key, name text, age int, city text, balance real, fd_balance real,
  typical_amount real, pays_per_day real, confirm_ms_mean real, confirm_ms_sd real, language text);
create table payees(customer_id int, account text, name text, first_paid_ts real, primary key(customer_id, account));
create table payments(id text primary key, customer_id int, ts real, amount real, payee_name text, account text,
  ifsc text, is_new_payee int, score real, tier text, status text, reasons text, signals text, release_at real,
  rule text, resolved_by text, resolved_ts real, note text, release_req_by text, release_req_ts real);
create table trusted_contacts(id integer primary key, customer_id int, name text, relation text, phone text, added_ts real);
create table alerts(id integer primary key, payment_id text, contact_id int, ts real, status text, reply_ts real, exp real, fails int);
create table events(id integer primary key, ts real, kind text, payment_id text, msg text, data text, ms real, prev text, mac text);
create table fd_events(customer_id int, ts real, amount real);
create table credits(customer_id int, ts real, amount real, from_new int);
create table risk_list(account text primary key, reason text, ts real);
drop table if exists payee_intel;
create table payee_intel(account text primary key, opened_days int, credits_48h int, states int, note text);
drop table if exists officers;
create table officers(id text primary key, name text, pin_salt text, pin_hash text, fails int default 0, locked_until real default 0);
"""

def seed():
    c = P.conn()
    c.executescript(SCHEMA)
    day = 86400 / P.DEMO_SPEED
    t = time.time()
    # Fictional demo customers (no real people).
    c.execute("insert into customers values(1,'Kamala Ramanathan',74,'Chennai',1835000,0,2000,0.4,9000,4000,'Tamil')")
    c.execute("insert into customers values(2,'Rahul Srinivasan',29,'Coimbatore',265000,0,2500,1.2,6000,2500,'English')")
    c.execute("insert into trusted_contacts values(1,1,'Arun Ramanathan','Son','+91 9XXXX XXX21',?)", (t - 400 * day,))
    salt, h = SEC.hash_pin("4821")
    c.execute("insert into officers(id,name,pin_salt,pin_hash) values('OFF-101','Officer A (demo)',?,?)", (salt, h))
    salt, h = SEC.hash_pin("7356")
    c.execute("insert into officers(id,name,pin_salt,pin_hash) values('OFF-102','Officer B (demo)',?,?)", (salt, h))
    for k in [k for k, v in SESSIONS.items() if v[2] == P.current_room()]:   # log out this room's officers only
        del SESSIONS[k]
    # Kamala: fixed deposit of Rs 18 lakh closed yesterday (money now in savings), as in published digital-arrest cases
    c.execute("insert into fd_events values(1,?,1800000)", (t - 0.8 * day,))
    known = {1: [("Apollo Pharmacy Adyar", "50200011112222"), ("TNPDCL Electricity", "TNEB0042113"),
                 ("Lakshmi Milk Service", "33010455667"), ("Arun Ramanathan", "60110022334455")],
             2: [("Ravi House Owner", "91002003004"), ("Fresh Mart", "77880011223"), ("Mom", "40500600700")]}
    for cid, lst in known.items():
        for name, acc in lst:
            c.execute("insert into payees values(?,?,?,?)", (cid, acc, name, t - 200 * day))
    # a few past payments so the history is not empty
    import random
    random.seed(4)
    for cid, lst in known.items():
        for k in range(12):
            name, acc = random.choice(lst)
            ts = t - (5 + k * 2) * day
            amt = round(random.uniform(800, 3500), -1)
            c.execute("insert into payments(id,customer_id,ts,amount,payee_name,account,is_new_payee,score,tier,status,"
                      "reasons,signals) values(?,?,?,?,?,?,0,0.01,'low','paid','[]','{}')",
                      (f"OLD-{cid}-{k}", cid, ts, amt, name, acc))
    # Accounts already on a fraud-risk list (stands in for DoT FRI / MuleHunter-style feeds; demo data)
    c.execute("insert into risk_list values('39200178451226','Reported on NCRP twice in 7 days (demo)',?)", (t,))
    # What a receiving-account check could show (demo data; in practice from the receiving bank or a shared mule feed)
    for row in [("91827364550011", 11, 41, 9, "Most credits withdrawn within 30 minutes"),
                ("77120098345566", 6, 58, 12, "Most credits withdrawn within 30 minutes"),
                ("601100224411", 8, 126, 14, "Many small credits, then large transfers out"),
                ("5550001112", 2900, 3, 1, "Business current account, 8 years old")]:
        c.execute("insert into payee_intel values(?,?,?,?,?)", row)
    c.commit()
    P.log("system", None, "Demo data loaded: 2 customers, 1 trusted contact, 1 account on the risk list")

class H(SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=os.path.join(HERE, "web"), **k)

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        b = json.dumps(obj, default=float).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def _officer(self):
        auth = self.headers.get("Authorization", "")
        tok = auth[7:] if auth.startswith("Bearer ") else ""
        s = SESSIONS.get(SEC.token_hash(tok)) if tok else None
        if not s or s[1] < time.time() or s[2] != P.current_room():
            return None
        return s[0]

    def end_headers(self):
        if getattr(self, "_new_cookie", None):
            self.send_header("Set-Cookie", f"sp_room={self._new_cookie}; Path=/; Max-Age=86400; SameSite=Lax")
        super().end_headers()

    def _room(self):
        """?room=CODE joins a room (e.g. a judge's phone); otherwise the browser's cookie; a new page visit without
        one gets a fresh private room. API calls with no room use the shared default room (tests, scripts)."""
        self._new_cookie = None
        if not ROOMS_ON:
            return P.DEFAULT_ROOM
        u = urlparse(self.path)
        q = parse_qs(u.query).get("room", [""])[0]
        if ROOM_RE.match(q):
            self._new_cookie = q
            return q
        ck = SimpleCookie(self.headers.get("Cookie", "")).get("sp_room")
        if ck and ROOM_RE.match(ck.value):
            return ck.value
        if not u.path.startswith("/api/"):
            self._new_cookie = secrets.token_hex(3).upper()      # 6 characters, easy to read out
            return None                                          # created lazily on the first API call
        return P.DEFAULT_ROOM

    def do_GET(self):
        r = self._room()
        if r is None or not urlparse(self.path).path.startswith("/api/"):
            return super().do_GET()                              # static pages: no room work (keeps pings cheap)
        P.create_room(r, seed)
        P.touch(r)
        with P.room(r):
            return self._get()

    def do_POST(self):
        r = self._room() or P.DEFAULT_ROOM
        P.create_room(r, seed)
        P.touch(r)
        with P.room(r):
            return self._post()

    def _get(self):
        u = urlparse(self.path)
        if u.path == "/api/state":
            return self._json(dict(state(), room=P.current_room()))
        if u.path == "/api/audit/verify":
            with P.LOCK:
                v = SEC.verify_log(P.conn())
            P.log("audit", None, f"Audit check: {v['checked']} entries, HMAC chain intact" if v["ok"] else
                  f"Audit check FAILED at entry #{v['first_bad']}: {v['why']}")
            return self._json(v)
        if u.path == "/api/inbox":
            if not DEMO_MODE:
                return self._json(dict(error="not found"), 404)
            cid = int(parse_qs(u.query).get("contact_id", ["0"])[0])
            with P.LOCK:
                rows = P.conn().execute("select * from alerts where contact_id=? and status='sent'", (cid,)).fetchall()
                return self._json({str(r["id"]): P.reply_link(r) for r in rows})
        return self._json(dict(error="not found"), 404)

    def _post(self):
        try:
            b = self._body()
            if self.path == "/api/pay":
                return self._json(P.submit(int(b["customer_id"]), b))
            if self.path == "/api/officer/login":
                return self._login(b)
            if self.path in ("/api/officer", "/api/call"):
                oid = self._officer()
                if not oid:
                    P.log("security", b.get("payment_id"), f"Rejected officer action without a valid login ({self.path})")
                    return self._json(dict(ok=False, error="officer login required"), 401)
                if self.path == "/api/call":
                    P.log("officer", b["payment_id"], f"Officer {oid} called the customer on the registered number (recorded line)")
                    return self._json(dict(ok=True))
                if b.get("action") not in ("release", "stop"):
                    return self._json(dict(ok=False, error="unknown action"), 400)
                if b["action"] == "release":
                    return self._json(*P.officer_release(b["payment_id"], oid, b.get("note", "")))
                return self._json(P.resolve(b["payment_id"], "stop", f"bank officer {oid}", b.get("note", "")))
            if self.path == "/api/contact":
                r = P.contact_reply(b.get("link", ""), b.get("answer", ""))
                return self._json(r, 200 if r.get("ok") else 403)
            if self.path in ("/api/reset", "/api/credit", "/api/fd_break", "/api/contact/change", "/api/demo/tamper") and not DEMO_MODE:
                return self._json(dict(error="not found"), 404)
            if self.path == "/api/contact/change":
                with P.LOCK:
                    P.conn().execute("update trusted_contacts set name=?, relation=?, phone=?, added_ts=? where customer_id=?",
                                     (b["name"], b.get("relation", ""), b.get("phone", ""), time.time(), int(b["customer_id"])))
                    P.conn().commit()
                P.log("security", None, f"Trusted contact changed to {b['name']}: {P.COOL_OFF_H} h cooling-off starts")
                return self._json(dict(ok=True))
            if self.path == "/api/demo/tamper":
                # DEMO ONLY: plays an insider who edits the database directly, to show the audit check catching it
                with P.LOCK:
                    c = P.conn()
                    r = c.execute("select id,msg from events where msg like 'Rejected officer action%' order by id desc limit 1").fetchone() or \
                        c.execute("select id,msg from events where kind='stopped' order by id desc limit 1").fetchone() or \
                        c.execute("select id,msg from events order by id desc limit 1").fetchone()
                    c.execute("update events set msg=? where id=?", (b.get("msg", "Released by bank officer"), r["id"]))
                    c.commit()
                return self._json(dict(ok=True, edited_row=r["id"]))
            if self.path == "/api/reset":
                with P.LOCK:
                    seed()
                return self._json(dict(ok=True))
            if self.path == "/api/score":
                with P.LOCK:
                    cust = dict(P.conn().execute("select * from customers where id=?", (int(b["customer_id"]),)).fetchone())
                    x = P.build_signals(cust, b)
                    p, reasons = P.score(x)
                    tier, rule = P.decide(p, x, cust, float(b["amount"]))
                return self._json(dict(score=p, tier=tier, rule=rule, reasons=reasons, signals=x))
            if self.path == "/api/credit":
                with P.LOCK:
                    P.conn().execute("insert into credits values(?,?,?,1)", (int(b["customer_id"]), time.time(), float(b["amount"])))
                    P.conn().commit()
                P.log("system", None, f"Incoming credit Rs {float(b['amount']):,.0f} from an unknown account ({b.get('label', 'demo')})")
                return self._json(dict(ok=True))
            if self.path == "/api/fd_break":
                with P.LOCK:
                    P.conn().execute("insert into fd_events values(?,?,?)", (int(b["customer_id"]), time.time(), 0))
                    P.conn().commit()
                P.log("system", None, "Fixed deposit closed (demo control)")
                return self._json(dict(ok=True))
            self._json(dict(error="not found"), 404)
        except Exception as e:
            self._json(dict(error=str(e)), 500)

def _login_impl(b):
    oid, pin = str(b.get("officer_id", "")), str(b.get("pin", ""))
    with P.LOCK:
        c = P.conn()
        o = c.execute("select * from officers where id=?", (oid,)).fetchone()
        if not o:
            SEC.hash_pin(pin)                       # same work as a real check, so unknown IDs are not faster
            P.log("security", None, "Officer login failed (unknown ID)")
            return dict(ok=False, error="wrong ID or PIN"), 401
        if o["locked_until"] > time.time():
            P.log("security", None, f"Officer login refused: {oid} is locked")
            return dict(ok=False, error="locked, try later"), 423
        if not SEC.pin_ok(pin, o["pin_salt"], o["pin_hash"]):
            fails = o["fails"] + 1
            lock = time.time() + SEC.LOCK_SECONDS if fails >= SEC.MAX_FAILS else 0
            c.execute("update officers set fails=?, locked_until=? where id=?", (0 if lock else fails, lock, oid)); c.commit()
            P.log("security", None, f"Officer login failed for {oid}" + (f" ({SEC.MAX_FAILS} tries: locked 15 min)" if lock else ""))
            return dict(ok=False, error="wrong ID or PIN"), 401
        c.execute("update officers set fails=0 where id=?", (oid,)); c.commit()
    tok, h = SEC.new_session()
    SESSIONS[h] = (oid, time.time() + SEC.SESSION_SECONDS, P.current_room())
    P.log("security", None, f"Officer {oid} logged in (session 30 min)")
    return dict(ok=True, token=tok, officer=oid, name=o["name"]), 200

H._login = lambda self, b: self._json(*_login_impl(b))

def state():
    with P.LOCK:
        c = P.conn()
        q = lambda s, a=(): [dict(r) for r in c.execute(s, a).fetchall()]
        now = time.time()
        pays = q("select * from payments where id not like 'OLD-%' order by ts desc limit 50")
        for p in pays:
            p["reasons"] = json.loads(p["reasons"] or "[]"); p["signals"] = json.loads(p["signals"] or "{}")
            p["seconds_left"] = max(0, (p["release_at"] or 0) - now) if p["status"] in ("paused", "held") else 0
            p["demo_minutes_left"] = round(p["seconds_left"] * P.DEMO_SPEED / 60)
        return dict(
            now=now, demo_speed=P.DEMO_SPEED, t_med=P.MODEL["t_med"], t_high=P.MODEL["t_high"],
            customers=q("select * from customers"),
            payees=q("select * from payees"),
            contacts=q("select * from trusted_contacts"),
            alerts=q("select a.*, p.amount, p.payee_name, p.account, p.tier, p.status pay_status, p.customer_id "
                     "from alerts a join payments p on p.id=a.payment_id order by a.ts desc"),
            payments=pays,
            history=q("select * from payments where id like 'OLD-%' order by ts desc"),
            events=q("select * from events order by id desc limit 120"),
            risk_list=q("select * from risk_list"),
            intel=q("select * from payee_intel"),
            fd=q("select * from fd_events order by ts desc"))

if __name__ == "__main__":
    with P.room(P.DEFAULT_ROOM):
        seed()
    threading.Thread(target=P.timer_loop, daemon=True).start()
    port = int(os.environ.get("PORT", "8600"))
    print(f"SafePause prototype on http://localhost:{port}  (DEMO_SPEED={P.DEMO_SPEED})")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
