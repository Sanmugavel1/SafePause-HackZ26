"""
SafePause decision pipeline.

  payment request  ->  1 build signals  ->  2 risk score  ->  3 decide tier
                   ->  4 act (pay / silent pause / hold)  ->  5 alert family + open officer case
                   ->  6 outcome (release / stop and return money)  ->  audit log

The risk score is the same logistic model trained in ../../sim/evaluate.py
(weights in model.json). The AI never moves or permanently blocks money: a
pause always ends in release unless a person (family member or bank officer)
says stop.
"""
import json, math, os, sqlite3, threading, time, uuid
from contextlib import contextmanager
from engine import security as SEC

HERE = os.path.dirname(__file__)
MODEL = json.load(open(os.path.join(HERE, "model.json")))
F = list(MODEL["std_weights"].keys())
DEMO_SPEED = float(os.environ.get("DEMO_SPEED", "60"))   # 60 = one real second is one demo minute
PAUSE_MIN, HOLD_MIN = 30, 240
COOL_OFF_H = 72          # hours a new or changed trusted contact cannot release a payment
MAX_LINK_FAILS = 3
DUAL_CONTROL_MIN = 200000   # officer release at or above this amount needs a second officer (maker-checker)
DB_PATH = os.environ.get("SAFEPAUSE_DB", os.path.join(HERE, "..", "safepause.db"))
LOCK = threading.RLock()

REASON_TEXT = {
    "log_amt_ratio": "Amount is {x:.0f} times this customer's usual payment",
    "new_payee": "First payment to this account",
    "frac_balance": "Uses {p:.0f}% of the available balance",
    "fd_break_72h": "Fixed deposit closed in the last 72 hours",
    "new_payee_pays_72h": "{n:.0f} payments to new accounts in the last 72 hours",
    "outflow_72h": "Money going out much faster than usual",
    "rising_new": "Each payment to new accounts is bigger than the last",
    "on_call": "Customer is on a phone or video call",
    "call_unknown": "Call is with a number not in contacts",
    "remote_app": "Screen-sharing or remote-access app is open",
    "pasted": "Account details were pasted, not typed",
    "hesitation": "Customer took much longer than usual to confirm",
    "credit_new_14d": "Received a small credit from an unknown source recently",
    "payee_flag": "Receiving account is on a fraud-risk list",
    "senior70": "Customer is 70 or older",
    "night": "Payment made late at night",
    "x_new_unknown_call": "New account while on a call with an unknown number",
    "x_fd_new": "Fixed deposit closed, then a new account paid",
    "x_amt_new": "Large amount to a new account",
    "band_3_10x": "Amount is 3 to 10 times the usual payment",
    "band_10_30x": "Amount is 10 to 30 times the usual payment",
    "band_30_100x": "Amount is 30 to 100 times the usual payment",
    "band_100x_plus": "Amount is over 100 times the usual payment",
    "amt_ge_50k": "Amount is Rs 50,000 or more",
    "amt_ge_2L": "Amount is Rs 2 lakh or more",
    "x_new_big": "Large amount (10x usual or more) to a new account",
}

def now():
    return time.time()

def db():
    con = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
    con.row_factory = sqlite3.Row
    return con

# ---------------------------------------------------------------- demo rooms
# Each visitor (browser) gets a private in-memory copy of the demo, so judges clicking at the same time never
# see each other's payments. The "default" room is the on-disk database (tests, benchmarks, API callers).
DEFAULT_ROOM = "default"
ROOM_TTL = float(os.environ.get("ROOM_TTL_MIN", "120")) * 60     # idle rooms are dropped after this
MAX_ROOMS = int(os.environ.get("MAX_ROOMS", "100"))
ROOMS = {}                       # name -> {"con": sqlite3.Connection, "last": last-used time}
_CUR = threading.local()

def current_room():
    return getattr(_CUR, "room", DEFAULT_ROOM)

@contextmanager
def room(name):
    """Run the block against one room's database (per thread)."""
    prev = current_room()
    _CUR.room = name
    try:
        yield
    finally:
        _CUR.room = prev

def room_exists(name):
    return name in ROOMS

def touch(name):
    with LOCK:
        if name in ROOMS:
            ROOMS[name]["last"] = now()

def _open_room(name):
    if name == DEFAULT_ROOM:
        con = db()
    else:
        con = sqlite3.connect(":memory:", check_same_thread=False)
        con.row_factory = sqlite3.Row
        others = [r for r in ROOMS if r != DEFAULT_ROOM]
        if len(others) >= MAX_ROOMS:              # full: drop the least recently used visitor room
            drop_room(min(others, key=lambda r: ROOMS[r]["last"]))
    ROOMS[name] = dict(con=con, last=now())
    return con

def drop_room(name):
    with LOCK:
        e = ROOMS.pop(name, None)
        if e:
            e["con"].close()

def drop_idle_rooms():
    with LOCK:
        for r in [r for r, e in ROOMS.items() if r != DEFAULT_ROOM and now() - e["last"] > ROOM_TTL]:
            drop_room(r)

def create_room(name, seed_fn):
    """Open a fresh room and fill it with demo data. Returns True if it was new."""
    with LOCK:
        if name in ROOMS:
            return False
        _open_room(name)
        with room(name):
            seed_fn()
        return True

def conn():
    with LOCK:
        name = current_room()
        e = ROOMS.get(name)
        if e:
            return e["con"]
        if name == DEFAULT_ROOM:
            return _open_room(name)
        raise KeyError(f"demo room {name} has expired; reload the page")

_TXN = 0
def commit():
    """Commit now, unless we are inside txn(): then the whole unit commits once at the end."""
    if _TXN == 0:
        conn().commit()

@contextmanager
def txn():
    """One atomic transaction: a payment, its alert and all its audit-log rows are saved together or not at all."""
    global _TXN
    with LOCK:
        _TXN += 1
        try:
            yield
        except BaseException:
            _TXN -= 1
            if _TXN == 0: conn().rollback()
            raise
        else:
            _TXN -= 1
            if _TXN == 0: conn().commit()

def log(kind, payment_id, msg, data=None, ms=None):
    """Append-only audit log. Each row carries an HMAC-SHA256 chained to the previous row (see security.py)."""
    with LOCK:
        c = conn()
        last = c.execute("select mac from events order by id desc limit 1").fetchone()
        prev = last["mac"] if last else SEC.GENESIS
        ts, d = round(now(), 6), json.dumps(data or {})
        mac = SEC.chain(prev, SEC.row_text(ts, kind, payment_id, msg, d, ms))
        c.execute("insert into events(ts,kind,payment_id,msg,data,ms,prev,mac) values(?,?,?,?,?,?,?,?)",
                  (ts, kind, payment_id, msg, d, ms, prev, mac))
        commit()

def contact_is_new(tc):
    return tc is not None and now() - (tc["added_ts"] or 0) < COOL_OFF_H * 3600 / DEMO_SPEED

# ---------------------------------------------------------------- 1. signals
def build_signals(cust, req):
    c = conn()
    t = now()
    day = 86400 / DEMO_SPEED                # one demo day, in real seconds
    hist = c.execute("select * from payments where customer_id=? and status in ('paid','paused','held') order by ts",
                     (cust["id"],)).fetchall()
    payee = c.execute("select * from payees where customer_id=? and account=?", (cust["id"], req["account"])).fetchone()
    first_paid = payee["first_paid_ts"] if payee else None
    is_new = 1 if (first_paid is None or t - first_paid < day) else 0
    amt = float(req["amount"])
    typ = cust["typical_amount"]
    h72 = [h for h in hist if t - h["ts"] <= 3 * day]
    newpay72 = sum(1 for h in h72 if h["is_new_payee"])
    out72 = sum(h["amount"] for h in h72)
    base = typ * (cust["pays_per_day"] * 3 + 1)
    prev_new = [h for h in hist if t - h["ts"] <= 7 * day and h["is_new_payee"]]
    rising = 1 if (is_new and prev_new and amt > prev_new[-1]["amount"] * 1.1) else 0
    fd = c.execute("select max(ts) m from fd_events where customer_id=?", (cust["id"],)).fetchone()["m"]
    fdb = 1 if (fd and t - fd <= 3 * day) else 0
    cr = c.execute("select max(ts) m from credits where customer_id=? and from_new=1", (cust["id"],)).fetchone()["m"]
    credit_new = 1 if (cr and t - cr <= 14 * day) else 0
    flagged = c.execute("select 1 from risk_list where account=?", (req["account"],)).fetchone() is not None
    dev = req.get("device", {})
    conf_ms = float(dev.get("confirm_ms", cust["confirm_ms_mean"]))
    hes = (conf_ms - cust["confirm_ms_mean"]) / max(cust["confirm_ms_sd"], 1)
    lar = math.log(max(amt, 1) / typ)
    hour = time.localtime().tm_hour
    on_call = 1 if dev.get("on_call") else 0
    unk = 1 if (on_call and dev.get("caller_unknown")) else 0
    x = dict(log_amt_ratio=lar, new_payee=is_new, frac_balance=min(amt / max(cust["balance"], 1), 1.5),
             fd_break_72h=fdb, new_payee_pays_72h=newpay72, outflow_72h=math.log1p(out72 / base),
             rising_new=rising, on_call=on_call, call_unknown=unk, remote_app=1 if dev.get("remote_app") else 0,
             pasted=1 if dev.get("pasted") else 0, hesitation=max(min(hes, 6), -3), credit_new_14d=credit_new,
             payee_flag=1 if flagged else 0, senior70=1 if cust["age"] >= 70 else 0, night=1 if hour < 7 else 0)
    x["x_new_unknown_call"] = x["new_payee"] * x["call_unknown"]
    x["x_fd_new"] = x["fd_break_72h"] * x["new_payee"]
    x["x_amt_new"] = x["log_amt_ratio"] * x["new_payee"]
    l3, l10, l30, l100 = (math.log(v) for v in (3, 10, 30, 100))
    x["band_3_10x"] = int(l3 <= lar < l10); x["band_10_30x"] = int(l10 <= lar < l30)
    x["band_30_100x"] = int(l30 <= lar < l100); x["band_100x_plus"] = int(lar >= l100)
    x["amt_ge_50k"] = int(amt >= 50000); x["amt_ge_2L"] = int(amt >= 200000)
    x["x_new_big"] = int(is_new and lar >= l10)
    return x

# ---------------------------------------------------------------- 2. score + reasons
def score(x):
    z = sum(MODEL["std_weights"][f] * (x[f] - MODEL["mean"][f]) / MODEL["sd"][f] for f in F) + MODEL["bias"]
    p = 1 / (1 + math.exp(-z))
    contrib = {f: MODEL["std_weights"][f] * (x[f] - MODEL["mean"][f]) / MODEL["sd"][f] for f in F}
    reasons, used = [], set()
    for f, v in sorted(contrib.items(), key=lambda kv: -kv[1]):
        if v <= 0.15 or len(reasons) >= 5:
            continue
        if (f.startswith("band_") or f == "x_new_big" or f == "x_amt_new") and "log_amt_ratio" in used:
            continue
        if f == "log_amt_ratio" and any(u.startswith("band_") for u in used):
            continue
        if f == "x_new_unknown_call" and "call_unknown" in used:
            continue
        used.add(f)
        txt = REASON_TEXT[f].format(x=math.exp(x["log_amt_ratio"]), p=x["frac_balance"] * 100,
                                    n=x["new_payee_pays_72h"])
        reasons.append(dict(code=f, text=txt, weight=round(v, 2)))
    return p, reasons

# ---------------------------------------------------------------- 3. decide
def decide(p, x, cust, amount):
    c = conn()
    open_case = c.execute("select 1 from payments where customer_id=? and status in ('paused','held','stopped') "
                          "and ts > ?", (cust["id"], now() - 86400 / DEMO_SPEED)).fetchone()
    tier = "high" if p >= MODEL["t_high"] else "medium" if p >= MODEL["t_med"] else "low"
    rule = None
    if x["payee_flag"] and amount >= 10000 and tier != "high":
        tier, rule = "high", "Receiving account is on the fraud-risk list"
    stopped = c.execute("select 1 from payments where customer_id=? and status='stopped' and resolved_ts > ?",
                        (cust["id"], now() - 3 * 86400 / DEMO_SPEED)).fetchone()
    if stopped and x["new_payee"] and tier != "high":
        return "high", "A scam payment from this customer was stopped in the last 3 days"
    if open_case and x["new_payee"] and tier == "low":
        tier, rule = "medium", "Customer already has a paused payment today"
    tc = c.execute("select * from trusted_contacts where customer_id=?", (cust["id"],)).fetchone()
    if tier == "medium" and contact_is_new(tc):
        tier, rule = "high", f"Trusted contact was changed in the last {COOL_OFF_H} hours, so an officer decides"
    return tier, rule

# ---------------------------------------------------------------- 4-6. act
def submit(customer_id, req):
    t0 = time.perf_counter()
    with LOCK, txn():
        c = conn()
        cust = dict(c.execute("select * from customers where id=?", (customer_id,)).fetchone())
        pid = "PAY-" + uuid.uuid4().hex[:6].upper()
        log("received", pid, f"Payment request: Rs {float(req['amount']):,.0f} to {req['name']} ({req['account']})",
            dict(customer=cust["name"]))
        t1 = time.perf_counter()
        x = build_signals(cust, req)
        t2 = time.perf_counter()
        log("signals", pid, "Signals built from account history and the phone", x, ms=round((t2 - t1) * 1000, 2))
        p, reasons = score(x)
        t3 = time.perf_counter()
        log("score", pid, f"Risk score {p:.3f}", dict(reasons=reasons), ms=round((t3 - t2) * 1000, 2))
        tier, rule = decide(p, x, cust, float(req["amount"]))
        is_new = x["new_payee"]
        amt = float(req["amount"])
        if amt > cust["balance"]:
            log("decision", pid, "Declined: not enough balance")
            return dict(id=pid, status="declined", message="Not enough balance")
        c.execute("update customers set balance=balance-? where id=?", (amt, customer_id))
        status = {"low": "paid", "medium": "paused", "high": "held"}[tier]
        limit = None if tier == "low" else now() + (PAUSE_MIN if tier == "medium" else HOLD_MIN) * 60 / DEMO_SPEED
        c.execute("""insert into payments(id,customer_id,ts,amount,payee_name,account,ifsc,is_new_payee,score,tier,status,
                     reasons,signals,release_at,rule) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (pid, customer_id, now(), amt, req["name"], req["account"], req.get("ifsc", ""), is_new, p, tier,
                   status, json.dumps(reasons), json.dumps(x), limit, rule))
        c.execute("insert or ignore into payees(customer_id,account,name,first_paid_ts) values(?,?,?,?)",
                  (customer_id, req["account"], req["name"], now()))
        t4 = time.perf_counter()
        label = {"low": "Low risk: pay now", "medium": f"Medium risk: silent pause up to {PAUSE_MIN} min",
                 "high": f"High risk: hold up to {HOLD_MIN // 60} h for a bank officer"}[tier]
        log("decision", pid, label + (f" (rule: {rule})" if rule else ""), dict(tier=tier, score=p),
            ms=round((t4 - t3) * 1000, 2))
        if tier == "low":
            log("paid", pid, f"Sent to {req['name']}")
        else:
            log("hold", pid, f"Rs {amt:,.0f} kept in the bank's hold account; customer sees 'Processing'")
            tc = c.execute("select * from trusted_contacts where customer_id=?", (customer_id,)).fetchone()
            if tc:
                c.execute("insert into alerts(payment_id,contact_id,ts,status,exp,fails) values(?,?,?,'sent',?,0)",
                          (pid, tc["id"], now(), limit))
                log("alert", pid, f"Alert sent to {tc['name']} ({tc['relation']}) by SMS and WhatsApp, "
                                  "with a signed one-time reply link that expires with the pause")
            if tier == "high":
                log("case", pid, "Case opened for the bank officer, with reasons")
            elif not tc:
                log("case", pid, "No trusted contact enrolled: added to the officer queue")
        total = round((time.perf_counter() - t0) * 1000, 1)
        log("timing", pid, f"Decision made in {total} ms", ms=total)
        return dict(id=pid, status=status, tier=tier, score=p, reasons=reasons, ms=total)

def resolve(pid, action, by, note=""):
    """action: release | stop.  by: contact | officer | timer"""
    with LOCK:
        c = conn()
        pay = c.execute("select * from payments where id=?", (pid,)).fetchone()
        if not pay or pay["status"] not in ("paused", "held"):
            return dict(ok=False, error="payment is not on hold")
        if action == "release":
            c.execute("update payments set status='paid', resolved_by=?, resolved_ts=?, note=? where id=?",
                      (by, now(), note, pid))
            log("released", pid, f"Released by {by}. Sent to {pay['payee_name']}" + (f". {note}" if note else ""))
        elif action == "stop":
            c.execute("update payments set status='stopped', resolved_by=?, resolved_ts=?, note=? where id=?",
                      (by, now(), note, pid))
            c.execute("update customers set balance=balance+? where id=?", (pay["amount"], pay["customer_id"]))
            c.execute("insert or ignore into risk_list(account,reason,ts) values(?,?,?)",
                      (pay["account"], f"Stopped scam payment {pid}", now()))
            log("stopped", pid, f"Stopped by {by}. Rs {pay['amount']:,.0f} returned to the customer's account" +
                (f". {note}" if note else ""))
            log("report", pid, "Receiving account added to the bank's risk list; report ready for NCRP / 1930")
        c.commit()
        return dict(ok=True)

def officer_release(pid, oid, note=""):
    """Maker-checker: below DUAL_CONTROL_MIN one officer can release. At or above it, the first officer's release
    is only a request; a second, different officer must approve before any money moves. Stopping never needs a
    second officer, because a stop returns the money to the customer (the safe direction)."""
    with LOCK:
        c = conn()
        pay = c.execute("select * from payments where id=?", (pid,)).fetchone()
        if not pay or pay["status"] not in ("paused", "held"):
            return dict(ok=False, error="payment is not on hold"), 409
        if pay["amount"] < DUAL_CONTROL_MIN:
            return resolve(pid, "release", f"bank officer {oid}", note), 200
        maker = pay["release_req_by"]
        if not maker:
            c.execute("update payments set release_req_by=?, release_req_ts=? where id=?", (oid, now(), pid)); c.commit()
            log("security", pid, f"Release requested by officer {oid}; Rs {pay['amount']:,.0f} needs approval by a second officer (maker-checker)")
            return dict(ok=True, pending=True, maker=oid), 202
        if maker == oid:
            log("security", pid, f"Refused: officer {oid} tried to approve their own release request (maker-checker)")
            return dict(ok=False, error="a second, different officer must approve this release"), 403
        r = resolve(pid, "release", f"bank officers {maker} (request) + {oid} (approval)", note)
        return r, 200 if r.get("ok") else 409

def reply_link(alert_row):
    return SEC.make_link(alert_row["id"], alert_row["contact_id"], alert_row["exp"])

def escalate(c, pay, why):
    if pay["status"] in ("paused", "held"):
        c.execute("update payments set tier='high', status='held', release_at=? where id=?",
                  (now() + HOLD_MIN * 60 / DEMO_SPEED, pay["id"]))
        c.commit()
        log("case", pay["id"], f"Moved to high risk; case opened for the bank officer ({why})")

def contact_reply(link, answer):
    """The family member's answer is accepted only with the signed link sent to their registered number."""
    if answer not in ("expected", "not_expected", "call_me"):
        return dict(ok=False, error="unknown answer")
    with LOCK:
        c = conn()
        alert_id, contact_id, err = SEC.check_link(link)
        a = c.execute("select * from alerts where id=?", (alert_id,)).fetchone() if alert_id is not None else None
        if not err and (not a or a["contact_id"] != contact_id):
            err = "link does not match this alert"
        if not err and a["status"] != "sent":
            err = "link already used"
        if err:
            pid = a["payment_id"] if a else None
            log("security", pid, f"Rejected family reply: {err}")
            if a and a["status"] == "sent" and err != "link expired":
                c.execute("update alerts set fails=fails+1 where id=?", (a["id"],)); c.commit()
                if a["fails"] + 1 >= MAX_LINK_FAILS:
                    c.execute("update alerts set status='locked' where id=?", (a["id"],)); c.commit()
                    log("security", pid, f"{MAX_LINK_FAILS} bad reply attempts: family link locked")
                    escalate(c, c.execute("select * from payments where id=?", (pid,)).fetchone(), "possible tampering")
            return dict(ok=False, error=err)
        c.execute("update alerts set status=?, reply_ts=? where id=?", (answer, now(), alert_id))
        c.commit()
        pay = c.execute("select * from payments where id=?", (a["payment_id"],)).fetchone()
        tc = c.execute("select * from trusted_contacts where id=?", (a["contact_id"],)).fetchone()
        if answer == "expected":
            log("contact", pay["id"], f"{tc['name']}: 'Yes, I know about this payment' (signed link verified)")
            if contact_is_new(tc):
                log("security", pay["id"], f"Trusted contact changed in the last {COOL_OFF_H} h: their 'yes' cannot release money")
                escalate(c, pay, "new trusted contact")
                return dict(ok=True, released=False)
            if pay["tier"] == "medium":
                return resolve(pay["id"], "release", "family member")
            log("contact", pay["id"], "High-risk hold stays: the officer still decides, with this answer on file")
        elif answer == "not_expected":
            log("contact", pay["id"], f"{tc['name']}: 'No, I don't know about this. Stop it' (signed link verified)")
            if pay["tier"] == "medium":
                escalate(c, pay, "family member said no")
        elif answer == "call_me":
            log("contact", pay["id"], f"{tc['name']} asked the bank to call them")
        return dict(ok=True)

def timer_loop():
    n = 0
    while True:
        time.sleep(1)
        n += 1
        if n % 60 == 0:
            drop_idle_rooms()
        with LOCK:
            names = list(ROOMS)
        for name in names:
            try:
                with room(name):
                    with LOCK:
                        if name not in ROOMS:
                            continue
                        due = conn().execute("select id,tier from payments where status in ('paused','held') "
                                             "and release_at<?", (now(),)).fetchall()
                    for d in due:
                        resolve(d["id"], "release", "timer",
                                "Nobody objected within the pause window" if d["tier"] == "medium"
                                else "Hold time ended without an officer decision; released and flagged for follow-up")
            except Exception as e:      # keep the loop alive in a demo
                print("timer error", name, e)
