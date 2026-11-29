"""
SafePause security layer (HackZ'26). Python standard library only.

What this file protects
  1. Family reply links   HMAC-SHA256 signed, tied to one alert and one contact, expire with the pause,
                          single use. 3 bad attempts on an alert lock it and send the case to an officer.
  2. Audit log            every event row is chained to the previous one with HMAC-SHA256, so editing,
                          deleting or re-ordering any row is detected by verify_log().
  3. Officer access       PIN stored as PBKDF2-SHA256 (200,000 rounds, random salt); 5 wrong PINs lock the
                          officer ID for 15 minutes; random session token (only its hash is kept), 30-minute expiry.
  4. Cooling-off          a trusted contact added or changed in the last 72 hours cannot release a payment
                          (scammers make victims swap in the scammer's own number).

Keys: generated on first run into prototype/.keys (never committed). In a bank they would live in an HSM / KMS.
"""
import base64, hashlib, hmac, json, os, secrets, time

HERE = os.path.dirname(os.path.abspath(__file__))
KEY_PATH = os.environ.get("SAFEPAUSE_KEYS", os.path.join(HERE, "..", ".keys"))

def _load_keys():
    if os.path.exists(KEY_PATH):
        return json.load(open(KEY_PATH))
    k = dict(link_key=secrets.token_hex(32), log_key=secrets.token_hex(32))
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(k, f)
    return k

KEYS = _load_keys()
LINK_KEY = bytes.fromhex(KEYS["link_key"])
LOG_KEY = bytes.fromhex(KEYS["log_key"])
GENESIS = "0" * 64

def _mac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256)

# ---------------------------------------------------------------- 1. signed one-time reply links
def make_link(alert_id, contact_id, exp):
    msg = f"{alert_id}.{contact_id}.{int(exp)}"
    sig = base64.urlsafe_b64encode(_mac(LINK_KEY, msg).digest()[:16]).decode().rstrip("=")
    return f"{msg}.{sig}"

def check_link(link):
    """Returns (alert_id, contact_id, error). error is None only for a correctly signed, unexpired link."""
    try:
        a, c, e, sig = str(link).split(".")
        alert_id, contact_id, exp = int(a), int(c), int(e)
    except ValueError:
        return None, None, "malformed link"
    good = make_link(alert_id, contact_id, exp).rsplit(".", 1)[1]
    if not hmac.compare_digest(good, sig):
        return alert_id, contact_id, "bad signature"
    if time.time() > exp:
        return alert_id, contact_id, "link expired"
    return alert_id, contact_id, None

# ---------------------------------------------------------------- 2. hash-chained audit log
def row_text(ts, kind, payment_id, msg, data, ms):
    return json.dumps([round(float(ts), 6), kind, payment_id, msg, data, ms], separators=(",", ":"), ensure_ascii=False)

def chain(prev, text):
    return _mac(LOG_KEY, prev + "|" + text).hexdigest()

def verify_log(con):
    prev, n = GENESIS, 0
    for r in con.execute("select id,ts,kind,payment_id,msg,data,ms,prev,mac from events order by id"):
        n += 1
        if r["prev"] != prev:
            return dict(ok=False, checked=n, first_bad=r["id"], why="link to previous entry is broken (row deleted or moved)")
        if not hmac.compare_digest(chain(prev, row_text(r["ts"], r["kind"], r["payment_id"], r["msg"], r["data"], r["ms"])), r["mac"] or ""):
            return dict(ok=False, checked=n, first_bad=r["id"], why="entry was changed after it was written")
        prev = r["mac"]
    return dict(ok=True, checked=n, head=prev[:16])

# ---------------------------------------------------------------- 3. officer access
PBKDF2_ROUNDS = 200_000
MAX_FAILS, LOCK_SECONDS, SESSION_SECONDS = 5, 15 * 60, 30 * 60

def hash_pin(pin, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex(), hashlib.pbkdf2_hmac("sha256", str(pin).encode(), salt, PBKDF2_ROUNDS).hex()

def pin_ok(pin, salt_hex, hash_hex):
    _, h = hash_pin(pin, bytes.fromhex(salt_hex))
    return hmac.compare_digest(h, hash_hex)

def new_session():
    tok = secrets.token_urlsafe(32)
    return tok, hashlib.sha256(tok.encode()).hexdigest()

def token_hash(tok):
    return hashlib.sha256(str(tok).encode()).hexdigest()
