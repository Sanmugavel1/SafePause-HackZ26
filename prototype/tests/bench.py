"""Measures the real prototype: starts server.py on a free port with a temporary database, then
  A) /api/pay   full path (HTTP + signals + score + decision + SQLite writes + HMAC-chained audit log), sequential
  B) /api/score scoring path only (nothing stored), 8 concurrent clients
Prints p50 / p95 / p99 latency and throughput and writes tests/bench_results.json.
Run from prototype/:  python3 tests/bench.py
"""
import json, os, platform, random, socket, statistics, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
N_PAY, RESET_EVERY, N_SCORE, THREADS = 1000, 20, 5000, 8   # reset often so the demo customer never runs out of balance

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def pct(xs, q):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(q / 100 * (len(xs) - 1))))]

def summary(xs):
    return dict(n=len(xs), p50=round(pct(xs, 50), 2), p95=round(pct(xs, 95), 2), p99=round(pct(xs, 99), 2),
                mean=round(statistics.mean(xs), 2), max=round(max(xs), 2))

def main():
    tmp = tempfile.mkdtemp(); port = free_port(); base = f"http://127.0.0.1:{port}"
    env = dict(os.environ, PORT=str(port), SAFEPAUSE_DB=os.path.join(tmp, "b.db"), SAFEPAUSE_KEYS=os.path.join(tmp, "k"))
    proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def post(path, body):
        r = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(r) as f: return json.loads(f.read())

    for _ in range(50):
        try: urllib.request.urlopen(base + "/api/state").read(); break
        except Exception: time.sleep(.2)
    random.seed(7)
    genuine = lambda: dict(customer_id=2, name="Fresh Mart", account="77880011223", amount=random.randint(100, 300), device={})
    scam = lambda: dict(customer_id=1, name="RBI Safe Custody Acct", account="91827364550011", ifsc="XXXX0001",
                        amount=random.choice([95000, 240000, 480000]),
                        device=dict(on_call=True, caller_unknown=True, pasted=True, confirm_ms=4000))
    try:
        # warm-up
        for _ in range(20): post("/api/pay", genuine())
        post("/api/reset", {})
        # ---------------- A: full payment path, sequential
        client_ms, server_ms, tiers = [], [], {}
        for i in range(N_PAY):
            if i and i % RESET_EVERY == 0: post("/api/reset", {})
            body = scam() if random.random() < .2 else genuine()
            t = time.perf_counter(); r = post("/api/pay", body); client_ms.append((time.perf_counter() - t) * 1000)
            if "ms" in r: server_ms.append(float(r["ms"]))
            tiers[r.get("tier", r.get("status"))] = tiers.get(r.get("tier", r.get("status")), 0) + 1
        t_all = sum(client_ms) / 1000
        # ---------------- B: scoring only, concurrent
        lat, lock = [], threading.Lock()
        def worker(k):
            mine = []
            for j in range(N_SCORE // THREADS):
                body = scam() if (j + k) % 5 == 0 else genuine()
                t = time.perf_counter(); post("/api/score", body); mine.append((time.perf_counter() - t) * 1000)
            with lock: lat.extend(mine)
        ts = time.perf_counter()
        th = [threading.Thread(target=worker, args=(k,)) for k in range(THREADS)]
        [x.start() for x in th]; [x.join() for x in th]
        wall = time.perf_counter() - ts
        audit = json.loads(urllib.request.urlopen(base + "/api/audit/verify").read())
    finally:
        proc.terminate(); proc.wait()

    res = dict(
        machine=dict(cpu=next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), platform.processor()),
                     cores=os.cpu_count(), python=platform.python_version(), os=platform.platform()),
        pay_full_path=dict(client_latency_ms=summary(client_ms), server_decision_ms=summary(server_ms),
                           throughput_per_s=round(N_PAY / t_all, 1), mix=tiers, note="sequential; includes SQLite writes and HMAC-chained audit log"),
        score_only=dict(client_latency_ms=summary(lat), throughput_per_s=round(len(lat) / wall, 1), clients=THREADS),
        audit_chain_after_run=dict(ok=audit["ok"], entries_checked=audit["checked"]))
    json.dump(res, open(os.path.join(HERE, "bench_results.json"), "w"), indent=2)
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
