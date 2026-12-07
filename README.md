# SafePause

[![security-tests](https://github.com/Sanmugavel1/SafePause-HackZ26/actions/workflows/tests.yml/badge.svg)](https://github.com/Sanmugavel1/SafePause-HackZ26/actions/workflows/tests.yml)

**Real-time protection against Authorised Push Payment (APP) scams, without slowing genuine payments.**

SafePause is a safety layer for bank apps in India. It spots payments a customer is being *coached* into making (digital arrest, fake investment, fake KYC calls), silently holds only those, asks a trusted contact the customer chose in advance, and lets a bank officer make the final decision. Genuine payments go through as they do today.

Built for **HackZ'26** (CSEA, College of Engineering Guindy), Track 01: FinTech, Fraud & Financial Security, by team **226: Secure Transfer** (Sanmugavel B, Maathes Thilak K), Madras Institute of Technology, Anna University.

**This is a complete working engine, not a mock-up.** Every payment in the demo runs through the real code in this repository: signals, trained model, decision rules, signed trusted-contact links, authenticated officer console with maker-checker, and a hash-chained audit log. It is not connected to a real bank, so bank and phone data are simulated; a shadow pilot is the next step.

[![Watch the 2:48 SafePause live demo on YouTube](docs/images/video_thumbnail.png)](https://youtu.be/0lEQEJ4mqQo)

**[Watch the 2:48 live demo on YouTube](https://youtu.be/0lEQEJ4mqQo)** · **[Try it live](https://safepause-hackz26.onrender.com)**: a ₹4.8 lakh digital-arrest payment stopped, then four live attacks on SafePause's own safety steps.

![SafePause live demo: an insider attack is caught by the audit-log check](docs/images/security_attacks_demo.png)
*Live prototype during the "Security attacks" scenario: forged approvals rejected, a lone officer's release turned into a maker-checker request, and an edited log entry detected.*

| | |
|---|---|
| **Pitch deck** | [docs/SafePause_HackZ26_deck.pdf](docs/SafePause_HackZ26_deck.pdf) |
| **Try it live** | [safepause-hackz26.onrender.com](https://safepause-hackz26.onrender.com) (free hosting: the first visit after a quiet spell takes about a minute to wake up; the demo is shared, so if someone else is clicking at the same time, press **Reset**) |
| **Demo video (2:48, voice + captions)** | [youtu.be/0lEQEJ4mqQo](https://youtu.be/0lEQEJ4mqQo) ([captions .srt](docs/video/SafePause_HackZ26_captions.srt)) |
| **Run it yourself** | `cd prototype && python3 server.py`, then open http://localhost:8600 (Python 3 standard library only, no installs) |
| **Run the attack tests** | `cd prototype && python3 -m unittest -v tests.test_security tests.test_rooms` (16 tests, also run on every push by GitHub Actions) |
| **Offline demo (judging hall)** | `cd prototype && sh run_offline.sh`: no internet needed; prints links that judges' phones can open over the same Wi-Fi or hotspot |
| **Private demo rooms** | Every browser gets its own copy of the demo, so several people can try it at once without seeing each other's payments. The badge at the top of the stage gives a phone link that joins the same room |
| **Every number, with its source** | [research/RESEARCH_NOTES.md](research/RESEARCH_NOTES.md) |

---

## 1. The problem

> "...why your AI operated tools in the bank did not deem it fit to alarm him, that this transaction is suspicious?"
> Chief Justice of India Surya Kant, Supreme Court hearing on digital-arrest scams, 9 Feb 2026 (LiveLaw)

- **28 lakh** cyber-fraud complaints were reported in 2025, worth **₹22,931 crore** (RBI Discussion Paper, 9 Apr 2026).
- Most of it is **authorised push payment fraud**: the genuine customer, on their own phone, with the right PIN, pays the scammer. Fraud engines built to catch stolen credentials see a legitimate login.
- **98.5%** of the money lost moves in payments above ₹10,000.
- Victims are coached to give bank staff a cover story ("buying land", "my son's property").

In a branch, a person sometimes notices. In a mobile app, nobody does.

| Real case | What happened |
|---|---|
| Navi Mumbai, Nov 2024 | The manager saw the payee "Royal enterprises" did not match the "medical" reason. ₹12 lakh saved. |
| Agra, Sep 2026 | An 80-year-old closed FDs to send ₹81 lakh. The bank **called his daughter-in-law**. Transfer stopped. |
| Hyderabad, Oct 2026 | Six transfers in five days, over ₹1.5 crore. No intervention reported. |

**RBI's proposed fixes treat everyone the same:** a 1-hour lag on every payment above ₹10,000, or a trusted person approving every payment above ₹50,000 by anyone aged 70+. RBI's own paper asks whether the lag should instead follow the bank's risk assessment. SafePause is that risk-based version.

---

## 2. How SafePause works

```mermaid
flowchart LR
    A[Bank app SDK<br/>call active? number saved?<br/>pasted details, time to confirm] --> S
    B[Core banking<br/>history, payees, FD closures,<br/>credits from strangers] --> S
    C[Risk feeds<br/>DoT FRI, mule lists] --> S
    S[1 Signals<br/>26 features] --> M[2 Risk score<br/>scorecard + reason codes]
    M --> D{3 Decision}
    D -- low --> P[Execute now]
    D -- medium --> Q[Silent hold, 30 min<br/>+ trusted-contact alert]
    D -- high --> H[Officer review, 4 h<br/>+ case with reasons]
    Q -- contact says no --> H
    Q -- contact says yes / no reply --> P
    H -- officer(s) --> O[Release, or stop and<br/>return the money]
```

| Tier | What the customer sees | What happens |
|---|---|---|
| **Low** (99.5% of genuine payments) | Paid | Nothing changes |
| **Medium** | "Processing" | The trusted contact gets a signed link: *"Do you know about this payment?"* Yes releases it; No escalates to an officer; no reply releases it after 30 min |
| **High** | "Processing" | A bank officer sees plain-language reasons, calls the customer, then stops it (money returned) or releases it |

**Design rules**
1. **Don't tip off the scammer.** The screen says "processing", which is true. A scammer listening on the call hears nothing unusual.
2. **Ask someone who is not under pressure.** The victim is coached; their son or daughter is not.
3. **Human-in-the-loop.** The model never moves money or blocks it permanently.
4. **Explainable.** Every hold is stored with its reason codes, shown to the officer and kept in the audit trail.

---

## 3. Security layer

A safety step that can be faked is worse than none, so SafePause protects its own approval path. Every control below is implemented in [`prototype/engine/security.py`](prototype/engine/security.py), [`pipeline.py`](prototype/engine/pipeline.py) and [`server.py`](prototype/server.py), and attacked by [`tests/test_security.py`](prototype/tests/test_security.py).

| Threat | Control | Test |
|---|---|---|
| Forged trusted-contact "yes" | HMAC-SHA256 signed link: bound to one alert and contact, single use, expires with the hold; constant-time check | `test_forged_signature_rejected_and_locks_after_3`, `test_changed_expiry_breaks_signature`, `test_genuine_link_works_once`, `test_old_style_alert_id_is_rejected` |
| Brute-forcing the link | 3 failed replies lock the alert and escalate to an officer | `test_forged_signature_rejected_and_locks_after_3` |
| Victim told to add the scammer as contact | 72-hour cooling-off: a new or changed contact cannot release funds | `test_new_contact_cannot_release` |
| Release without logging in | Officer PIN hashed with PBKDF2-SHA256 (200,000 iterations), 30-minute sessions, officer ID on every action | `test_officer_action_needs_login` |
| PIN guessing | Lockout after 5 failures (15 min); unknown IDs take the same time as known ones | `test_wrong_pin_locks_after_5` |
| **A single bribed officer** | **Maker-checker:** an officer release of ₹2,00,000 or more is only a request; a second, different officer must approve. Self-approval is refused and logged. Stopping needs one officer (it returns money to the customer) | `test_large_release_needs_second_officer`, `test_small_release_needs_one_officer`, `test_stop_needs_one_officer_even_after_release_request` |
| Insider edits the record | Every audit-log entry is HMAC-chained to the previous one; verification names the first altered entry | `test_audit_chain_detects_edit` |
| Genuine payments harmed | Low-risk payments execute with no hold | `test_genuine_payment_unaffected` |

**Privacy:** data minimisation in line with the DPDP Act 2023: only call *metadata* ("on a call", "number saved?"), never audio or content. The trusted contact sees the amount and a masked account, never the balance. Officers see held payments only, after login.

**Production hardening (planned, not built):** keys in an HSM or key vault, mutual TLS between services, encryption at rest, DLT-registered SMS sender ID, bank SSO with two-factor login for officers.

Demo officers: `OFF-101` / PIN `4821` and `OFF-102` / PIN `7356` (demo data only). `DEMO_MODE=0` switches off the reset, inbox and tamper demo endpoints.

---

## 4. The working prototype

Python 3 standard library + SQLite. No `pip install`.

```bash
cd prototype
python3 server.py          # http://localhost:8600
```

Open **http://localhost:8600** at 1920 x 1080 and click a scenario:

| Scenario | What you will see |
|---|---|
| **Digital arrest** (Kamala, 74) | FD closed yesterday, on a call with "CBI". She pastes account details and pays ₹4.8 lakh. Held in milliseconds, the app says "processing", her son is asked and says No, the officer sees the reasons and an 11-day-old receiving account, calls her, stops it. Money back. |
| **Fake investment** (Rahul, 29) | No phone call. A ₹1,200 "profit" arrives from a stranger, then he pays ₹10,000 to a new account. Stopped at the first payment. |
| **Genuine payment** | Rahul books a bike: ₹45,000 to a new dealer. Paid instantly, no pop-up. |
| **Real emergency** (Kamala) | A genuine payment that looks like a scam: ₹2.5 lakh college fee, on a call with the college office, details pasted. Paused silently, her son taps "Yes, I know", and it is released the moment he answers. |
| **Security attacks** | Forged family replies (rejected, link locked), release without login (refused), a lone officer releasing ₹4.8 lakh (maker-checker request; self-approval refused), insider log edit (detected). |

| Screen | URL |
|---|---|
| Demo stage (all screens together) | `/` |
| Customer bank app | `/app.html` |
| Trusted contact's phone | `/contact.html` |
| Bank officer console | `/officer.html` |
| Live pipeline log | `/pipeline.html` |
| Branch dashboard | `/dashboard.html` |

<p>
<img src="docs/images/ph_processing.png" width="230" alt="Customer sees processing">
<img src="docs/images/ph_son_alert.png" width="230" alt="Trusted contact is asked">
<img src="docs/images/ph_stopped.png" width="230" alt="Stopped, money back">
</p>

**API**
| Endpoint | Purpose |
|---|---|
| `POST /api/pay` | Submit a payment with device signals; returns status, tier, score, reasons, decision time |
| `POST /api/score` | Score only, nothing stored (for integration tests) |
| `POST /api/contact` | Trusted contact's answer via the signed link: `expected`, `not_expected`, `call_me` |
| `POST /api/officer/login` | Officer ID + PIN, returns a session token |
| `POST /api/officer` | Officer decision (`release` or `stop`), bearer token required |
| `GET /api/audit/verify` | Re-checks the HMAC chain over the whole audit log |
| `GET /api/state` | Everything the screens show |

### Measured performance

Measured with [`prototype/tests/bench.py`](prototype/tests/bench.py) on a student laptop (Intel Core i5-8365U, 8 threads, Python 3.10, SQLite); raw output in [`prototype/tests/bench_results.json`](prototype/tests/bench_results.json).

| Path | p50 | p95 | p99 | Throughput |
|---|---|---|---|---|
| Full payment: HTTP + signals + score + decision + durable SQLite commit + HMAC-chained audit log (1,000 payments, sequential) | 13.6 ms | 15.9 ms | 17.0 ms | ~79 payments/s, one client |
| Decision logic only (signals, score, rules, inside the server) | 2.7 ms | 3.8 ms | | |
| Scoring API only, nothing stored (5,000 requests, 8 parallel clients) | 6.7 ms | 12.3 ms | | ~1,090 requests/s |

Each payment, its alert and all its audit-log entries are written in **one atomic transaction**, so a crash can never leave a payment without its audit trail. After the run the audit chain verifies intact. The single SQLite writer is the throughput limit of this prototype; a bank deployment would use its own database.

Run it yourself: `cd prototype && python3 tests/bench.py`

---

## 5. Does it work? The simulation

Real bank data is not available to students, so we built a **synthetic bank** and were strict about it:

- **30,000 customers, 60 days, 5.76 lakh payments, 6,000 scam cases** across 6 scam types, modelled on published cases.
- **Calibrated to RBI's figures:** payments of ₹10,000 or more are 45% of our scam payments by count and 98% by value (RBI: 45% and 98.5%).
- **Hard genuine cases kept in:** big first payments, FDs closed for real needs, family emergencies paid during a call, builder instalments.
- **Fair test:** trained on month 1 with 4 scam types, tested on month 2 with all 6. Two scam types were **never seen in training**.
- **Unknown human behaviour** (does the contact reply? does the officer spot it?) is drawn from ranges in **200 Monte Carlo runs**; results show the median and the 90% range.

![Trade-off: scam money stopped vs genuine payments delayed](docs/images/tradeoff.png)

| Approach | Scam money stopped | Genuine payments delayed |
|---|---|---|
| No safeguard (today) | 0% | 0% |
| Rules + "are you sure?" pop-up | 33% (18-44%) | 0%, but 553 pop-ups per 1,000 customers a month |
| **1-hour lag on every payment ≥ ₹10,000** (RBI option 1) | 11% (5-16%) | 4.64% |
| **Trusted person for 70+, every payment > ₹50,000** (RBI option 2) | 12% (11-13%) | 0.17% |
| **SafePause** | **83% (80-85%)** | **0.48%**, median 14 min |

Model: logistic-regression scorecard, AUC 0.98 on seen scam types and 0.97 on unseen types.

**These are simulation results on synthetic data.** They show the design works under realistic assumptions, not that it will reach 83% at a real bank.

Reproduce everything:
```bash
cd sim
python3 generate.py    # synthetic bank (writes sim/data/, ~20 s)
python3 evaluate.py    # train the model + 200 runs (~6 min)
python3 charts.py
python3 replay.py
```

---

## 6. Honest limits

- All effectiveness results come from **synthetic data**; a shadow pilot with a bank comes first.
- **One-shot scams** (a single payment during a fake KYC call or a cloned-voice "relative") are caught only 35-40% of the time.
- Device signals need an update to the bank's app SDK; SMS/WhatsApp delivery is stood in by a demo inbox.
- The receiving-account details in the officer console are **demo data**.
- `GET /api/state` is open without login because it drives the demo screens; in a bank each screen would get its own authenticated, role-scoped API.
- The prototype runs on Python's built-in HTTP server with SQLite and plain HTTP on localhost; a bank deployment needs its own infrastructure, TLS, SSO and key management.
- A silent hold needs clear customer consent at account opening and regulatory approval.

## 7. Repository layout

```
prototype/        working system (Python + SQLite, no installs)
  engine/         pipeline.py (signals, score, decision, actions), security.py, model.json
  web/            customer app, trusted-contact phone, officer console, pipeline, dashboard, demo stage
  tests/          attack tests run against a live server (GitHub Actions on every push)
sim/              synthetic bank, model training, 200-run comparison, charts, real-case replay
research/         sources for every number and quote
docs/             pitch deck (PDF), images
```

## 8. Main sources

1. RBI, Discussion Paper "Exploring safeguards in digital payments to curb frauds", 9 Apr 2026
2. Supreme Court of India: hearing of 9 Feb 2026 (LiveLaw); order of 4 Aug 2026
3. The420.in, Agra ₹81 lakh transfer stopped, Sep 2026
4. The420.in, Hyderabad digital-arrest fraud, Oct 2026
5. Free Press Journal, Navi Mumbai bank manager saves 80-year-old, 29 Nov 2024
6. ETV Bharat, Mangaluru manager saves couple, 5 Dec 2025
7. UK Payment Services (Amendment) Regulations 2024; FCA guidance FG24/6
8. Google Security blog, in-call scam protection for financial apps, 3 Dec 2025
9. RBI (Commercial Banks - Responsible Business Conduct) Third Amendment Directions, 2026
10. Schneier & Kelsey, Secure Audit Logs to Support Computer Forensics, ACM TISSEC 2(2), 1999; RFC 2104 (HMAC); NIST SP 800-132 (PBKDF2)

Full notes, including which facts come from primary and which from secondary sources: [research/RESEARCH_NOTES.md](research/RESEARCH_NOTES.md).

---
All customer names and the "Demo Co-operative Bank" in the prototype are fictional. Phone numbers are masked.
