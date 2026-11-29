// Shared helpers for all SafePause demo screens.
const rs = (n) => "₹" + Number(n).toLocaleString("en-IN", { maximumFractionDigits: 0 });
const mask = (acc) => "XXXX" + String(acc).slice(-4);
async function api(path, body) {
  const r = await fetch(path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  return r.json();
}
// Officer actions need a login (PIN checked on the server, PBKDF2). Demo officer: OFF-101 / 4821.
let OFFICER_TOKEN = null;
async function officerLogin(id = "OFF-101", pin = "4821") {
  const r = await api("/api/officer/login", { officer_id: id, pin });
  OFFICER_TOKEN = r.ok ? r.token : null; return r;
}
async function officerApi(path, body) {
  for (let i = 0; i < 2; i++) {
    if (!OFFICER_TOKEN) await officerLogin();
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json", "Authorization": "Bearer " + OFFICER_TOKEN }, body: JSON.stringify(body) });
    if (r.status !== 401) return r.json();
    OFFICER_TOKEN = null;          // session ended (e.g. demo reset): log in again once
  }
  return { ok: false, error: "officer login required" };
}
function poll(fn, ms = 1000) {
  let busy = false;
  const tick = async () => { if (busy) return; busy = true;
    try { fn(await api("/api/state")); } catch (e) { console.warn(e); } busy = false; };
  tick(); return setInterval(tick, ms);
}
function clock(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function esc(s) { return String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }
