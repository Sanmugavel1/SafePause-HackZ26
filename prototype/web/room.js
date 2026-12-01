// Demo room badge (top-level page only). Each browser has its own private demo room; "Phone link" copies a link
// that opens this same room on another device (e.g. a judge's phone as the son or the officer).
if (window.top === window && /^\/(index\.html)?$/.test(location.pathname)) {
  fetch("/api/state").then(r => r.json()).then(s => {
    if (!s.room || s.room === "default") return;
    const b = document.createElement("div");
    b.id = "room-badge";
    b.style.cssText = "position:fixed;left:50%;top:12px;transform:translateX(-50%);z-index:9999;background:#0b1f3a;color:#fff;" +
      "font:12px system-ui,sans-serif;padding:6px 10px;border-radius:8px;opacity:.85;display:flex;gap:8px;align-items:center";
    b.innerHTML = `<span>Demo room <b>${String(s.room).replace(/[^A-Za-z0-9]/g, "")}</b></span><button style="font:inherit;cursor:pointer;border:0;` +
      `border-radius:5px;padding:2px 8px">Phone link</button>`;
    b.querySelector("button").onclick = async () => {
      const link = `${location.origin}/contact.html?room=${s.room}`;
      try { await navigator.clipboard.writeText(link); b.querySelector("button").textContent = "Copied"; }
      catch (e) { prompt("Open this on the phone:", link); }
    };
    document.body.appendChild(b);
  }).catch(() => {});
}
