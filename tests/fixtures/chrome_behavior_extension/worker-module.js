// Trusted fixture: a real module worker import, with outbound attempts which
// must remain inside the offline network namespace.
fetch("https://target.example.test/module", { method: "POST" }).catch(() => {});
fetch("http://203.0.113.1/literal-ip").catch(() => {});
try { new WebSocket("wss://target.example.test/socket"); } catch { /* blocked */ }
