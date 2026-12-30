"use strict";

// This runs only inside the Bubblewrap namespace created by linux_dynamic_probe.py.
// The JavaScript VM is an instrumentation layer; the namespace is the egress boundary.
const fs = require("node:fs");
const net = require("node:net");
const vm = require("node:vm");

const MAX_ATTEMPTS = 200;
const MAX_ERRORS = 20;
const URL_BEARING_BROWSER_APIS = new Set([
  "chrome.tabs.create", "browser.tabs.create",
  "chrome.tabs.update", "browser.tabs.update",
  "chrome.windows.create", "browser.windows.create",
  "chrome.downloads.download", "browser.downloads.download"
]);
const attempts = [];
const errors = [];
const executed = [];
const scriptRoot = process.argv[3] || "/input";
let attemptsTruncated = false;
let errorsTruncated = false;

function bounded(value, length = 500) {
  return String(value ?? "").slice(0, length);
}

function bodyBytes(value) {
  if (value == null) return 0;
  return Buffer.byteLength(typeof value === "string" ? value : String(value));
}

function record(script, api, url, method, headers = [], body = null) {
  if (attempts.length >= MAX_ATTEMPTS) {
    attemptsTruncated = true;
    return;
  }
  attempts.push({
    script: bounded(script, 256),
    api: bounded(api, 80),
    url: bounded(url, 500),
    method: bounded(method || "unresolved", 20),
    header_names: headers.map(name => bounded(name, 80)).slice(0, 20),
    body_bytes: bodyBytes(body)
  });
}

function error(script, message) {
  if (errors.length < MAX_ERRORS) errors.push({ script, message: bounded(message, 300) });
  else errorsTruncated = true;
}

function targetOf(value) {
  if (typeof value === "string") return value;
  if (value && typeof value.url === "string") return value.url;
  return "unresolved";
}

function headersOf(value) {
  if (!value || typeof value !== "object") return [];
  if (typeof value.keys === "function") {
    try { return [...value.keys()]; } catch { return []; }
  }
  return Object.keys(value);
}

function browserProxy(script, path, listeners) {
  return new Proxy(function offlineApi() {}, {
    get(_target, property) {
      if (property === "then") return undefined;
      if (property === Symbol.toPrimitive) return () => "[offline browser API]";
      if (path === "runtime" && property === "id") return "offline-extension";
      return browserProxy(script, `${path}.${String(property)}`, listeners);
    },
    apply(_target, _this, args) {
      if (path.endsWith(".addListener") && typeof args[0] === "function") {
        listeners.push({ api: path, callback: args[0] });
        return undefined;
      }
      if (path === "chrome.runtime.getURL" || path === "browser.runtime.getURL") {
        return `chrome-extension://offline-extension/${bounded(args[0], 256)}`;
      }
      const options = args[0];
      const urlOptions = args.find(value => value && typeof value === "object" && typeof value.url === "string");
      const url = URL_BEARING_BROWSER_APIS.has(path) ? targetOf(urlOptions) : "unresolved";
      record(script, path, url, options?.method, headersOf(options?.headers));
      return Promise.resolve({});
    }
  });
}

function runScript(item) {
  const script = bounded(item.label, 256);
  if (!/^script-[0-9]+\.js$/.test(item.file)) throw new Error("Invalid selected script name");
  const source = fs.readFileSync(`${scriptRoot}/${item.file}`, "utf8");
  const listeners = [];
  class OfflineXHR {
    constructor() { this.method = "unresolved"; this.url = "unresolved"; this.headers = []; }
    open(method, url) { this.method = method; this.url = targetOf(url); }
    setRequestHeader(name) { this.headers.push(name); }
    send(body) { record(script, "XMLHttpRequest", this.url, this.method, this.headers, body); }
    abort() {}
  }
  class OfflineWebSocket {
    constructor(url) {
      record(script, "WebSocket", targetOf(url), "CONNECT");
      this.readyState = 3;
    }
    send() {}
    close() {}
  }
  const context = {
    console: { log() {}, warn() {}, error() {} },
    URL,
    TextEncoder,
    TextDecoder,
    fetch(input, options = {}) {
      record(script, "fetch", targetOf(input), options.method || input?.method || "GET",
        headersOf(options.headers || input?.headers), options.body);
      return Promise.resolve({ ok: false, status: 599, json: async () => ({}), text: async () => "" });
    },
    XMLHttpRequest: OfflineXHR,
    WebSocket: OfflineWebSocket,
    navigator: {
      sendBeacon(url, body) {
        record(script, "sendBeacon", targetOf(url), "POST", [], body);
        return true;
      }
    },
    chrome: browserProxy(script, "chrome", listeners),
    browser: browserProxy(script, "browser", listeners),
    setTimeout() { return 0; },
    clearTimeout() {},
    setInterval() { return 0; },
    clearInterval() {}
  };
  context.self = context;
  context.window = context;
  context.globalThis = context;
  const sandbox = vm.createContext(context, { codeGeneration: { strings: false, wasm: false } });
  try {
    vm.runInContext(source, sandbox, { filename: script, timeout: 250 });
    executed.push(script);
    const startup = listeners.filter(listener =>
      listener.api === "chrome.runtime.onInstalled.addListener" ||
      listener.api === "browser.runtime.onInstalled.addListener" ||
      listener.api === "chrome.runtime.onStartup.addListener" ||
      listener.api === "browser.runtime.onStartup.addListener");
    sandbox.__offlineStartup = startup;
    vm.runInContext("for (const item of __offlineStartup) item.callback({reason: 'install'})", sandbox,
      { filename: `${script}:synthetic-startup`, timeout: 250 });
  } catch (caught) {
    error(script, caught?.message || caught);
  }
}

function networkProbe() {
  return new Promise(resolve => {
    const socket = net.connect({ host: "203.0.113.1", port: 443 });
    const timer = setTimeout(() => { socket.destroy(); resolve({ connected: false, error: "timeout" }); }, 500);
    socket.once("connect", () => { clearTimeout(timer); socket.destroy(); resolve({ connected: true, error: null }); });
    socket.once("error", caught => { clearTimeout(timer); resolve({ connected: false, error: caught.code || "error" }); });
  });
}

async function main() {
  process.on("unhandledRejection", caught => error("async", caught?.message || caught));
  const interfaces = fs.readFileSync("/proc/net/dev", "utf8").split("\n").slice(2)
    .map(line => line.split(":")[0]?.trim()).filter(Boolean);
  if (interfaces.some(name => name !== "lo")) {
    throw new Error(`Network namespace has an unexpected interface: ${interfaces.join(", ")}`);
  }
  if (fs.existsSync("/home") || fs.existsSync("/root")) {
    throw new Error("A host home directory is visible inside the offline namespace");
  }
  let systemWriteBlocked = false;
  try { fs.writeFileSync("/usr/crx-offline-write-probe", "test"); }
  catch (caught) { systemWriteBlocked = caught.code === "EROFS" || caught.code === "EACCES"; }
  if (!systemWriteBlocked) throw new Error("Read-only system mount allowed a write");
  const probe = await networkProbe();
  if (probe.connected) throw new Error("Network namespace unexpectedly reached the test address");
  const specification = JSON.parse(fs.readFileSync(process.argv[2] || "/input/spec.json", "utf8"));
  for (const item of specification.scripts) runScript(item);
  await Promise.resolve();
  process.stdout.write(JSON.stringify({
    schema_version: 1,
    mode: "offline_instrumented_javascript",
    network_interfaces: interfaces,
    host_home_visible: false,
    system_write_blocked: systemWriteBlocked,
    network_probe: probe,
    scripts_selected: specification.scripts.map(item => bounded(item.label, 256)),
    scripts_executed: executed,
    attempts,
    attempts_truncated: attemptsTruncated,
    errors,
    errors_truncated: errorsTruncated,
    limitations: [
      "Selected scripts only; this is not a full Chrome runtime or malware verdict.",
      "Only top-level code and registered startup/install listeners are invoked.",
      "Browser APIs are local stubs; request bodies and header values are not retained."
    ]
  }) + "\n");
}

main().catch(caught => { process.stderr.write(`${bounded(caught?.message || caught)}\n`); process.exitCode = 1; });
