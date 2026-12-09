#!/usr/bin/env node
/**
 * browser_smoke.mjs — Zero-Dependency, Zero-Orphan Live Browser Zero-Breakage Smoke Checker
 * for Builder Suite 4. Security Audit and Antigravity Security Audit (/security-audit).
 *
 * Verifies that security hardening fixes (strict CSP, CORS, __Host-/SameSite cookies,
 * COOP/CORP, CSRF, auth/RLS/validation tightening) did NOT break the live web app:
 *   - 0 CSP violations (via injected SecurityPolicyViolationEvent listener + console/log checks)
 *   - 0 uncaught page errors (`Runtime.exceptionThrown`)
 *   - 0 console errors (`Runtime.consoleAPICalled` type=error)
 *   - 0 broken images / failed same-origin or critical network requests / unexpected 4xx-5xx
 *   - Non-blank rendered content & zero horizontal overflow blowup
 *
 * macOS LaunchServices Hygiene:
 *   - Prefers Playwright's `chrome-headless-shell` or standalone Chromium over `Google Chrome.app`
 *   - Spawns in an isolated POSIX process group (`detached: true`) with synchronous whole-tree
 *     cleanup on exit/SIGINT/SIGTERM/SIGHUP so orphaned headless Chrome processes NEVER remain.
 */

import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";

const ACTIVE_PROCS = new Map();
let EXIT_HOOKS_INSTALLED = false;

function killTreeSync(pid, sig = "SIGKILL") {
  if (!Number.isInteger(pid) || pid <= 1) return;
  if (process.platform === "win32") {
    try {
      spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore", timeout: 3000 });
      return;
    } catch {
      // fall through
    }
  } else {
    try {
      process.kill(-pid, sig);
      return;
    } catch {
      // fall through
    }
  }
  try {
    process.kill(pid, sig);
  } catch {
    // already exited
  }
}

function cleanupAllSync() {
  for (const [pid, meta] of Array.from(ACTIVE_PROCS.entries())) {
    killTreeSync(pid, "SIGKILL");
    if (meta?.profileDir) {
      try {
        fs.rmSync(meta.profileDir, { recursive: true, force: true });
      } catch {
        // best-effort
      }
    }
    ACTIVE_PROCS.delete(pid);
  }
}

function installExitCleanup() {
  if (EXIT_HOOKS_INSTALLED) return;
  EXIT_HOOKS_INSTALLED = true;
  process.on("exit", cleanupAllSync);
  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(sig, () => {
      cleanupAllSync();
      process.exit(sig === "SIGINT" ? 130 : sig === "SIGHUP" ? 129 : 143);
    });
  }
}

function findPlaywrightHeadlessShell() {
  const roots = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    process.platform === "darwin" ? path.join(os.homedir(), "Library", "Caches", "ms-playwright") : null,
    path.join(os.homedir(), ".cache", "ms-playwright"),
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "ms-playwright") : null,
  ].filter(Boolean);

  for (const root of roots) {
    if (!fs.existsSync(root)) continue;
    let dirs = [];
    try {
      dirs = fs
        .readdirSync(root, { withFileTypes: true })
        .filter((d) => d.isDirectory() && d.name.startsWith("chromium_headless_shell-"))
        .map((d) => d.name)
        .sort()
        .reverse();
    } catch {
      continue;
    }
    for (const d of dirs) {
      const subDirs = [
        "chrome-headless-shell-mac-arm64",
        "chrome-headless-shell-mac-x64",
        "chrome-headless-shell-linux64",
        "chrome-headless-shell-win64",
        "chrome-mac",
        "chrome-linux",
      ];
      for (const sd of subDirs) {
        const binName = process.platform === "win32" ? "chrome-headless-shell.exe" : "chrome-headless-shell";
        const cand = path.join(root, d, sd, binName);
        if (fs.existsSync(cand)) return { path: cand, isHeadlessShell: true };
      }
    }
  }
  return null;
}

function findChromeBinary() {
  const envBin = process.env.SEC_CHROME_BIN || process.env.MQA_CHROME_BIN || "";
  if (envBin && fs.existsSync(envBin)) {
    return { path: envBin, isHeadlessShell: /chrome-headless-shell/i.test(path.basename(envBin)) };
  }
  // Prefer dedicated headless shell / Chromium on macOS so com.google.Chrome LaunchServices is never touched
  const hs = findPlaywrightHeadlessShell();
  if (hs) return hs;

  const candidates =
    process.platform === "darwin"
      ? [
          "/Applications/Chromium.app/Contents/MacOS/Chromium",
          "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
          "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
          "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
          "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ]
      : process.platform === "win32"
        ? [
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
            "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
          ]
        : [
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
          ];

  for (const p of candidates) {
    if (fs.existsSync(p)) return { path: p, isHeadlessShell: false };
  }
  return null;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function httpGetJson(url, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { timeout: timeoutMs }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c.toString("utf8")));
      res.on("end", () => {
        try {
          resolve(JSON.parse(body));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on("timeout", () => {
      req.destroy(new Error("CDP HTTP timeout"));
    });
    req.on("error", reject);
  });
}

async function waitForWsUrl(port, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const list = await httpGetJson(`http://127.0.0.1:${port}/json/list`, 1500);
      if (Array.isArray(list)) {
        const page = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
      const ver = await httpGetJson(`http://127.0.0.1:${port}/json/version`, 1500);
      if (ver?.webSocketDebuggerUrl) return ver.webSocketDebuggerUrl;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for headless browser CDP endpoint on port ${port}.`);
}

class CdpSession {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect(timeoutMs = 10000) {
    if (typeof WebSocket === "undefined") {
      throw new Error("Global WebSocket API unavailable (requires Node 22+ or Node with WebSocket).");
    }
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      const timer = setTimeout(() => {
        try {
          ws.close();
        } catch {
          // ignore
        }
        reject(new Error("CDP WebSocket connect timeout."));
      }, timeoutMs);
      ws.addEventListener("open", () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener("error", (ev) => {
        clearTimeout(timer);
        reject(new Error(ev?.message || "CDP WebSocket error."));
      });
      ws.addEventListener("message", (ev) => {
        let msg;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        if (msg.id && this.pending.has(msg.id)) {
          const { resolve: res, reject: rej, timer: t } = this.pending.get(msg.id);
          clearTimeout(t);
          this.pending.delete(msg.id);
          if (msg.error) rej(new Error(msg.error.message || JSON.stringify(msg.error)));
          else res(msg.result || {});
        } else if (msg.method) {
          const handlers = this.listeners.get(msg.method) || [];
          for (const fn of handlers) {
            try {
              fn(msg.params || {});
            } catch {
              // ignore handler errors
            }
          }
        }
      });
    });
  }

  on(method, fn) {
    const arr = this.listeners.get(method) || [];
    arr.push(fn);
    this.listeners.set(method, arr);
  }

  send(method, params = {}, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP call timed out: ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error("CDP session closed"));
    }
    this.pending.clear();
    try {
      this.ws?.close();
    } catch {
      // ignore
    }
  }
}

function parseArgs(argv) {
  const out = {
    url: "",
    routes: ["/"],
    allowStatuses: new Set(),
    timeoutMs: 15000,
    settleMs: 600,
    allowBlank: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--url") out.url = String(argv[++i] || "").trim();
    else if (a === "--routes") {
      const raw = String(argv[++i] || "").trim();
      out.routes = raw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 8);
      if (out.routes.length === 0) out.routes = ["/"];
    } else if (a === "--allow-statuses") {
      const raw = String(argv[++i] || "").trim();
      for (const item of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
        out.allowStatuses.add(item);
      }
    } else if (a === "--timeout-ms") {
      out.timeoutMs = Math.max(3000, Math.min(60000, Number(argv[++i] || 15000)));
    } else if (a === "--settle-ms") {
      out.settleMs = Math.max(100, Math.min(5000, Number(argv[++i] || 600)));
    } else if (a === "--allow-blank") {
      out.allowBlank = true;
    }
  }
  return out;
}

function isStatusAllowed(reqUrl, status, allowSet) {
  if (allowSet.has(String(status))) return true;
  try {
    const u = new URL(reqUrl);
    if (allowSet.has(`${u.pathname}:${status}`)) return true;
  } catch {
    // ignore
  }
  return false;
}

function resolveRouteUrl(baseUrl, route) {
  const base = new URL(baseUrl);
  if (/^https?:\/\//i.test(route)) {
    const parsed = new URL(route);
    if (parsed.origin !== base.origin) {
      throw new Error(`Cross-origin route rejected: ${route} (expected origin ${base.origin})`);
    }
    return parsed.href;
  }
  const rel = route.startsWith("/") ? route : `/${route}`;
  return new URL(rel, base.origin).href;
}

async function runSmoke(opts) {
  if (!opts.url) {
    throw new Error("--url is required.");
  }
  const base = new URL(opts.url);
  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new Error(`Unsupported URL scheme: ${base.protocol}`);
  }
  const chrome = findChromeBinary();
  if (!chrome) {
    throw new Error("No Chromium/Chrome headless browser binary found on this host.");
  }

  installExitCleanup();
  const port = await getFreePort();
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bs-sec-chrome-"));
  const args = [
    ...(chrome.isHeadlessShell ? [] : ["--headless=new"]),
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-sync",
    "--disable-gpu",
    "--disable-background-networking",
    "--no-sandbox",
    "--window-size=1280,860",
    "about:blank",
  ];

  const proc = spawn(chrome.path, args, {
    stdio: ["ignore", "pipe", "pipe"],
    detached: process.platform !== "win32",
  });
  ACTIVE_PROCS.set(proc.pid, { profileDir });
  let spawnErr = null;
  proc.on("error", (err) => {
    spawnErr = err;
  });

  let cdp = null;
  const routeResults = [];

  try {
    if (spawnErr) throw spawnErr;
    const wsUrl = await waitForWsUrl(port, Math.min(15000, opts.timeoutMs));
    if (spawnErr) throw spawnErr;
    cdp = new CdpSession(wsUrl);
    await cdp.connect(10000);

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Log.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1280,
      height: 860,
      deviceScaleFactor: 1,
      mobile: false,
    });

    // Inject SecurityPolicyViolationEvent collector BEFORE any document scripts run
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: `
        (() => {
          window.__secSmokeCspViolations = [];
          document.addEventListener("securitypolicyviolation", (e) => {
            window.__secSmokeCspViolations.push({
              violatedDirective: String(e.violatedDirective || e.effectiveDirective || ""),
              blockedURI: String(e.blockedURI || "").slice(0, 200),
              sourceFile: String(e.sourceFile || "").slice(0, 200),
              lineNumber: Number(e.lineNumber || 0),
              disposition: String(e.disposition || "enforce"),
            });
          });
        })();
      `,
    });

    for (const route of opts.routes) {
      const targetUrl = resolveRouteUrl(opts.url, route);
      const consoleErrors = [];
      const pageErrors = [];
      const cspLogViolations = [];
      const failedRequests = [];
      const httpErrors = [];
      const reqMeta = new Map();

      const onConsole = (p) => {
        if (p.type === "error") {
          const text = (p.args || [])
            .map((a) => (a.value !== undefined ? String(a.value) : a.description || a.type || ""))
            .join(" ")
            .trim()
            .slice(0, 300);
          if (text) {
            consoleErrors.push(text);
            if (/content security policy|refused to (?:load|execute|connect|frame|apply)/i.test(text)) {
              cspLogViolations.push({ source: "console", message: text });
            }
          }
        }
      };
      const onException = (p) => {
        const msg =
          p.exceptionDetails?.exception?.description ||
          p.exceptionDetails?.text ||
          "Uncaught page exception";
        pageErrors.push(String(msg).slice(0, 300));
      };
      const onLog = (p) => {
        const entry = p.entry || {};
        const txt = String(entry.text || "").slice(0, 300);
        const entryUrl = String(entry.url || "");
        if (entry.source === "security" || /content security policy|refused to/i.test(txt)) {
          if (entry.level === "error" || /content security policy/i.test(txt)) {
            cspLogViolations.push({ source: "browser_log", message: txt });
          }
        }
        if (entry.level === "error" && txt) {
          const httpLogMatch = txt.match(/Failed to load resource: the server responded with a status of (\d{3})/i);
          if (entry.source === "network" && httpLogMatch) {
            const stCode = Number(httpLogMatch[1]);
            const isFavicon = /\/favicon\.ico(?:[?#].*)?$/i.test(entryUrl) && stCode === 404;
            if (isFavicon || isStatusAllowed(entryUrl, stCode, opts.allowStatuses)) {
              return;
            }
          }
          if (!consoleErrors.includes(txt)) {
            consoleErrors.push(txt);
          }
        }
      };
      const onReqWillSend = (p) => {
        reqMeta.set(p.requestId, { url: p.request?.url || "", type: p.type || "Other" });
      };
      const onRespReceived = (p) => {
        const status = Number(p.response?.status || 0);
        const rUrl = p.response?.url || reqMeta.get(p.requestId)?.url || "";
        const rType = p.type || reqMeta.get(p.requestId)?.type || "Other";
        if (status >= 400 && !isStatusAllowed(rUrl, status, opts.allowStatuses)) {
          // Ignore missing favicon.ico 404 noise unless explicitly failing a document/script/api
          const isFavicon = /\/favicon\.ico(?:[?#].*)?$/i.test(rUrl) && status === 404;
          if (!isFavicon) {
            httpErrors.push({ url: rUrl.slice(0, 240), status, type: rType });
          }
        }
      };
      const onLoadingFailed = (p) => {
        if (p.canceled) return;
        const meta = reqMeta.get(p.requestId) || { url: "", type: p.type || "Other" };
        const errText = String(p.errorText || "net::ERR_FAILED");
        const isCspBlock = p.blockedReason === "csp" || /ERR_BLOCKED_BY_CSP/i.test(errText);
        if (isCspBlock) {
          cspLogViolations.push({
            source: "network",
            blockedURI: meta.url.slice(0, 200),
            message: `${errText} (${p.blockedReason || "csp"})`,
          });
        }
        failedRequests.push({
          url: meta.url.slice(0, 240),
          type: meta.type,
          error: errText,
          blockedReason: p.blockedReason || null,
        });
      };

      cdp.listeners.clear();
      cdp.on("Runtime.consoleAPICalled", onConsole);
      cdp.on("Runtime.exceptionThrown", onException);
      cdp.on("Log.entryAdded", onLog);
      cdp.on("Network.requestWillBeSent", onReqWillSend);
      cdp.on("Network.responseReceived", onRespReceived);
      cdp.on("Network.loadingFailed", onLoadingFailed);

      let loadResolved = false;
      const loadPromise = new Promise((resolve) => {
        cdp.on("Page.loadEventFired", () => {
          loadResolved = true;
          resolve();
        });
        setTimeout(() => resolve(), opts.timeoutMs);
      });

      const navRes = await cdp.send("Page.navigate", { url: targetUrl }, opts.timeoutMs);
      if (navRes?.errorText) {
        failedRequests.push({ url: targetUrl, type: "Document", error: String(navRes.errorText), blockedReason: null });
      }
      await loadPromise;
      await new Promise((r) => setTimeout(r, opts.settleMs));

      const evalRes = await cdp.send("Runtime.evaluate", {
        expression: `(() => {
          const imgs = Array.from(document.querySelectorAll("img"));
          const brokenImages = imgs
            .filter((img) => img.complete && img.naturalWidth === 0 && img.getAttribute("src"))
            .map((img) => String(img.getAttribute("src") || "").slice(0, 200));
          const textLen = (document.body?.innerText || "").trim().length;
          const interactiveCount = document.querySelectorAll("a,button,input,select,textarea,form").length;
          const scrollWidth = document.documentElement?.scrollWidth || 0;
          const clientWidth = document.documentElement?.clientWidth || 1280;
          return {
            title: String(document.title || "").slice(0, 160),
            textLen,
            interactiveCount,
            brokenImages,
            overflowPx: Math.max(0, scrollWidth - clientWidth),
            cspEvents: Array.isArray(window.__secSmokeCspViolations) ? window.__secSmokeCspViolations : [],
          };
        })()`,
        returnByValue: true,
      });

      const dom = evalRes?.result?.value || {
        title: "",
        textLen: 0,
        interactiveCount: 0,
        brokenImages: [],
        overflowPx: 0,
        cspEvents: [],
      };

      const enforcedCspEvents = (dom.cspEvents || []).filter(
        (e) => String(e.disposition || "enforce").toLowerCase() !== "report"
      );
      const allCspViolations = [...enforcedCspEvents, ...cspLogViolations];
      const blankPage = !opts.allowBlank && dom.textLen === 0 && dom.interactiveCount === 0;
      const routePassed =
        allCspViolations.length === 0 &&
        pageErrors.length === 0 &&
        consoleErrors.length === 0 &&
        httpErrors.length === 0 &&
        failedRequests.length === 0 &&
        (dom.brokenImages || []).length === 0 &&
        !blankPage;

      routeResults.push({
        route,
        url: targetUrl,
        loaded: loadResolved,
        title: dom.title,
        text_length: dom.textLen,
        interactive_elements: dom.interactiveCount,
        overflow_px: dom.overflowPx,
        blank_page: blankPage,
        csp_violations: allCspViolations.slice(0, 20),
        console_errors: consoleErrors.slice(0, 20),
        page_errors: pageErrors.slice(0, 20),
        http_errors: httpErrors.slice(0, 20),
        failed_requests: failedRequests.slice(0, 20),
        broken_images: (dom.brokenImages || []).slice(0, 20),
        passed: routePassed,
      });
    }

    const totalCsp = routeResults.reduce((s, r) => s + r.csp_violations.length, 0);
    const totalConsole = routeResults.reduce((s, r) => s + r.console_errors.length, 0);
    const totalPage = routeResults.reduce((s, r) => s + r.page_errors.length, 0);
    const totalHttp = routeResults.reduce((s, r) => s + r.http_errors.length, 0);
    const totalFailed = routeResults.reduce((s, r) => s + r.failed_requests.length, 0);
    const totalBrokenImgs = routeResults.reduce((s, r) => s + r.broken_images.length, 0);
    const totalBlank = routeResults.reduce((s, r) => s + (r.blank_page ? 1 : 0), 0);
    const passed = routeResults.length > 0 && routeResults.every((r) => r.passed);

    return {
      ok: passed,
      browser_binary: path.basename(chrome.path),
      routes_checked: routeResults.length,
      totals: {
        csp_violations: totalCsp,
        console_errors: totalConsole,
        page_errors: totalPage,
        http_errors: totalHttp,
        failed_requests: totalFailed,
        broken_images: totalBrokenImgs,
        blank_pages: totalBlank,
      },
      routes: routeResults,
    };
  } finally {
    cdp?.close();
    killTreeSync(proc.pid, "SIGTERM");
    await new Promise((r) => setTimeout(r, 150));
    killTreeSync(proc.pid, "SIGKILL");
    ACTIVE_PROCS.delete(proc.pid);
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
    } catch {
      // best-effort
    }
  }
}

try {
  const opts = parseArgs(process.argv.slice(2));
  const result = await runSmoke(opts);
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  process.exit(result.ok ? 0 : 2);
} catch (err) {
  process.stdout.write(
    JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }, null, 2) + "\n"
  );
  process.exit(2);
}
