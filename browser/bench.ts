// Measures what the NativeWarden extension costs the browser it runs in, next to no extension
// at all and, optionally, the official Bitwarden extension.
//
//     npm ci                  (once)
//     npm run bench           (or `node bench.ts --help`)
//
// Every configuration runs in a fresh, throwaway browser profile on local test pages. The
// profile cannot resolve any host name but localhost, so nothing reaches the network, and no
// real browser profile or vault is touched:
//
// - `none`: no extension. The baseline the other columns are compared with.
// - `nativewarden`: the extension with its optional in-page features off, as installed.
// - `nativewarden-in-page`: the same with the inline field button and save detection turned
//   on, so their content scripts run in every page.
// - `bitwarden`: the official Bitwarden extension with its default settings, when
//   `--bitwarden` names its unpacked folder.
//
// NativeWarden runs from a `--testing` build, whose only difference is that it may read the
// localhost test pages without asking, so the in-page features turn on without a permission
// prompt, and its popup can be opened in a tab for a chosen page (`popup.html?tab=<id>`).
//
// What is measured, in each fresh browser:
//
// - Page views: main-thread time of the page's renderer while loading and settling a login
//   page, an article with iframes, and a page that keeps changing its DOM; the CPU time of all
//   browser processes per view; and how much extension script runs in each page.
// - A login form: main-thread and all-process CPU time while an empty login field has focus,
//   while typing into the form, and on submitting it and for 8 seconds after.
// - Footprint: memory of all browser processes with six tabs open, and the JavaScript heap of
//   the extension's background contexts that are still running.
// - The popup: time from opening it to listing the page's logins, to filling a single match
//   at once, and to answering a vault search.
//
// When `NW_TEST_SERVER`, `NW_TEST_PLAIN_EMAIL`, and `NW_TEST_PLAIN_PASSWORD` name a test
// account (see docs/browser-extension.md#benchmark), both extensions log in to it and keep the
// vault unlocked, as they are normally used. `nw` runs a local agent in a scratch data
// directory and answers the extension as its native messaging host; Bitwarden logs in through
// a self-signed HTTPS proxy, since it refuses plain-HTTP servers. Without an account,
// NativeWarden reports that the app is not running, Bitwarden stays logged out, and the popup
// is not measured.
//
// Needs a Chromium-based browser that loads unpacked extensions over the DevTools pipe (Chrome
// for Testing or Chromium) and runs on macOS and Linux, where browsers read the native
// messaging host from the throwaway profile. Opens a browser window per run, because
// Bitwarden's popup does not render headless; `--headless` skips it.

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import * as tls from "node:tls";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(here);

/** Chromium extension ID of local builds, derived from the manifest `key`. */
const OURS = "fiecdogjilgghmpnbkkjfobbdhokkkim";

/** How long a page is left to settle after its `load` event, so deferred extension work is counted. */
const SETTLE = 2000;
/**
 * How long a submitted login form is followed. NativeWarden's save detection checks the page up
 * to 7 seconds after a submission, so that work counts as submitting and not as what comes next.
 */
const SUBMITTED = 8000;
/** How long an empty login field keeps focus while it is measured. */
const FOCUSED = 3000;
/** Text typed into the login form. */
const TYPED = { email: "someone@example.com", password: "correct horse battery staple" };

function stop(why: string): never {
  console.error(why);
  process.exit(1);
}

const later = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

/** Polls `check` until it returns something truthy, ignoring errors while waiting. */
async function until(what: string, check: () => Promise<unknown>, within = 30_000): Promise<void> {
  const end = Date.now() + within;
  for (;;) {
    try {
      if (await check()) return;
    } catch {
      // Not there yet.
    }
    if (Date.now() > end) throw new Error(`Timed out waiting for ${what}.`);
    await later(100);
  }
}

// ---------------------------------------------------------------------------------------------
// Options

const configurations = ["none", "nativewarden", "nativewarden-in-page", "bitwarden"] as const;
type Configuration = (typeof configurations)[number];

interface Options {
  browser: string;
  bitwarden: string | undefined;
  nw: string | undefined;
  rounds: number;
  views: number;
  logins: number;
  only: Configuration[];
  json: string | undefined;
  headless: boolean;
}

const usage = `Usage: node bench.ts [options]

  --browser PATH     Chromium-based browser to run (default: $NW_BENCH_BROWSER, else one found here)
  --bitwarden DIR    Unpacked official Bitwarden extension to compare with
  --nw PATH          nw binary answering the extension (default: ../core/target/release/nw)
  --rounds N         Fresh browser sessions per configuration (default: 3)
  --views N          Loads of each test page per session (default: 5)
  --logins N         Logins the test vault should hold (default: 500)
  --only LIST        Configurations to run, comma-separated (${configurations.join(", ")})
  --json FILE        Also write every sample to FILE
  --headless         Run without a window (Bitwarden's popup does not render headless)`;

/** Finds Chrome for Testing (as installed by Playwright), Chromium, or Chrome. */
function aBrowser(): string | undefined {
  const home = os.homedir();
  const found: string[] = [];
  const playwright = (cache: string, ...within: string[]): void => {
    if (!fs.existsSync(cache)) return;
    const builds = fs
      .readdirSync(cache)
      .filter((one) => /^chromium-\d+$/.test(one))
      .sort((one, other) => Number(other.slice(9)) - Number(one.slice(9)));
    for (const build of builds) for (const one of within) found.push(path.join(cache, build, one));
  };
  if (process.platform === "darwin") {
    const testing = "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing";
    playwright(path.join(home, "Library", "Caches", "ms-playwright"), `chrome-mac-arm64/${testing}`, `chrome-mac/${testing}`);
    found.push(
      `/Applications/${testing}`,
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    );
  } else {
    playwright(path.join(home, ".cache", "ms-playwright"), "chrome-linux64/chrome", "chrome-linux/chrome");
    found.push("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome");
  }
  return found.find((one) => fs.existsSync(one));
}

function options(): Options {
  const given = process.argv.slice(2);
  const built = path.join(root, "core", "target", "release", "nw");
  const told: Options = {
    browser: process.env["NW_BENCH_BROWSER"] ?? "",
    bitwarden: undefined,
    nw: fs.existsSync(built) ? built : undefined,
    rounds: 3,
    views: 5,
    logins: 500,
    only: [...configurations],
    json: undefined,
    headless: false,
  };
  const value = (at: number): string => given[at + 1] ?? stop(`${given[at]} needs a value.\n\n${usage}`);
  const count = (at: number): number => {
    const said = Number(value(at));
    return Number.isInteger(said) && said > 0 ? said : stop(`${given[at]} needs a positive whole number.`);
  };
  for (let at = 0; at < given.length; at++) {
    const one = given[at];
    if (one === "--browser") told.browser = value(at++);
    else if (one === "--bitwarden") told.bitwarden = path.resolve(value(at++));
    else if (one === "--nw") told.nw = path.resolve(value(at++));
    else if (one === "--rounds") told.rounds = count(at++);
    else if (one === "--views") told.views = count(at++);
    else if (one === "--logins") told.logins = Math.max(3, count(at++));
    else if (one === "--json") told.json = path.resolve(value(at++));
    else if (one === "--headless") told.headless = true;
    else if (one === "--only") {
      const named = value(at++).split(",");
      for (const name of named) {
        if (!(configurations as readonly string[]).includes(name)) stop(`Unknown configuration: ${name}\n\n${usage}`);
      }
      told.only = configurations.filter((name) => named.includes(name));
    } else if (one === "--help" || one === "-h") {
      console.log(usage);
      process.exit(0);
    } else stop(`Unknown option: ${one}\n\n${usage}`);
  }
  told.browser ||= aBrowser() ?? stop("No Chromium-based browser found. Pass one with --browser.");
  if (told.bitwarden && !fs.existsSync(path.join(told.bitwarden, "manifest.json"))) {
    stop(`No manifest.json in ${told.bitwarden}. Pass the unzipped Bitwarden extension folder.`);
  }
  if (!told.bitwarden) told.only = told.only.filter((name) => name !== "bitwarden");
  if (told.nw && !fs.existsSync(told.nw)) stop(`${told.nw} does not exist.`);
  return told;
}

// ---------------------------------------------------------------------------------------------
// Chrome DevTools Protocol over a pipe

interface Heard {
  method: string;
  params: Record<string, unknown>;
  sessionId?: string;
}

interface Tab {
  target: string;
  session: string;
}

interface Process {
  type: string;
  id: number;
  cpuTime: number;
}

interface Target {
  targetId: string;
  type: string;
  url: string;
}

/**
 * A browser started with `--remote-debugging-pipe`: it reads protocol messages from file
 * descriptor 3 and writes to 4, each terminated by a NUL byte. The pipe also allows loading
 * unpacked extensions, which recent Chrome no longer allows from the command line.
 */
class Browser {
  readonly profile: string;
  private readonly child: ChildProcess;
  private readonly to: NodeJS.WritableStream;
  private asked = 0;
  private gone = false;
  private readonly waiting = new Map<number, { done: (value: unknown) => void; fail: (why: Error) => void }>();
  private readonly listeners = new Set<(heard: Heard) => void>();

  constructor(binary: string, profile: string, flags: string[], env: NodeJS.ProcessEnv) {
    this.profile = profile;
    this.child = spawn(binary, [`--user-data-dir=${profile}`, "--remote-debugging-pipe", ...flags, "about:blank"], {
      stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"],
      env: { ...process.env, ...env },
    });
    this.child.once("exit", () => {
      this.gone = true;
      for (const { fail } of this.waiting.values()) fail(new Error("The browser exited."));
      this.waiting.clear();
    });
    this.to = this.child.stdio[3] as NodeJS.WritableStream;
    let pending = Buffer.alloc(0);
    (this.child.stdio[4] as NodeJS.ReadableStream).on("data", (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      for (let end = pending.indexOf(0); end >= 0; end = pending.indexOf(0)) {
        const said = JSON.parse(pending.subarray(0, end).toString("utf8")) as {
          id?: number;
          result?: unknown;
          error?: { message: string };
        } & Heard;
        pending = pending.subarray(end + 1);
        if (said.id === undefined) {
          for (const listener of [...this.listeners]) listener(said);
          continue;
        }
        const waiter = this.waiting.get(said.id);
        this.waiting.delete(said.id);
        if (said.error) waiter?.fail(new Error(said.error.message));
        else waiter?.done(said.result);
      }
    });
  }

  send<T = Record<string, unknown>>(method: string, params: object = {}, session?: string, within = 60_000): Promise<T> {
    if (this.gone) return Promise.reject(new Error("The browser exited."));
    const id = ++this.asked;
    this.to.write(JSON.stringify(session ? { id, method, params, sessionId: session } : { id, method, params }) + "\0");
    return new Promise<T>((done, fail) => {
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        fail(new Error(`${method} timed out.`));
      }, within);
      this.waiting.set(id, {
        done: (value) => {
          clearTimeout(timer);
          done(value as T);
        },
        fail: (why) => {
          clearTimeout(timer);
          fail(new Error(`${method}: ${why.message}`));
        },
      });
    });
  }

  /** Resolves with the parameters of the next `method` event for `session` that `matches`. */
  next(
    method: string,
    session: string | undefined,
    matches: (params: Record<string, unknown>) => boolean = () => true,
    within = 60_000,
  ): Promise<Record<string, unknown>> {
    return new Promise((done, fail) => {
      const listener = (heard: Heard): void => {
        if (heard.method !== method || heard.sessionId !== session || !matches(heard.params)) return;
        clearTimeout(timer);
        this.listeners.delete(listener);
        done(heard.params);
      };
      const timer = setTimeout(() => {
        this.listeners.delete(listener);
        fail(new Error(`Timed out waiting for ${method}.`));
      }, within);
      this.listeners.add(listener);
    });
  }

  /** Calls `listener` for every event until the returned function is called. */
  hear(listener: (heard: Heard) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  async evaluate<T>(session: string, expression: string, gesture = false): Promise<T> {
    const got = await this.send<{
      result: { value?: unknown };
      exceptionDetails?: { text: string; exception?: { description?: string } };
    }>("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: gesture }, session);
    if (got.exceptionDetails) throw new Error(got.exceptionDetails.exception?.description ?? got.exceptionDetails.text);
    return got.result.value as T;
  }

  async open(): Promise<Tab> {
    const { targetId } = await this.send<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await this.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    await this.send("Page.enable", {}, sessionId);
    // Let the page believe it has focus even when another window does, so focus events fire.
    await this.send("Emulation.setFocusEmulationEnabled", { enabled: true }, sessionId);
    return { target: targetId, session: sessionId };
  }

  /** Navigates and waits for the `load` event, then `settle` milliseconds more. */
  async go(tab: Tab, url: string, settle = 0): Promise<void> {
    const loaded = this.next("Page.loadEventFired", tab.session);
    const { errorText } = await this.send<{ errorText?: string }>("Page.navigate", { url }, tab.session);
    if (errorText) throw new Error(`Could not load ${url}: ${errorText}`);
    await loaded;
    if (settle) await later(settle);
  }

  async shut(tab: Tab): Promise<void> {
    try {
      await this.send("Target.closeTarget", { targetId: tab.target });
    } catch {
      // Already closed, for example by the popup itself.
    }
  }

  async targets(): Promise<Target[]> {
    return (await this.send<{ targetInfos: Target[] }>("Target.getTargets")).targetInfos;
  }

  async processes(): Promise<Process[]> {
    return (await this.send<{ processInfo: Process[] }>("SystemInfo.getProcessInfo")).processInfo;
  }

  async load(folder: string): Promise<string> {
    return (await this.send<{ id: string }>("Extensions.loadUnpacked", { path: folder })).id;
  }

  async close(): Promise<void> {
    const exited = new Promise<void>((done) => (this.gone ? done() : this.child.once("exit", () => done())));
    this.send("Browser.close").catch(() => {});
    await Promise.race([exited, later(10_000)]);
    if (!this.gone) this.child.kill("SIGKILL");
    await exited;
    fs.rmSync(this.profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

/** CPU seconds of each browser process, by process ID. */
function cpuOf(processes: Process[]): Map<number, number> {
  return new Map(processes.map((one) => [one.id, one.cpuTime]));
}

/** Milliseconds of CPU time all browser processes used since `before` (processes that exited are not counted). */
function cpuSince(before: Map<number, number>, after: Process[]): number {
  return after.reduce((sum, one) => sum + Math.max(0, one.cpuTime - (before.get(one.id) ?? 0)), 0) * 1000;
}

/** Resident memory of the given processes in bytes, or undefined where `ps` is not available. */
function memoryOf(ids: number[]): number | undefined {
  if (process.platform === "win32" || ids.length === 0) return undefined;
  const got = spawnSync("ps", ["-o", "rss=", "-p", ids.join(",")], { encoding: "utf8" });
  if (got.status !== 0 && !got.stdout) return undefined;
  return got.stdout.split("\n").reduce((sum, line) => sum + (Number(line.trim()) || 0), 0) * 1024;
}

/** Restarts the page's performance counters, so the next reading covers only what follows. */
async function restart(browser: Browser, tab: Tab): Promise<void> {
  await browser.send("Performance.disable", {}, tab.session);
  // Thread time counts only what the main thread spends running, not time it waits for a core.
  await browser.send("Performance.enable", { timeDomain: "threadTicks" }, tab.session);
}

async function counted(browser: Browser, tab: Tab): Promise<Record<string, number>> {
  const { metrics } = await browser.send<{ metrics: { name: string; value: number }[] }>(
    "Performance.getMetrics",
    {},
    tab.session,
  );
  return Object.fromEntries(metrics.map((one) => [one.name, one.value]));
}

async function click(browser: Browser, tab: Tab, selector: string): Promise<void> {
  const box = await browser.evaluate<number[]>(
    tab.session,
    `(() => { const found = document.querySelector(${JSON.stringify(selector)}); if (!found) throw new Error("No ${selector} in " + location.href + ": " + document.documentElement.outerHTML.slice(0, 300)); const box = found.getBoundingClientRect(); return [box.left + box.width / 2, box.top + box.height / 2]; })()`,
  );
  const [x, y] = box as [number, number];
  await browser.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y }, tab.session);
  for (const type of ["mousePressed", "mouseReleased"]) {
    await browser.send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 }, tab.session);
  }
}

async function type(browser: Browser, tab: Tab, text: string): Promise<void> {
  for (const key of text) {
    await browser.send("Input.dispatchKeyEvent", { type: "keyDown", key, text: key, unmodifiedText: key }, tab.session);
    await browser.send("Input.dispatchKeyEvent", { type: "keyUp", key }, tab.session);
    await later(30);
  }
}

// ---------------------------------------------------------------------------------------------
// Test pages

const words =
  "Lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore et dolore magna aliqua Ut enim ad minim veniam quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat".split(
    " ",
  );
const prose = (count: number, from: number): string =>
  Array.from({ length: count }, (_, at) => words[(from + at * 7) % words.length]).join(" ");
const links = (count: number, from = 0): string =>
  Array.from({ length: count }, (_, at) => `<a href="/article?${from + at}">${prose(2, from + at)}</a>`).join(" ");
const style = `<style>
  body { font: 16px/1.5 system-ui, sans-serif; margin: 0; color: #222 }
  header, footer { background: #234; color: #fff; padding: 12px 24px }
  header a, footer a { color: #fff; margin-right: 12px }
  main { max-width: 760px; margin: 32px auto; padding: 0 16px }
  form label { display: block; margin-top: 16px }
  form input:not([type="checkbox"]) { display: block; width: 100%; box-sizing: border-box; padding: 8px; font: inherit }
  button { margin-top: 16px; padding: 8px 16px; font: inherit }
  .card { border: 1px solid #ccc; border-radius: 6px; padding: 8px 12px; margin: 8px 0 }
  iframe { width: 100%; height: 160px; border: 1px solid #ccc }
</style>`;
const page = (title: string, body: string): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>${style}</head><body>${body}</body></html>`;

/** Test pages, by path: a login page, an article with iframes, and a page that keeps changing. */
const pages: Record<string, string> = {
  "/login": page(
    "Sign in",
    `<header><nav>${links(8)}</nav></header>
    <main>
      <h1>Sign in</h1>
      <form action="/welcome" method="post">
        <label for="email">Email</label>
        <input id="email" name="email" type="email" autocomplete="username">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password">
        <label><input type="checkbox" name="remember"> Keep me signed in</label>
        <button type="submit">Sign in</button>
      </form>
      <p><a href="/article">Forgot your password?</a></p>
    </main>
    <footer>${links(12, 40)}</footer>`,
  ),
  "/article": page(
    "An article",
    `<header><nav>${links(30)}</nav><form role="search"><input type="search" name="q" placeholder="Search"></form></header>
    <main>
      <h1>${prose(8, 3)}</h1>
      ${Array.from({ length: 40 }, (_, at) => `<p>${prose(70, at)} <a href="/article?p${at}">${prose(3, at)}</a></p>${at % 13 === 6 ? `<iframe src="/frame?${at}" title="Advertisement"></iframe>` : ""}`).join("\n")}
      <aside><h2>More</h2><ul>${Array.from({ length: 50 }, (_, at) => `<li>${links(1, at)}</li>`).join("")}</ul></aside>
      <form><label for="news">Get the newsletter</label><input id="news" type="email" name="news"><button>Subscribe</button></form>
    </main>
    <footer>${links(20, 80)}</footer>`,
  ),
  "/frame": page(
    "Advertisement",
    `<div class="card"><strong>${prose(4, 9)}</strong><p>${prose(20, 2)}</p><a href="/article">${prose(2, 5)}</a>
    <form><input type="email" name="offer" placeholder="Email"><button>Go</button></form></div>`,
  ),
  "/app": page(
    "An app",
    `<header><nav>${links(10)}</nav></header>
    <main id="app"><h1>Dashboard</h1></main>
    <script>
      // Renders 200 cards over a few hundred milliseconds, then asks to sign in again in a modal
      // dialog, then updates every card's status for half a second, like a busy single-page app.
      const app = document.getElementById("app");
      let made = 0;
      function grow() {
        for (let one = 0; one < 20; one++, made++) {
          const card = document.createElement("section");
          card.className = "card";
          card.innerHTML = "<h3>Item " + made + "</h3><p>Status: <span class=status>ok</span></p><input type=text placeholder='A note'> <button>Save</button>";
          app.append(card);
        }
        if (made < 200) setTimeout(grow, 16);
        else signIn();
      }
      function signIn() {
        const asking = document.createElement("dialog");
        asking.innerHTML = "<form method=dialog><h2>Session expired</h2><input type=email autocomplete=username name=u><input type=password autocomplete=current-password name=p><button>Sign in</button></form>";
        document.body.append(asking);
        asking.showModal();
        tick(0);
      }
      function tick(times) {
        for (const status of document.querySelectorAll(".status")) status.textContent = times % 2 ? "ok" : "syncing";
        if (times < 10) setTimeout(() => tick(times + 1), 50);
      }
      grow();
    </script>`,
  ),
  "/welcome": page("Welcome", `<header><nav>${links(8)}</nav></header><main><h1>Welcome back</h1><p>${prose(40, 1)}</p></main>`),
};

/** The test pages measured on every page view, with what they stand for. */
const viewed: [path: string, what: string][] = [
  ["/login", "login page"],
  ["/article", "article with 3 iframes"],
  ["/app", "app that keeps changing its DOM"],
];

function serve(): Promise<{ port: number; close: () => void }> {
  const server = http.createServer((request, response) => {
    const body = pages[new URL(request.url ?? "/", "http://localhost").pathname];
    request.resume();
    response.writeHead(body ? 200 : 404, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    response.end(body ?? "Not found");
  });
  return new Promise((done) =>
    server.listen(0, "127.0.0.1", () =>
      done({ port: (server.address() as net.AddressInfo).port, close: () => server.close() }),
    ),
  );
}

// ---------------------------------------------------------------------------------------------
// The test vault

interface Vault {
  nw: string;
  data: string;
  server: string;
  email: string;
  password: string;
  logins: number;
}

function nw(vault: { nw: string; data: string }, given: string[], input?: string): string {
  const done = spawnSync(vault.nw, ["--no-prompt", ...given], {
    input: input ?? "",
    encoding: "utf8",
    env: { ...process.env, NW_DATA_DIR: vault.data },
  });
  if (done.status !== 0) stop(`nw ${given[0]} failed: ${done.stderr || done.stdout}`);
  return done.stdout;
}

/**
 * Logins the vault should hold: two for the test pages on 127.0.0.1 (so the popup lists them),
 * one for localhost (so it fills it at once), and the rest for other sites.
 */
function seeds(count: number): { name: string; username: string; uri: string }[] {
  const made = [
    { name: "Bench here", username: "first@example.com", uri: "http://127.0.0.1/" },
    { name: "Bench here too", username: "second@example.com", uri: "http://127.0.0.1/" },
    { name: "Bench only", username: "only@example.com", uri: "http://localhost/" },
  ];
  for (let at = made.length; at < count; at++) {
    const number = String(at).padStart(4, "0");
    made.push({ name: `Site ${number}`, username: `user${number}@example.com`, uri: `https://site${number}.example/login` });
  }
  return made;
}

/** Logs `nw` in to the test account in a scratch data directory and adds any missing logins. */
function unlock(given: Options, scratch: string): Vault | undefined {
  const server = process.env["NW_TEST_SERVER"];
  const email = process.env["NW_TEST_PLAIN_EMAIL"];
  const password = process.env["NW_TEST_PLAIN_PASSWORD"];
  if (!server || !email || !password) {
    console.log("NW_TEST_SERVER, NW_TEST_PLAIN_EMAIL, and NW_TEST_PLAIN_PASSWORD are not set: measuring with no vault.");
    return undefined;
  }
  if (!given.nw) stop("No nw binary to answer the extension. Build it (cargo build --release -p nw-cli) or pass --nw.");
  const vault = { nw: given.nw, data: path.join(scratch, "vault"), server, email, password, logins: 0 };
  fs.mkdirSync(vault.data, { recursive: true });
  nw(vault, ["login", "--server", server, "--email", email, "--password-stdin", "--allow-unencrypted"], `${password}\n`);
  const held = JSON.parse(nw(vault, ["list", "--json"])) as { name: string }[];
  const names = new Set(held.map((one) => one.name));
  const missing = seeds(given.logins).filter((one) => !names.has(one.name));
  if (missing.length > 0) console.log(`Adding ${missing.length} logins to the test vault...`);
  for (const one of missing) {
    nw(vault, ["add", one.name, "--username", one.username, "--password-stdin", "--uri", one.uri], `the password for ${one.name}\n`);
  }
  vault.logins = held.length + missing.length;
  nw(vault, ["browser", "on"]);
  return vault;
}

/** Resident memory of the agent holding the vault, outside the browser. */
function agentMemory(vault: Vault): number | undefined {
  const holding = spawnSync("lsof", ["-t", path.join(vault.data, "agent.lock")], { encoding: "utf8" });
  const ids = holding.stdout.split("\n").map(Number).filter((one) => one > 0);
  return memoryOf(ids);
}

/** A self-signed HTTPS proxy in front of the plain-HTTP test server, for Bitwarden. */
function front(server: string, scratch: string): Promise<{ url: string; close: () => void }> {
  const key = path.join(scratch, "front-key.pem");
  const certificate = path.join(scratch, "front.pem");
  const made = spawnSync(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", certificate, "-days", "2",
      "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
    { encoding: "utf8" },
  );
  if (made.status !== 0) stop(`openssl could not make a certificate for Bitwarden's HTTPS proxy: ${made.stderr}`);
  const onward = new URL(server);
  const proxy = tls.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(certificate) }, (socket) => {
    const to = net.connect(Number(onward.port || 80), onward.hostname);
    socket.pipe(to).pipe(socket);
    to.on("error", () => socket.destroy());
    socket.on("error", () => to.destroy());
  });
  return new Promise((done) =>
    proxy.listen(0, "127.0.0.1", () =>
      done({ url: `https://127.0.0.1:${(proxy.address() as net.AddressInfo).port}`, close: () => proxy.close() }),
    ),
  );
}

// ---------------------------------------------------------------------------------------------
// Setting up each configuration

/** Turns on NativeWarden's inline field button and save detection from its options page. */
async function inPages(browser: Browser): Promise<void> {
  const tab = await browser.open();
  await browser.go(tab, `chrome-extension://${OURS}/options.html`);
  for (const id of ["field", "save"]) {
    await until(`the ${id} toggle`, () => browser.evaluate(tab.session, `!document.getElementById("${id}-on").disabled`));
    await browser.evaluate(tab.session, `document.getElementById("${id}-on").click()`, true);
    await until(`the ${id} content script`, () =>
      browser.evaluate(tab.session, `chrome.scripting.getRegisteredContentScripts({ ids: ["${id}"] }).then((found) => found.length === 1)`),
    );
  }
  await browser.shut(tab);
}

/** Helpers defined in each step run in Bitwarden's popup. */
const bitwardenHelpers = `
  const byText = (text, among = "button, a") => [...document.querySelectorAll(among)].find((one) => one.innerText.trim() === text);
  const put = (field, value) => {
    field.focus();
    field.value = value;
    field.dispatchEvent(new Event("input", { bubbles: true }));
    field.dispatchEvent(new Event("change", { bubbles: true }));
  };`;

/** Bitwarden's popup shows its vault once it lists at least one item. */
const bitwardenListed = `!!document.querySelector("bit-item") && location.hash.startsWith("#/tabs/vault")`;

/**
 * Logs Bitwarden in to the test account through its popup, choosing the self-hosted test server
 * first. Follows the screens of Bitwarden 2026.11, and stops before entering anything if they
 * differ.
 */
async function logInToBitwarden(browser: Browser, id: string, server: string, vault: Vault): Promise<void> {
  const tab = await browser.open();
  const run = <T>(script: string): Promise<T> => browser.evaluate<T>(tab.session, `(async () => { ${bitwardenHelpers}\n${script} })()`);
  const wait = async (what: string, script: string, within?: number): Promise<void> => {
    try {
      await until(what, () => run(`return ${script};`), within);
    } catch (why) {
      // Say where it stopped, since a new Bitwarden version may have changed its screens.
      const there = await run<string>(`return location.href + "\\n" + document.body.innerText.slice(0, 500);`).catch(() => "");
      throw new Error(`${(why as Error).message} Bitwarden's popup shows: ${there}`);
    }
  };
  /** Runs `action` until `reached` holds, since a click during a screen transition can be lost. */
  const act = async (what: string, action: string, reached: string): Promise<void> => {
    for (let tries = 1; ; tries++) {
      await run(action).catch(() => {});
      try {
        return await wait(what, reached, 2000);
      } catch (why) {
        if (tries === 10) throw why;
      }
    }
  };
  await browser.go(tab, `chrome-extension://${id}/popup/index.html`);
  // On a first run, Bitwarden may ask to become the browser's password manager, then welcomes.
  const welcomed = `document.getElementById("email") || document.getElementById("welcome-page_button_log-in") || byText("Log in")`;
  await wait("Bitwarden's first screen", `!!(document.getElementById("default-password-manager-prompt_button_skip-for-now") || ${welcomed})`);
  await act("Bitwarden's welcome screen", `document.getElementById("default-password-manager-prompt_button_skip-for-now")?.click();`, `!!(${welcomed})`);
  await act(
    "Bitwarden's server menu",
    `if (!document.getElementById("email")) (document.getElementById("welcome-page_button_log-in") ?? byText("Log in")).click();`,
    `!!document.getElementById("email") && !!byText("bitwarden.com")`,
  );
  await act("the self-hosted choice", `byText("bitwarden.com").click();`, `!!byText("self-hosted", ".cdk-overlay-container button")`);
  await act(
    "the server address field",
    `byText("self-hosted", ".cdk-overlay-container button").click();`,
    `!!document.getElementById("self_hosted_env_settings_form_input_base_url")`,
  );
  await act(
    "the self-hosted server to be chosen",
    `put(document.getElementById("self_hosted_env_settings_form_input_base_url"), ${JSON.stringify(server)}); byText("Save", ".cdk-overlay-container button").click();`,
    `/Accessing:\\s*self-hosted/.test(document.body.innerText) && !document.getElementById("self_hosted_env_settings_form_input_base_url")`,
  );
  // Only once the test server is chosen does the account go in.
  await act(
    "the master password field",
    `put(document.getElementById("email"), ${JSON.stringify(vault.email)}); byText("Continue").click();`,
    `document.getElementById("masterPassword")?.offsetParent != null`,
  );
  await run(`put(document.getElementById("masterPassword"), ${JSON.stringify(vault.password)}); byText("Log in").click();`);
  await wait("Bitwarden's unlocked vault", bitwardenListed, 180_000);
  await browser.shut(tab);
}

// ---------------------------------------------------------------------------------------------
// Measurements

/** Samples from all sessions of one configuration. */
interface Samples {
  views: Record<string, { task: number[]; script: number[] }>;
  viewCpu: number[];
  scripts: Record<string, { count: number; bytes: number; worlds: number }>;
  focused: { task: number[]; cpu: number[] };
  typing: { task: number[]; cpu: number[] };
  submit: number[];
  frames: number[];
  memory: number[];
  processes: number[];
  background: number[];
  listed: number[];
  filled: number[];
  searched: number[];
}

function noSamples(): Samples {
  return {
    views: Object.fromEntries(viewed.map(([at]) => [at, { task: [], script: [] }])),
    viewCpu: [],
    scripts: {},
    focused: { task: [], cpu: [] },
    typing: { task: [], cpu: [] },
    submit: [],
    frames: [],
    memory: [],
    processes: [],
    background: [],
    listed: [],
    filled: [],
    searched: [],
  };
}

/** Counts the scripts an extension runs in each test page, how big they are, and the worlds it makes. */
async function inventory(browser: Browser, base: string, id: string | undefined, into: Samples): Promise<void> {
  const tab = await browser.open();
  const worlds = new Set<number>();
  const scripts = new Map<string, number>();
  const unhear = browser.hear((heard) => {
    if (heard.sessionId !== tab.session || !id) return;
    if (heard.method === "Runtime.executionContextCreated") {
      const context = heard.params["context"] as { id: number; origin: string; auxData?: { type?: string } };
      if (context.auxData?.type === "isolated" && context.origin.includes(id)) worlds.add(context.id);
    } else if (heard.method === "Debugger.scriptParsed") {
      const script = heard.params as { scriptId: string; executionContextId: number; length: number; url: string };
      if (worlds.has(script.executionContextId) || script.url.includes(id)) scripts.set(script.scriptId, script.length);
    }
  });
  await browser.send("Runtime.enable", {}, tab.session);
  await browser.send("Debugger.enable", {}, tab.session);
  for (const [at] of viewed) {
    worlds.clear();
    scripts.clear();
    await browser.go(tab, base + at, SETTLE);
    into.scripts[at] = {
      count: scripts.size,
      bytes: [...scripts.values()].reduce((sum, one) => sum + one, 0),
      worlds: worlds.size,
    };
  }
  unhear();
  await browser.shut(tab);
}

/** Loads each test page `views` times in one tab, reading the page's counters after each. */
async function pageViews(browser: Browser, base: string, views: number, into: Samples): Promise<void> {
  const tab = await browser.open();
  await browser.send("Page.bringToFront", {}, tab.session);
  const before = cpuOf(await browser.processes());
  for (const [at] of viewed) {
    for (let time = 0; time < views; time++) {
      await restart(browser, tab);
      await browser.go(tab, base + at, SETTLE);
      const got = await counted(browser, tab);
      into.views[at]?.task.push((got["TaskDuration"] ?? 0) * 1000);
      into.views[at]?.script.push((got["ScriptDuration"] ?? 0) * 1000);
    }
  }
  into.viewCpu.push(cpuSince(before, await browser.processes()) / (views * viewed.length));
  await browser.shut(tab);
}

/** Focuses the empty email field, types into the login form, and submits it. */
async function loginForm(browser: Browser, base: string, id: string | undefined, times: number, into: Samples): Promise<void> {
  const tab = await browser.open();
  await browser.send("Page.bringToFront", {}, tab.session);
  for (let time = 0; time < times; time++) {
    await browser.go(tab, `${base}/login`, SETTLE);
    await click(browser, tab, "#email");
    await restart(browser, tab);
    let before = cpuOf(await browser.processes());
    await later(FOCUSED);
    into.focused.task.push(((await counted(browser, tab))["TaskDuration"] ?? 0) * 1000);
    into.focused.cpu.push(cpuSince(before, await browser.processes()));
    into.frames.push(id ? (await browser.targets()).filter((one) => one.type === "iframe" && one.url.includes(id)).length : 0);

    await restart(browser, tab);
    before = cpuOf(await browser.processes());
    await type(browser, tab, TYPED.email);
    await click(browser, tab, "#password");
    await type(browser, tab, TYPED.password);
    into.typing.task.push(((await counted(browser, tab))["TaskDuration"] ?? 0) * 1000);
    into.typing.cpu.push(cpuSince(before, await browser.processes()));

    before = cpuOf(await browser.processes());
    const landed = browser.next("Page.loadEventFired", tab.session);
    await browser.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" }, tab.session);
    await browser.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 }, tab.session);
    await landed;
    await later(SUBMITTED);
    into.submit.push(cpuSince(before, await browser.processes()));
  }
  await browser.shut(tab);
}

/** Opens six tabs, lets them settle, and reads the memory of every browser process. */
async function footprint(browser: Browser, base: string, id: string | undefined, into: Samples): Promise<void> {
  const tabs: Tab[] = [];
  for (const [at] of [...viewed, ...viewed]) {
    const tab = await browser.open();
    await browser.go(tab, base + at);
    tabs.push(tab);
  }
  await later(5000);
  const processes = await browser.processes();
  const memory = memoryOf(processes.map((one) => one.id));
  if (memory !== undefined) into.memory.push(memory);
  into.processes.push(processes.length);
  let heap = 0;
  const behind = id
    ? (await browser.targets()).filter((one) => one.url.startsWith(`chrome-extension://${id}/`) && !["page", "iframe"].includes(one.type))
    : [];
  for (const one of behind) {
    try {
      const { sessionId } = await browser.send<{ sessionId: string }>("Target.attachToTarget", { targetId: one.targetId, flatten: true });
      heap += (await browser.send<{ usedSize: number }>("Runtime.getHeapUsage", {}, sessionId)).usedSize;
      await browser.send("Target.detachFromTarget", { sessionId });
    } catch {
      // It stopped in the meantime.
    }
  }
  into.background.push(heap);
  for (const tab of tabs) await browser.shut(tab);
}

/**
 * Reports, through a page binding, when a page starts and when `condition` first holds.
 * Installed before the page's own scripts run.
 */
const probe = (condition: string): string => `(() => {
  nwBench(JSON.stringify({ at: "start", time: performance.timeOrigin }));
  const check = () => {
    if (!(${condition})) return false;
    nwBench(JSON.stringify({ at: "listed", time: performance.now() }));
    return true;
  };
  const watching = new MutationObserver(() => check() && watching.disconnect());
  watching.observe(document, { subtree: true, childList: true, characterData: true });
})();`;

/** Reports when a password field on the page receives a value. */
const fillProbe = `document.addEventListener("input", (event) => {
  if (event.target.type === "password") nwBench(JSON.stringify({ at: "filled", time: performance.timeOrigin + performance.now() }));
}, true);`;

async function probed(browser: Browser, tab: Tab, script: string): Promise<void> {
  await browser.send("Runtime.addBinding", { name: "nwBench" }, tab.session);
  await browser.send("Runtime.enable", {}, tab.session);
  await browser.send("Page.addScriptToEvaluateOnNewDocument", { source: script }, tab.session);
}

function reported(browser: Browser, tab: Tab, at: string): Promise<number> {
  return browser
    .next("Runtime.bindingCalled", tab.session, (params) => (JSON.parse(String(params["payload"])) as { at: string }).at === at)
    .then((params) => (JSON.parse(String(params["payload"])) as { time: number }).time);
}

/** Times NativeWarden's popup: listing two matches, filling a single match at once, and searching. */
async function ourPopup(browser: Browser, port: number, times: number, into: Samples): Promise<void> {
  const two = await browser.open();
  await browser.go(two, `http://127.0.0.1:${port}/login`);
  const one = await browser.open();
  await probed(browser, one, fillProbe);
  await browser.go(one, `http://localhost:${port}/login`);
  const own = await browser.open();
  await browser.go(own, `chrome-extension://${OURS}/options.html`);
  const tabs = await browser.evaluate<[number, string][]>(own.session, `chrome.tabs.query({}).then((tabs) => tabs.map((tab) => [tab.id, tab.url]))`);
  await browser.shut(own);
  const idOf = (url: string): number => tabs.find(([, at]) => at === url)?.[0] ?? stop(`No tab for ${url}`);
  const listing = `/popup.html?tab=${idOf(`http://127.0.0.1:${port}/login`)}`;
  const filling = `/popup.html?tab=${idOf(`http://localhost:${port}/login`)}`;

  for (let time = 0; time < times; time++) {
    const popup = await browser.open();
    await probed(browser, popup, probe(`document.querySelectorAll("#logins button").length === 2`));
    const listed = reported(browser, popup, "listed");
    await browser.send("Page.navigate", { url: `chrome-extension://${OURS}${listing}` }, popup.session);
    into.listed.push(await listed);
    // Searching the whole vault from the popup, until the results are shown. Every seeded vault
    // has logins named "Bench".
    into.searched.push(
      await browser.evaluate<number>(
        popup.session,
        `new Promise((done) => {
          const heading = document.getElementById("heading");
          const started = performance.now();
          new MutationObserver((_, watching) => {
            if (!heading.textContent.includes("Bench")) return;
            watching.disconnect();
            done(performance.now() - started);
          }).observe(heading, { subtree: true, childList: true, characterData: true });
          document.getElementById("search").value = "Bench";
          document.getElementById("look").requestSubmit();
        })`,
      ),
    );
    await browser.shut(popup);

    // A fresh page, since the popup lists all logins on a page it already filled at once.
    await browser.go(one, `http://localhost:${port}/login`);
    const filler = await browser.open();
    await probed(browser, filler, probe("false"));
    const started = reported(browser, filler, "start");
    const filled = reported(browser, one, "filled");
    await browser.send("Page.navigate", { url: `chrome-extension://${OURS}${filling}` }, filler.session);
    into.filled.push((await filled) - (await started));
    await browser.shut(filler);
    await later(300);
  }
  await browser.shut(one);
  await browser.shut(two);
}

/** Times Bitwarden's popup until it lists the vault. */
async function bitwardenPopup(browser: Browser, id: string, times: number, into: Samples): Promise<void> {
  for (let time = 0; time < times; time++) {
    const popup = await browser.open();
    await probed(browser, popup, probe(bitwardenListed));
    const listed = reported(browser, popup, "listed");
    await browser.send("Page.navigate", { url: `chrome-extension://${id}/popup/index.html` }, popup.session);
    into.listed.push(await listed);
    await browser.shut(popup);
    await later(300);
  }
}

// ---------------------------------------------------------------------------------------------
// Running

interface Setup {
  options: Options;
  base: string;
  port: number;
  scratch: string;
  ours: string;
  vault: Vault | undefined;
  front: string | undefined;
  hostManifest: string | undefined;
}

async function session(setup: Setup, configuration: Configuration, round: number, into: Samples): Promise<void> {
  const profile = fs.mkdtempSync(path.join(setup.scratch, `${configuration}-`));
  if (setup.hostManifest) {
    fs.mkdirSync(path.join(profile, "NativeMessagingHosts"));
    fs.writeFileSync(path.join(profile, "NativeMessagingHosts", "app.nativewarden.json"), setup.hostManifest);
  }
  const flags = [
    "--enable-unsafe-extension-debugging",
    "--no-first-run",
    "--no-default-browser-check",
    "--use-mock-keychain",
    "--password-store=basic",
    "--disable-sync",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-component-extensions-with-background-pages",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-backgrounding-occluded-windows",
    "--disable-features=BackForwardCache,Translate,MediaRouter,OptimizationHints",
    // Only localhost resolves, so nothing leaves this computer.
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
    "--window-size=1280,900",
    ...(setup.options.headless ? ["--headless=new"] : []),
    // Bitwarden reaches the test server through a self-signed proxy.
    ...(configuration === "bitwarden" ? ["--ignore-certificate-errors"] : []),
  ];
  // `nw` launched by the browser uses the scratch vault, never the vault of a real app.
  const data = setup.vault?.data ?? path.join(setup.scratch, "no-vault");
  const browser = new Browser(setup.options.browser, profile, flags, { NW_DATA_DIR: data });
  try {
    let id: string | undefined;
    if (configuration === "nativewarden" || configuration === "nativewarden-in-page") {
      id = await browser.load(setup.ours);
      if (configuration === "nativewarden-in-page") await inPages(browser);
    } else if (configuration === "bitwarden" && setup.options.bitwarden) {
      id = await browser.load(setup.options.bitwarden);
      await later(2000);
      // Bitwarden opens a welcome page on install, which cannot load here.
      for (const one of await browser.targets()) {
        if (one.type === "page" && one.url.startsWith("http")) await browser.send("Target.closeTarget", { targetId: one.targetId });
      }
      if (setup.vault && setup.front) await logInToBitwarden(browser, id, setup.front, setup.vault);
    }
    // Let start-up work finish (installing, logging in, syncing) before anything is measured.
    await later(5000);
    if (round === 0) await inventory(browser, setup.base, id, into);
    await pageViews(browser, setup.base, setup.options.views, into);
    await loginForm(browser, setup.base, id, Math.max(1, Math.ceil(setup.options.views / 2)), into);
    await footprint(browser, setup.base, id, into);
    if (setup.vault && configuration === "nativewarden") await ourPopup(browser, setup.port, setup.options.views * 2, into);
    if (setup.vault && configuration === "bitwarden" && id) await bitwardenPopup(browser, id, setup.options.views * 2, into);
  } finally {
    await browser.close();
  }
}

/** Sizes of an unpacked extension: all files, and its scripts without source maps. */
function sizeOf(folder: string): { files: number; bytes: number; scripts: number } {
  let files = 0;
  let bytes = 0;
  let scripts = 0;
  for (const entry of fs.readdirSync(folder, { recursive: true, withFileTypes: true }) as fs.Dirent[]) {
    if (!entry.isFile()) continue;
    const size = fs.statSync(path.join(entry.parentPath, entry.name)).size;
    files++;
    bytes += size;
    if (entry.name.endsWith(".js")) scripts += size;
  }
  return { files, bytes, scripts };
}

function median(values: number[]): number | undefined {
  if (values.length === 0) return undefined;
  const sorted = [...values].sort((one, other) => one - other);
  const middle = sorted.length >> 1;
  return sorted.length % 2 ? sorted[middle] : ((sorted[middle - 1] ?? 0) + (sorted[middle] ?? 0)) / 2;
}

function report(setup: Setup, results: Map<Configuration, Samples>, versions: { browser: string; bitwarden?: string }): void {
  const names: Record<Configuration, string> = {
    none: "none",
    nativewarden: "NativeWarden",
    "nativewarden-in-page": "+ in-page",
    bitwarden: "Bitwarden",
  };
  const shown = [...results.keys()];
  const width = 44;
  const column = 14;
  const rows: string[] = [];
  const heading = (text: string): void => {
    rows.push("", text);
  };
  const row = (what: string, value: (samples: Samples, configuration: Configuration) => string | undefined): void => {
    rows.push(
      `  ${what.padEnd(width - 2)}${shown.map((name) => (value(results.get(name) ?? noSamples(), name) ?? "–").padStart(column)).join("")}`,
    );
  };
  const ms = (values: number[]): string | undefined => {
    const middle = median(values);
    return middle === undefined ? undefined : middle.toFixed(middle < 10 ? 1 : 0);
  };
  const whole = (values: number[]): string | undefined => median(values)?.toFixed(0);
  const mb = (values: number[]): string | undefined => {
    const middle = median(values);
    return middle === undefined ? undefined : (middle / 1024 / 1024).toFixed(1);
  };

  rows.push(`${"".padEnd(width)}${shown.map((name) => names[name].padStart(column)).join("")}`);
  heading("Page view: page main-thread time (ms)");
  for (const [at, what] of viewed) row(what, (samples) => ms(samples.views[at]?.task ?? []));
  heading("Page view: of which JavaScript (ms)");
  for (const [at, what] of viewed) row(what, (samples) => ms(samples.views[at]?.script ?? []));
  heading("Page view: CPU of all browser processes (ms)");
  row("average over all test pages", (samples) => ms(samples.viewCpu));
  heading("Extension code in each page: scripts / KB / worlds");
  for (const [at, what] of viewed) {
    row(what, (samples, name) => {
      const found = samples.scripts[at];
      if (name === "none" || !found) return name === "none" ? "" : undefined;
      return `${found.count} / ${(found.bytes / 1024).toFixed(0)} / ${found.worlds}`;
    });
  }
  heading("Login form: page main-thread time (ms)");
  row(`empty field focused for ${FOCUSED / 1000} s`, (samples) => ms(samples.focused.task));
  row(`typing ${TYPED.email.length + TYPED.password.length} keys`, (samples) => ms(samples.typing.task));
  heading("Login form: CPU of all browser processes (ms)");
  row(`empty field focused for ${FOCUSED / 1000} s`, (samples) => ms(samples.focused.cpu));
  row(`typing ${TYPED.email.length + TYPED.password.length} keys`, (samples) => ms(samples.typing.cpu));
  row(`submitting, and ${SUBMITTED / 1000} s after`, (samples) => ms(samples.submit));
  row("extension frames added to the page", (samples) => whole(samples.frames));
  heading("Six tabs open");
  row("memory of all browser processes (MB)", (samples) => mb(samples.memory));
  row("browser processes", (samples) => whole(samples.processes));
  row("extension background JS heap (MB)", (samples, name) => (name === "none" ? "" : mb(samples.background)));
  if (setup.vault) {
    heading("Popup (ms)");
    row("until it lists the page's logins", (samples) => ms(samples.listed));
    row("until it fills a single match at once", (samples) => ms(samples.filled));
    row("until it shows a vault search", (samples) => ms(samples.searched));
  }
  heading("Package");
  const ours = sizeOf(setup.ours);
  const theirs = setup.options.bitwarden ? sizeOf(setup.options.bitwarden) : undefined;
  const size = (name: Configuration, of: (sizes: { files: number; bytes: number; scripts: number }) => string): string | undefined =>
    name === "none" ? "" : name === "bitwarden" ? (theirs ? of(theirs) : undefined) : of(ours);
  row("files", (_, name) => size(name, (sizes) => String(sizes.files)));
  row("size (MB)", (_, name) => size(name, (sizes) => (sizes.bytes / 1024 / 1024).toFixed(2)));
  row("JavaScript, without source maps (MB)", (_, name) => size(name, (sizes) => (sizes.scripts / 1024 / 1024).toFixed(2)));

  const vault = setup.vault ? `unlocked vault with ${setup.vault.logins} items` : "no vault";
  console.log(
    `\n${versions.browser}${setup.options.headless ? " (headless)" : ""} on ${os.platform()} ${os.arch()}, ` +
      `${setup.options.rounds} rounds of ${setup.options.views} views, ${vault}` +
      (versions.bitwarden ? `, Bitwarden ${versions.bitwarden}` : "") +
      ". Medians.",
  );
  console.log(rows.join("\n"));
  if (setup.vault) {
    const agent = agentMemory(setup.vault);
    if (agent !== undefined) {
      console.log(`\nOutside the browser, NativeWarden's agent holding the vault used ${(agent / 1024 / 1024).toFixed(1)} MB.`);
    }
  }
}

async function main(): Promise<void> {
  const given = options();
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "nw-bench-"));
  const closing: (() => void)[] = [];
  let vault: Vault | undefined;
  try {
    const built = spawnSync(process.execPath, [path.join(here, "build.ts"), "--testing", "--out", path.join(scratch, "extension")], {
      encoding: "utf8",
    });
    if (built.status !== 0) stop(`build.ts failed:\n${built.stdout}${built.stderr}`);
    const pagesServed = await serve();
    closing.push(pagesServed.close);
    vault = unlock(given, scratch);
    let proxy: string | undefined;
    if (vault && given.only.includes("bitwarden")) {
      const opened = await front(vault.server, scratch);
      closing.push(opened.close);
      proxy = opened.url;
    }
    const setup: Setup = {
      options: given,
      base: `http://127.0.0.1:${pagesServed.port}`,
      port: pagesServed.port,
      scratch,
      ours: path.join(scratch, "extension", "chromium"),
      vault,
      front: proxy,
      hostManifest: vault ? nw(vault, ["browser", "manifest"]) : undefined,
    };
    const results = new Map<Configuration, Samples>(given.only.map((name) => [name, noSamples()]));
    for (let round = 0; round < given.rounds; round++) {
      for (const configuration of given.only) {
        process.stdout.write(`Round ${round + 1} of ${given.rounds}: ${configuration}...\n`);
        await session(setup, configuration, round, results.get(configuration) ?? noSamples());
      }
    }
    const asked = new Browser(given.browser, fs.mkdtempSync(path.join(scratch, "version-")), ["--headless=new"], {});
    const browserVersion = (await asked.send<{ product: string }>("Browser.getVersion")).product;
    await asked.close();
    const bitwardenVersion = given.bitwarden
      ? (JSON.parse(fs.readFileSync(path.join(given.bitwarden, "manifest.json"), "utf8")) as { version: string }).version
      : undefined;
    report(setup, results, bitwardenVersion ? { browser: browserVersion, bitwarden: bitwardenVersion } : { browser: browserVersion });
    if (given.json) {
      fs.writeFileSync(given.json, JSON.stringify({ browser: browserVersion, bitwarden: bitwardenVersion, results: Object.fromEntries(results) }, null, 2) + "\n");
      console.log(`\nSamples written to ${given.json}.`);
    }
  } finally {
    if (vault) spawnSync(vault.nw, ["--no-prompt", "agent", "stop"], { env: { ...process.env, NW_DATA_DIR: vault.data } });
    for (const close of closing) close();
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

await main();
