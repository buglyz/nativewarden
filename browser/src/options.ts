// Extension options page.
//
// Displays two read-only settings owned elsewhere:
// - The keyboard shortcut (managed by the browser; Chromium extensions cannot edit it).
// - Auto-fill single match immediately (managed by the NativeWarden desktop app).
//
// Provides three opt-in toggles backed directly by browser state (content script
// registration and optional host permissions), so the extension stores no settings of its
// own:
// - In-page button in login fields (`field.ts`).
// - Offer to save typed logins (`save.ts`).
// - Passkeys kept in NativeWarden (`passkey.ts` and `passkey-page.ts`).

import { HOST, SPOKEN, type Answer } from "./messages.js";

const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

const word = (name: string, ...put: string[]): string => api.i18n.getMessage(name, put) || name;

function part<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Missing options page element: ${id}`);
  return found as T;
}

const said = part<HTMLParagraphElement>("shortcut-said");
const change = part<HTMLButtonElement>("shortcut-change");
const how = part<HTMLParagraphElement>("shortcut-how");

/** Updates the displayed keyboard shortcut from the browser's current command bindings. */
async function sayShortcut(): Promise<void> {
  const commands = await api.commands.getAll();
  const keys = commands.find((command) => command.name === "_execute_action")?.shortcut ?? "";
  said.textContent = keys ? word("shortcutSet", keys) : word("shortcutNone");
}

/** Opens the browser's extension shortcuts page, returning whether it succeeded. */
async function openShortcuts(): Promise<boolean> {
  // Firefox provides a dedicated API to open its shortcut settings.
  const firefox = api.commands as typeof api.commands & { openShortcutSettings?: () => Promise<void> };
  try {
    if (typeof firefox.openShortcutSettings === "function") {
      await firefox.openShortcutSettings();
      return true;
    }
    // Chromium-based browsers rewrite this URL to their own scheme (for example, edge://).
    await api.tabs.create({ url: "chrome://extensions/shortcuts" });
    return true;
  } catch {
    return false;
  }
}

/** Queries the desktop app for the current auto-fill-immediately setting and updates the UI. */
async function sayAtOnce(): Promise<void> {
  let answer: Answer = { state: "no_host" };
  try {
    const told: unknown = await api.runtime.sendNativeMessage(HOST, { protocol: SPOKEN, ask: "stands" });
    if (told !== null && typeof told === "object" && "state" in told) answer = told as Answer;
  } catch {
    // If the app is unreachable, fall through and show the unknown state below.
  }
  part("at-once-said").textContent =
    answer.fills_at_once === undefined
      ? word("atOnceUnknown")
      : word(answer.fills_at_once ? "atOnceOn" : "atOnceOff");
}

/**
 * Origins requested for optional content scripts (all HTTP/HTTPS origins in production).
 * Test builds pre-grant `host_permissions` for localhost and restrict registration to
 * those origins so automated tests don't trigger interactive permission prompts.
 */
const lets = api.runtime.getManifest().host_permissions ?? [];
const pages = lets.length > 0 ? lets : ["*://*/*"];

/** One script of an opt-in feature, and where and when the browser runs it in a page. */
interface Script {
  /** ID the script is registered under with the browser. */
  id: string;
  file: string;
  /** `"MAIN"` runs it in the page's own JavaScript world instead of the extension's isolated one. */
  world?: "MAIN";
  runAt: "document_idle" | "document_start";
}

/** Descriptor for an opt-in content script toggle managed on this page. */
interface InPages {
  /** The feature's scripts. The first is the one that says whether the feature is on. */
  scripts: [Script, ...Script[]];
  stops: string;
  on: HTMLInputElement;
  said: HTMLParagraphElement;
  /** Checks whether the current browser supports this feature. */
  can: () => Promise<boolean>;
  cannot: string;
  refused: string;
  somePages: string;
  /** Status message from the last user toggle, preserved until the next change. */
  came: string;
  /** Sequence counter to discard stale async status refreshes. */
  looks: number;
}

/**
 * Returns whether the browser supports calling `action.openPopup()` from a page-initiated
 * interaction. Supported in Chromium 127+ and Firefox 149+ (older Firefox versions only
 * allowed `openPopup()` from a browser-level user action).
 */
async function opensFromAPage(): Promise<boolean> {
  if (typeof api.action.openPopup !== "function") return false;
  if (typeof api.scripting.registerContentScripts !== "function") return false;
  const firefox = api.runtime as typeof api.runtime & { getBrowserInfo?: () => Promise<{ version: string }> };
  try {
    if (typeof firefox.getBrowserInfo === "function") {
      return parseInt((await firefox.getBrowserInfo()).version, 10) >= 149;
    }
  } catch {
    return false;
  }
  const says = (navigator as Navigator & { userAgentData?: { brands?: { brand: string; version: string }[] } })
    .userAgentData;
  const chromium = says?.brands?.find((one) => one.brand === "Chromium")?.version;
  return chromium === undefined || parseInt(chromium, 10) >= 127;
}

/** Returns whether the browser supports dynamic content script registration. */
async function putsIntoPages(): Promise<boolean> {
  return typeof api.scripting.registerContentScripts === "function";
}

/**
 * Returns whether the browser can open the popup for a page's passkey request and can run a
 * script in the page's own JavaScript world, where `navigator.credentials` is.
 */
async function answersPasskeys(): Promise<boolean> {
  return (await opensFromAPage()) && "ExecutionWorld" in api.scripting;
}

/**
 * Optional content scripts toggled on this page: the in-page field button (`field.ts`), save
 * detection (`save.ts`), and passkeys (`passkey.ts`, with `passkey-page.ts` in the page's own
 * world from the start of each page, before the page can ask for a passkey).
 */
const inPages: InPages[] = [
  {
    scripts: [{ id: "field", file: "field.js", runAt: "document_idle" }],
    stops: "stop",
    on: part<HTMLInputElement>("field-on"),
    said: part<HTMLParagraphElement>("field-said"),
    can: opensFromAPage,
    cannot: "fieldCannot",
    refused: "fieldRefused",
    somePages: "fieldSomePages",
    came: "",
    looks: 0,
  },
  {
    scripts: [{ id: "save", file: "save.js", runAt: "document_idle" }],
    stops: "stop-saving",
    on: part<HTMLInputElement>("save-on"),
    said: part<HTMLParagraphElement>("save-said"),
    can: putsIntoPages,
    cannot: "saveCannot",
    refused: "saveRefused",
    somePages: "saveSomePages",
    came: "",
    looks: 0,
  },
  {
    scripts: [
      { id: "passkey", file: "passkey.js", runAt: "document_start" },
      { id: "passkey-page", file: "passkey-page.js", world: "MAIN", runAt: "document_start" },
    ],
    stops: "stop-passkeys",
    on: part<HTMLInputElement>("passkey-on"),
    said: part<HTMLParagraphElement>("passkey-said"),
    can: answersPasskeys,
    cannot: "passkeyCannot",
    refused: "passkeyRefused",
    somePages: "passkeySomePages",
    came: "",
    looks: 0,
  },
];

/** Returns IDs of all non-discarded open tabs. */
async function openTabs(): Promise<number[]> {
  const tabs = await api.tabs.query({});
  return tabs.flatMap((tab) => (tab.id !== undefined && !tab.discarded ? [tab.id] : []));
}

/** Returns whether this feature's content script is currently registered with the browser. */
async function isOn(one: InPages): Promise<boolean> {
  try {
    return (await api.scripting.getRegisteredContentScripts({ ids: [one.scripts[0].id] })).length > 0;
  } catch {
    return false;
  }
}

/** Unregisters the feature's content scripts, whichever of them are registered. */
async function unregister(one: InPages): Promise<void> {
  for (const script of one.scripts) {
    try {
      await api.scripting.unregisterContentScripts({ ids: [script.id] });
    } catch {
      // Expected when the script wasn't registered.
    }
  }
}

/** Registers the feature's content scripts for future navigations and injects them into open tabs. */
async function turnOn(one: InPages): Promise<void> {
  await unregister(one);
  await api.scripting.registerContentScripts(
    one.scripts.map((script) => ({
      id: script.id,
      js: [script.file],
      matches: pages,
      runAt: script.runAt,
      allFrames: false,
      persistAcrossSessions: true,
      ...(script.world ? { world: script.world } : {}),
    })),
  );
  const tabs = await openTabs();
  await Promise.allSettled(
    one.scripts.flatMap((script) =>
      tabs.map((tabId) =>
        api.scripting.executeScript({
          target: { tabId },
          files: [script.file],
          ...(script.world ? { world: script.world } : {}),
        }),
      ),
    ),
  );
}

/**
 * Stops and unregisters the content script. Releases the optional host permission only
 * when no other content script still requires it.
 */
async function turnOff(one: InPages): Promise<void> {
  await Promise.allSettled((await openTabs()).map((tabId) => api.tabs.sendMessage(tabId, { ask: one.stops })));
  await unregister(one);
  for (const other of inPages) {
    if (await isOn(other)) return;
  }
  try {
    await api.permissions.remove({ origins: pages });
  } catch {
    // Some browsers refuse to revoke pre-granted origins (such as test builds); safe to ignore.
  }
}

/** Prevents concurrent status refreshes while a toggle transition is in flight. */
let changing = false;

/** Refreshes a toggle's checked state, enabled state, and status message from browser state. */
async function sayInPages(one: InPages): Promise<void> {
  if (changing) return;
  const mine = ++one.looks;
  const can = await one.can();
  if (mine !== one.looks) return;
  if (!can) {
    one.on.checked = false;
    one.on.disabled = true;
    one.said.textContent = word(one.cannot);
    return;
  }
  const on = await isOn(one);
  let everywhere = false;
  try {
    everywhere = await api.permissions.contains({ origins: pages });
  } catch {
    everywhere = false;
  }
  if (mine !== one.looks || changing) return;
  one.on.checked = on;
  one.on.disabled = false;
  one.said.textContent = one.came || (on && !everywhere ? word(one.somePages) : "");
}

for (const one of inPages) {
  // Listen to `click` rather than `change` so `permissions.request()` always runs directly
  // inside a recognized user gesture handler.
  one.on.addEventListener("click", async () => {
    changing = true;
    one.came = "";
    if (one.on.checked) {
      // Request optional host permissions immediately before any `await` so the browser
      // preserves the user gesture context.
      let may = false;
      try {
        may = await api.permissions.request({ origins: pages });
      } catch {
        may = false;
      }
      try {
        if (may) await turnOn(one);
        else one.came = word(one.refused);
      } catch {
        // Registration failed; `sayInPages` below will reconcile the checkbox with actual state.
      }
    } else {
      await turnOff(one);
    }
    changing = false;
    for (const each of inPages) await sayInPages(each);
  });
}

document.documentElement.lang = word("language");
part("field-title").textContent = word("fieldTitle");
part("field-label").textContent = word("fieldLabel");
part("field-what").textContent = word("fieldWhat");
part("save-title").textContent = word("saveTitle");
part("save-label").textContent = word("saveLabel");
part("save-what").textContent = word("saveWhat");
part("passkey-title").textContent = word("passkeyTitle");
part("passkey-label").textContent = word("passkeyLabel");
part("passkey-what").textContent = word("passkeyWhat");
part("at-once-title").textContent = word("atOnceTitle");
part("at-once-where").textContent = word("atOnceWhere");
part("title").textContent = word("options");
part("shortcut-title").textContent = word("shortcutTitle");
change.textContent = word("shortcutChange");
change.addEventListener("click", async () => {
  how.textContent = (await openShortcuts()) ? "" : word("shortcutHow");
});
// Refresh displayed state when returning to this page after changes made in browser or app settings.
const sayAll = (): void => {
  void sayShortcut();
  void sayAtOnce();
  for (const one of inPages) void sayInPages(one);
};
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") sayAll();
});
window.addEventListener("focus", sayAll);
sayAll();
