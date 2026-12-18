// Optional content script that carries a page's passkey requests to the extension. Only
// registered when the user enables passkeys on the extension's options page.
//
// passkey-page.ts, in the page's own JavaScript world, describes each
// `navigator.credentials` request for a passkey with an event on `document`. This script, in
// the extension's isolated world, keeps the one request that is waiting and asks the
// background script (background.ts) to open the extension's popup for it. The popup, which
// page scripts cannot overlay or click, connects back, shows what NativeWarden offers, and
// hands over what the user chose; this script passes it on to the page.
//
// The request is page data and is treated as such: it is only stored and relayed. The
// NativeWarden app checks it against the tab's address as the browser reports it, and nothing
// is signed or saved without the user choosing it in the popup. If the popup cannot be opened,
// has nothing to offer, or is closed, the page is told to use the browser's own
// `navigator.credentials` instead.
//
// Lightweight by design: one listener waits for the page script's event. Nothing is read from
// the page, no DOM observers are used, and no state is persisted.
//
// Loaded as a standalone classic script (not an ES module) as required for content scripts.

(() => {
  const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

  // Guard against duplicate injection into the same page, and stay out of frames.
  const kept = globalThis as { nativewardenPasskey?: boolean };
  if (kept.nativewardenPasskey || window.top !== window) return;
  kept.nativewardenPasskey = true;

  /** Events exchanged with passkey-page.ts on `document`. Their details are JSON text. */
  const ASK = "nativewarden:passkey-ask";
  const ANSWER = "nativewarden:passkey-answer";
  const GONE = "nativewarden:passkey-gone";
  const STOP = "nativewarden:passkey-stop";
  /** Name of the connection the popup opens to this script (mirrored in popup.ts). */
  const PORT = "nativewarden-passkey";
  /** How long an opened popup has to connect before the request goes to the browser (ms). */
  const POPUP_COMES_IN = 5000;
  /** Longest description of a request this script passes on (bytes of JSON). */
  const LONGEST = 256 * 1024;

  interface Waiting {
    id: string;
    kind: "get" | "create";
    asked: unknown;
  }

  /** The request waiting for the user, if any. Only one waits at a time. */
  let waiting: Waiting | undefined;
  /** The popup's connection while it shows `waiting`. */
  let popup: chrome.runtime.Port | undefined;

  /** Tells the page script what became of the request `id`. */
  function answer(id: string, chosen: object = {}): void {
    document.dispatchEvent(new CustomEvent(ANSWER, { detail: JSON.stringify({ id, ...chosen }) }));
  }

  /** Hands the waiting request `id` to the browser's own `navigator.credentials`. */
  function leave(id: string): void {
    if (waiting?.id !== id) return;
    waiting = undefined;
    answer(id);
  }

  /** A page script describes a request for a passkey. */
  function asked(event: Event): void {
    const detail = (event as CustomEvent<unknown>).detail;
    if (typeof detail !== "string" || detail.length > LONGEST) return;
    let said: Partial<Waiting> | null = null;
    try {
      said = JSON.parse(detail) as Partial<Waiting> | null;
    } catch {
      return;
    }
    const id = said?.id;
    const kind = said?.kind;
    if (typeof id !== "string" || (kind !== "get" && kind !== "create")) return;
    // One request waits at a time; a second is the browser's to answer or to refuse.
    if (waiting || !api.runtime?.id) {
      if (!api.runtime?.id) stop();
      return;
    }
    // Cancelling the event tells the page script it was heard.
    event.preventDefault();
    waiting = { id, kind, asked: said?.asked };
    void offer(id, kind, said?.asked);
  }

  /** Asks the background script to open the popup for the request, and gives up if it does not. */
  async function offer(id: string, kind: string, wanted: unknown): Promise<void> {
    let opened = false;
    try {
      opened = (await api.runtime.sendMessage({ ask: "passkey", kind, asked: wanted })) === true;
    } catch {
      // If the extension was reloaded or uninstalled, clean up this stale content script.
      if (!api.runtime?.id) stop();
    }
    if (!opened) return leave(id);
    setTimeout(() => {
      if (!popup) leave(id);
    }, POPUP_COMES_IN);
  }

  /** The page aborted its request: forget it, and let the popup showing it close. */
  function gone(event: Event): void {
    let said: { id?: unknown } | null = null;
    try {
      said = JSON.parse(String((event as CustomEvent<unknown>).detail)) as { id?: unknown } | null;
    } catch {
      return;
    }
    if (typeof said?.id !== "string" || waiting?.id !== said.id) return;
    waiting = undefined;
    popup?.disconnect();
    popup = undefined;
  }

  /**
   * The popup connects to show the waiting request. It is told what waits, and answers with
   * what the user chose; closing it without an answer leaves the request to the browser.
   */
  function connected(port: chrome.runtime.Port): void {
    // Only this extension's own pages can connect to a tab's content script.
    if (port.name !== PORT || port.sender?.id !== api.runtime.id || port.sender.tab) return;
    const shown = waiting;
    popup = port;
    port.postMessage(shown ?? null);
    port.onMessage.addListener((message: unknown) => {
      const said = message as { id?: unknown; assertion?: unknown; registration?: unknown } | null;
      if (!shown || said?.id !== shown.id || waiting?.id !== shown.id) return;
      waiting = undefined;
      answer(shown.id, {
        ...(said.assertion ? { assertion: said.assertion } : {}),
        ...(said.registration ? { registration: said.registration } : {}),
      });
    });
    port.onDisconnect.addListener(() => {
      if (popup === port) popup = undefined;
      if (shown) leave(shown.id);
    });
  }

  /** Listens for the stop message sent by options.ts when passkeys are turned off. */
  function told(message: unknown): boolean {
    if ((message as { ask?: unknown } | null)?.ask === "stop-passkeys") stop();
    return false;
  }

  /** Removes all listeners, hands anything waiting to the browser, and stops the page script. */
  function stop(): void {
    document.removeEventListener(ASK, asked);
    document.removeEventListener(GONE, gone);
    if (waiting) leave(waiting.id);
    document.dispatchEvent(new CustomEvent(STOP));
    try {
      api.runtime.onConnect.removeListener(connected);
      api.runtime.onMessage.removeListener(told);
    } catch {
      // Runtime context is already torn down.
    }
    delete kept.nativewardenPasskey;
  }

  document.addEventListener(ASK, asked);
  document.addEventListener(GONE, gone);
  api.runtime.onConnect.addListener(connected);
  api.runtime.onMessage.addListener(told);
})();
