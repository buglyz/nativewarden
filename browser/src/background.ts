// Minimal background script (service worker on Chromium, event page on Firefox).
//
// It listens for three messages from optional content scripts that the user must explicitly
// enable on the extension's options page. Until enabled, nothing calls it and the browser
// keeps it idle.
//
// 1. `"popup"` (from field.ts): the user clicked the in-page button inside a login field.
//    Opens the extension popup just like the toolbar button, except with a query string
//    (`?from=field`) so the popup tells NativeWarden it was opened from page content and
//    auto-fill-immediately is disabled (the user must always choose a login). The popup
//    URL is temporarily updated globally while opening so whichever tab is active receives
//    the confirmation-only popup.
//
// 2. `"typed"` (from save.ts): a password form was submitted. Forwards the submitted
//    fields to the NativeWarden desktop app. If the app wants to watch the outcome, checks
//    shortly afterward whether the page still displays a password field (which indicates a
//    rejected login) and reports the result. The app then displays its own save prompt;
//    nothing is stored in the extension.
//
// 3. `"passkey"` (from passkey.ts): the page asked `navigator.credentials` to sign in with
//    a passkey or to create one. Asks the NativeWarden desktop app whether it has anything
//    to offer for the request, and if so opens the popup (`?from=passkey`) for the user to
//    choose there. Answers whether the popup was opened; when it was not, the page's request
//    goes to the browser's own `navigator.credentials`. Nothing is stored here either: the
//    request stays with the content script, which the popup asks for it.
//
// Loaded as a standalone classic script (not an ES module) for compatibility with both
// Chromium and Firefox.

(() => {
  const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

  /**
   * Default popup path from the manifest, and the variants used when opened from a field
   * button and for a page's passkey request.
   */
  const POPUP = "popup.html";
  const FROM_THE_PAGE = `${POPUP}?from=field`;
  const FOR_A_PASSKEY = `${POPUP}?from=passkey`;

  async function usual(): Promise<void> {
    try {
      await api.action.setPopup({ popup: POPUP });
    } catch {
      // If the browser doesn't support `setPopup`, keep using the manifest default.
    }
  }

  /** Opens the popup for the given window marked as triggered from a page, returning whether it succeeded. */
  async function open(windowId: number, popup: string): Promise<boolean> {
    try {
      await api.action.setPopup({ popup });
      await api.action.openPopup({ windowId });
      return true;
    } catch {
      // The window is no longer focused, a popup is already open, or this browser does not
      // allow opening the popup without a browser-level user gesture.
      return false;
    } finally {
      await usual();
    }
  }

  // Serialize popup openings and reset the default popup URL on startup so an earlier
  // interrupted call can never leave `?from=field` set. No other state is persisted.
  let turn: Promise<unknown> = usual();
  async function inTurn(before: Promise<unknown>, windowId: number, popup: string): Promise<boolean> {
    await before;
    return open(windowId, popup);
  }

  // Native messaging host and protocol version mirrored from messages.ts (cannot import
  // because this is a classic script). Kept in sync by check.ts.
  const HOST = "app.nativewarden";
  const SPOKEN = 1;

  /** Sends a single native message to the app, returning null if unreachable or malformed. */
  async function ask(message: object): Promise<{ state?: unknown; waits?: unknown; passkeys?: unknown } | null> {
    try {
      const answer: unknown = await api.runtime.sendNativeMessage(HOST, { protocol: SPOKEN, ...message });
      return answer !== null && typeof answer === "object" ? answer : null;
    } catch {
      return null;
    }
  }

  const later = (after: number): Promise<void> => new Promise((done) => setTimeout(done, after));

  /** Window geometry and submitted field payload reported by save.ts. */
  interface View {
    screenX: number;
    screenY: number;
    outerWidth: number;
    outerHeight: number;
    innerWidth: number;
    innerHeight: number;
    pageX: number | null;
    pageY: number | null;
  }
  type Held = Record<string, unknown> & { box?: unknown };

  /**
   * Converts viewport bounding boxes from save.ts into screen coordinates using the tab's
   * zoom factor, matching the calculation in page.ts.
   */
  function placed(fields: Held[], view: View | undefined, zoom: number): Held[] {
    const enlarged = zoom > 0 ? zoom : 1;
    const border = view ? Math.max(0, (view.outerWidth - view.innerWidth * enlarged) / 2) : 0;
    const left = view ? (view.pageX !== null ? view.pageX * enlarged : view.screenX + border) : 0;
    const top = view
      ? view.pageY !== null
        ? view.pageY * enlarged
        : view.screenY + Math.max(0, view.outerHeight - view.innerHeight * enlarged - border)
      : 0;
    return fields.map(({ box, ...field }) => {
      const at =
        Array.isArray(box) && box.length === 4 && box.every((one) => typeof one === "number")
          ? (box as [number, number, number, number])
          : null;
      return {
        ...field,
        screen:
          view && at
            ? {
                x: Math.round(left + at[0] * enlarged),
                y: Math.round(top + at[1] * enlarged),
                width: Math.round(at[2] * enlarged),
                height: Math.round(at[3] * enlarged),
              }
            : null,
      };
    });
  }

  /** Injected into a tab to check whether a visible password input is currently shown. */
  function asksForAPassword(): boolean {
    for (const field of document.querySelectorAll<HTMLInputElement>('input[type="password" i]')) {
      const box = field.getBoundingClientRect();
      if (box.width === 0 || box.height === 0) continue;
      const isShown =
        typeof field.checkVisibility === "function"
          ? field.checkVisibility({ checkVisibilityCSS: true, visibilityProperty: true })
          : getComputedStyle(field).visibility === "visible";
      if (isShown) return true;
    }
    return false;
  }

  /**
   * Polls the tab briefly after form submission to check whether a visible password field
   * is still present. Retries across navigations and delayed SPA transitions; returns
   * undefined if the tab can no longer be inspected.
   */
  async function endedUp(tabId: number): Promise<boolean | undefined> {
    let asks: boolean | undefined;
    for (const after of [2500, 1500, 3000]) {
      await later(after);
      try {
        const [looked] = await api.scripting.executeScript({ target: { tabId }, func: asksForAPassword });
        asks = looked?.result === true;
        if (!asks) return false;
      } catch {
        // The tab may be mid-navigation or on a restricted page.
      }
    }
    return asks;
  }

  // Tracks the latest submission sequence number per tab so stale follow-up checks are
  // ignored. Purely in-memory for the current worker lifetime.
  const lastTyped = new Map<number, number>();
  let tellings = 0;

  /** Forwards submitted form fields to the app and, if requested, reports whether login succeeded. */
  async function typed(tabId: number, page: string, fields: Held[], view: View | undefined): Promise<void> {
    const mine = ++tellings;
    lastTyped.set(tabId, mine);
    let zoom = 1;
    try {
      zoom = await api.tabs.getZoom(tabId);
    } catch {
      // Fall back to zoom 1 if the browser cannot report the tab's zoom factor.
    }
    const answer = await ask({ ask: "typed", tab: tabId, page, fields: placed(fields, view, zoom) });
    if (answer?.waits !== true) {
      if (lastTyped.get(tabId) === mine) lastTyped.delete(tabId);
      return;
    }
    const asks = await endedUp(tabId);
    if (lastTyped.get(tabId) !== mine) return;
    lastTyped.delete(tabId);
    if (asks !== undefined) await ask({ ask: "landed", tab: tabId, asks });
  }

  api.runtime.onMessage.addListener((message: unknown, sender) => {
    const said = message as { ask?: unknown; fields?: unknown; view?: unknown } | null;
    if (said?.ask !== "typed") return false;
    const tab = sender.tab;
    // Accept messages only from this extension's top-level frame, and trust the tab URL
    // reported by the browser rather than the page.
    if (sender.id !== api.runtime.id || sender.frameId !== 0 || tab?.id === undefined || !tab.url) return false;
    if (!Array.isArray(said.fields) || said.fields.length > 40) return false;
    const fields = said.fields.filter((one): one is Held => one !== null && typeof one === "object");
    const view = said.view !== null && typeof said.view === "object" ? (said.view as View) : undefined;
    void typed(tab.id, tab.url, fields, view);
    return false;
  });

  api.runtime.onMessage.addListener((message: unknown, sender, respond) => {
    if ((message as { ask?: unknown } | null)?.ask !== "popup") return false;
    const tab = sender.tab;
    // Accept popup requests only from this extension's top-level frame in the active tab.
    if (sender.id !== api.runtime.id || sender.frameId !== 0 || !tab?.active) {
      respond(false);
      return false;
    }
    const opened = inTurn(turn, tab.windowId, FROM_THE_PAGE);
    turn = opened;
    void (async () => respond(await opened))();
    // Keep the message channel open until `open()` resolves.
    return true;
  });

  /**
   * Decides whether NativeWarden has anything to show for a page's passkey request. It has
   * when the vault is unlocked and holds a passkey for the sign-in, or could keep the new
   * passkey; and when the vault is locked, so the popup can say so. Otherwise (the app is not
   * running, the vault has no passkey for the website, or the app refuses the request for the
   * page) the request is left to the browser without showing anything.
   */
  async function hasSomethingFor(page: string, kind: unknown, asked: unknown): Promise<boolean> {
    const wanted = asked !== null && typeof asked === "object" ? (asked as Record<string, unknown>) : {};
    // A new passkey is asked about as a sign-in would be: the app answers only for a page
    // that may use the website it names.
    const signIn =
      kind === "get"
        ? wanted
        : { ...(wanted["rp_id"] === undefined ? {} : { rp_id: wanted["rp_id"] }), challenge: wanted["challenge"], allowed: [] };
    const answer = await ask({ ask: "passkeys", page, asked: signIn });
    if (answer?.state === "locked") return true;
    if (answer?.state !== "unlocked" || !Array.isArray(answer.passkeys)) return false;
    return kind === "create" || answer.passkeys.length > 0;
  }

  api.runtime.onMessage.addListener((message: unknown, sender, respond) => {
    const said = message as { ask?: unknown; kind?: unknown; asked?: unknown } | null;
    if (said?.ask !== "passkey") return false;
    const tab = sender.tab;
    // Accept passkey requests only from this extension's top-level frame in the active tab,
    // and trust the tab URL reported by the browser rather than the page.
    if (sender.id !== api.runtime.id || sender.frameId !== 0 || !tab?.active || !tab.url) {
      respond(false);
      return false;
    }
    const page = tab.url;
    const windowId = tab.windowId;
    void (async () => {
      if (!(await hasSomethingFor(page, said.kind, said.asked))) return respond(false);
      const opened = inTurn(turn, windowId, FOR_A_PASSKEY);
      turn = opened;
      respond(await opened);
    })();
    // Keep the message channel open until the popup is open or the request is left alone.
    return true;
  });
})();
