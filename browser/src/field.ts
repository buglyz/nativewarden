// Optional content script that displays a small NativeWarden button inside focused, empty
// login fields. Only registered when the user enables it on the extension's options page.
//
// Clicking the button asks the background script (background.ts) to open the browser's
// native extension popup, which page scripts cannot overlay or click. A popup opened this
// way always requires the user to choose a login—auto-fill-immediately is disabled because
// a malicious page could try to trick a user into clicking inside the page.
//
// Lightweight by design: only listens for focus changes and inspects the single focused
// input (its type, autocomplete attribute, and whether it is empty). No DOM scanning,
// mutation observers, or native messaging happen here. While the button is visible, it is
// realigned only when something may have moved the field (scrolling, resizing, or a layout
// shift reported by an observer of the field's own position), so nothing runs while the page
// is still.
//
// Actual field-matching logic lives in the NativeWarden app when a login is filled. Here
// we use a simple local heuristic (non-new password fields, username/OTP fields, or text
// inputs alongside a password field) so focusing an input never wakes the desktop app.
//
// Loaded as a standalone classic script (not an ES module) as required for content scripts.

(() => {
  const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

  // Guard against duplicate injection into the same page.
  const kept = globalThis as { nativewardenField?: boolean };
  if (kept.nativewardenField) return;
  kept.nativewardenField = true;

  /** Base64-encoded PNG extension icon inlined by build.ts. */
  const PICTURE = "__NATIVEWARDEN_ICON__";
  /** Maximum button size and rendered icon size in CSS pixels. */
  const LARGEST = 24;
  const DRAWN = 16;

  /** Currently focused login input, if any. */
  let field: HTMLInputElement | undefined;
  /** Lazily created popover host element for the button. */
  let button: HTMLElement | undefined;
  let shown = false;
  /** Stops watching what can move the field; set while the button is visible. */
  let unwatch: (() => void) | undefined;
  /** Last observed bounding rect string for `field` to avoid redundant style updates. */
  let where = "";

  /** Returns the whitespace-separated tokens of an input's `autocomplete` attribute. */
  function says(input: Element): string[] {
    return (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  }

  /**
   * Returns whether an element looks like a login input: a password field (unless marked
   * `new-password`), a field marked `username` or `one-time-code`, or a text/email/tel
   * input sharing a form or root with a password field.
   */
  function takesALogin(one: Element | null | undefined): one is HTMLInputElement {
    if (!one || one.localName !== "input") return false;
    const input = one as HTMLInputElement;
    if (input.disabled || input.readOnly) return false;
    if (input.type === "password") return !says(input).includes("new-password");
    if (!["text", "email", "tel"].includes(input.type)) return false;
    if (says(input).includes("username") || says(input).includes("one-time-code")) return true;
    const around: ParentNode = input.form ?? (input.getRootNode() as ParentNode);
    return around.querySelector('input[type="password" i]:not([autocomplete~="new-password" i])') !== null;
  }

  /** Returns the deepest focused element, traversing open shadow roots. */
  function focused(): Element | null {
    let at = document.activeElement;
    while (at?.shadowRoot?.activeElement) at = at.shadowRoot.activeElement;
    return at;
  }

  /** Applies inline styles with `!important` so page stylesheets cannot override them. */
  function dress(one: HTMLElement, looks: Record<string, string>): void {
    for (const [name, value] of Object.entries(looks)) one.style.setProperty(name, value, "important");
  }

  /** Draws the inlined extension icon onto the canvas without making network requests. */
  async function draw(on: HTMLCanvasElement): Promise<void> {
    const pen = on.getContext("2d");
    if (!pen) return;
    try {
      const bytes = Uint8Array.from(atob(PICTURE), (one) => one.charCodeAt(0));
      const picture = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
      pen.drawImage(picture, 0, 0, on.width, on.height);
      picture.close();
    } catch {
      // Fall back to a neutral dot so the button remains visible if decoding fails.
      pen.fillStyle = "#808080";
      pen.beginPath();
      pen.arc(on.width / 2, on.height / 2, on.width / 2, 0, 2 * Math.PI);
      pen.fill();
    }
  }

  /** Requests the background script to open the extension popup. */
  async function call(): Promise<void> {
    try {
      await api.runtime.sendMessage({ ask: "popup" });
    } catch {
      // If the extension was reloaded or uninstalled, clean up this stale content script.
      if (!api.runtime?.id) stop();
    }
  }

  /**
   * Builds the button inside a closed shadow root so page scripts and styles cannot tamper
   * with it. Excluded from Tab order and prevents mousedown focus stealing.
   */
  function make(): HTMLElement {
    const host = document.createElement("div");
    host.setAttribute("popover", "manual");
    const press = document.createElement("button");
    press.type = "button";
    press.tabIndex = -1;
    const does = api.i18n.getMessage("action");
    press.title = does;
    press.setAttribute("aria-label", does);
    const picture = document.createElement("canvas");
    picture.width = 2 * DRAWN;
    picture.height = 2 * DRAWN;
    dress(host, {
      all: "initial",
      position: "fixed",
      inset: "auto",
      display: "block",
      margin: "0",
      border: "0",
      padding: "0",
      background: "transparent",
      overflow: "visible",
      // Fallback z-index for browsers without Popover top-layer support.
      "z-index": "2147483647",
    });
    dress(press, {
      all: "initial",
      display: "grid",
      "place-items": "center",
      "box-sizing": "border-box",
      width: "100%",
      height: "100%",
      "border-radius": "4px",
      background: "transparent",
      cursor: "pointer",
    });
    dress(picture, { display: "block", width: `${DRAWN}px`, height: `${DRAWN}px` });
    press.addEventListener("mousedown", (event) => event.preventDefault());
    press.addEventListener("pointerenter", () => dress(press, { background: "rgb(128 128 128 / 0.3)" }));
    press.addEventListener("pointerleave", () => dress(press, { background: "transparent" }));
    press.addEventListener("click", (event) => {
      // Ignore synthetic clicks dispatched by page scripts.
      if (event.isTrusted) void call();
    });
    press.append(picture);
    host.attachShadow({ mode: "closed" }).append(press);
    void draw(picture);
    return host;
  }

  /** Positions the button at the trailing edge of the focused field. */
  function put(): void {
    if (!button || !field) return;
    const box = field.getBoundingClientRect();
    const now = `${box.left} ${box.top} ${box.width} ${box.height}`;
    if (now === where) return;
    where = now;
    const side = Math.min(LARGEST, Math.floor(box.height) - 4);
    // Hide the button if the field is invisible or too small to fit it comfortably.
    if (side < DRAWN || box.width < 4 * side) return dress(button, { visibility: "hidden" });
    const startsAtTheRight = getComputedStyle(field).direction === "rtl";
    const gap = Math.min(6, (box.height - side) / 2);
    const top = box.top + (box.height - side) / 2;
    let left = startsAtTheRight ? box.left + gap : box.right - gap - side;
    // If the page already renders an icon at the trailing edge (such as a password reveal
    // toggle), shift our button inward beside it when there is room.
    const root = field.getRootNode() as Document | ShadowRoot;
    const there =
      typeof root.elementsFromPoint === "function"
        ? root.elementsFromPoint(left + side / 2, top + side / 2).find((one) => one !== button)
        : undefined;
    if (there && there !== field && !there.contains(field)) {
      const its = there.getBoundingClientRect();
      const beside = startsAtTheRight ? its.right + gap : its.left - gap - side;
      const fits = beside >= box.left + gap && beside + side <= box.right - gap;
      if (its.width <= box.width / 2 && fits) left = beside;
    }
    dress(button, {
      visibility: "visible",
      left: `${left}px`,
      top: `${top}px`,
      width: `${side}px`,
      height: `${side}px`,
    });
  }

  /** Realigns the button after something may have moved or resized the focused field. */
  function moved(): void {
    if (!shown || !field) return;
    // Detach if the input was removed from the DOM or lost focus without firing `focusout`.
    if (!field.isConnected || focused() !== field) return attend(null);
    put();
  }

  /**
   * Keeps the button aligned with `on` across scrolling and layout shifts without running
   * anything while the page is still, and returns a function that stops watching.
   *
   * Scrolling anywhere in the page and resizing the window are heard directly, so the button
   * moves in the same frame; a `ResizeObserver` reports changes to the field's size. Any other
   * shift (content inserted above the field, an animation) is reported by an
   * `IntersectionObserver` whose root is shrunk to the field's own box: as soon as the field
   * moves, part of it leaves that box and the observer reports a smaller share, after which a
   * new one is made around the new position.
   */
  function watch(on: HTMLInputElement): () => void {
    let moves: IntersectionObserver | undefined;
    const hug = (share = 1): void => {
      moves?.disconnect();
      const box = on.getBoundingClientRect();
      // A hidden field has no box to hug; the `ResizeObserver` reports when it shows again.
      if (box.width === 0 || box.height === 0) return;
      const page = document.documentElement;
      const insets = [box.top, page.clientWidth - box.right, page.clientHeight - box.bottom, box.left];
      let first = true;
      moves = new IntersectionObserver(
        ([seen]) => {
          const now = seen?.intersectionRatio ?? 0;
          const wasFirst = first;
          first = false;
          if (now === share) return;
          // The field moved: realign the button and hug the field where it is now. On the
          // first report, a field clipped by a scroller shows only part of itself (or none),
          // so the next observer watches for that share to change instead.
          moved();
          if (shown && field === on) hug(wasFirst ? now : 1);
        },
        { rootMargin: insets.map((inset) => `${-Math.floor(inset)}px`).join(" "), threshold: share },
      );
      moves.observe(on);
    };
    // Realigns the button, then hugs the field where it now is, unless it was let go.
    const again = (): void => {
      moved();
      if (shown && field === on) hug();
    };
    const sized = new ResizeObserver(again);
    const heard = { capture: true, passive: true };
    // Scroll events do not bubble, but a capturing listener hears those of every scroller.
    window.addEventListener("scroll", moved, heard);
    window.addEventListener("resize", again, heard);
    sized.observe(on);
    hug();
    return () => {
      window.removeEventListener("scroll", moved, heard);
      window.removeEventListener("resize", again, heard);
      sized.disconnect();
      moves?.disconnect();
    };
  }

  function show(): void {
    if (!field) return;
    button ??= make();
    if (!shown) {
      shown = true;
      where = "";
      // When the input is inside a modal `<dialog>`, append the button inside that dialog
      // so the browser's inert backdrop doesn't block clicks on it.
      let within: Element = document.documentElement;
      try {
        within = field.closest("dialog:modal") ?? within;
      } catch {
        // Ignore if the browser does not support the `:modal` pseudo-class.
      }
      within.append(button);
      try {
        // Promote to the top layer so page elements cannot clip or overlap the button.
        button.showPopover();
      } catch {
        // Fall back to the max z-index set above when Popover API isn't supported.
      }
    }
    put();
    unwatch ??= watch(field);
  }

  function hide(): void {
    unwatch?.();
    unwatch = undefined;
    if (!shown) return;
    shown = false;
    button?.remove();
  }

  /** Shows the button only while the focused login field is connected and empty. */
  function look(): void {
    if (field?.isConnected && field.value === "" && takesALogin(field)) show();
    else hide();
  }

  /** Updates the tracked field when focus changes. */
  function attend(to: Element | null): void {
    field?.removeEventListener("input", look);
    const next = takesALogin(to) ? to : undefined;
    // What watches the field's position belongs to that field.
    if (next !== field) hide();
    field = next;
    // Hide the button as soon as the user starts typing so it never obscures their input.
    field?.addEventListener("input", look, { passive: true });
    look();
  }

  function cameIn(event: FocusEvent): void {
    const into = event.composedPath()[0];
    attend(into instanceof Element ? into : null);
  }

  function wentOut(): void {
    attend(null);
  }

  /** Listens for the stop message sent by options.ts when the feature is disabled. */
  function told(message: unknown): boolean {
    if ((message as { ask?: unknown } | null)?.ask === "stop") stop();
    return false;
  }

  /** Removes all listeners and cleans up the injected button. */
  function stop(): void {
    document.removeEventListener("focusin", cameIn, true);
    document.removeEventListener("focusout", wentOut, true);
    try {
      api.runtime.onMessage.removeListener(told);
    } catch {
      // Runtime context is already torn down.
    }
    attend(null);
    delete kept.nativewardenField;
  }

  document.addEventListener("focusin", cameIn, true);
  document.addEventListener("focusout", wentOut, true);
  api.runtime.onMessage.addListener(told);
  // Handle inputs that were already autofocused before this script ran.
  if (document.hasFocus()) attend(focused());
})();
