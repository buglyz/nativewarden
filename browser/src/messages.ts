// Native messaging protocol shared between the browser extension and the NativeWarden app.
//
// The app side is handled by the `nw` CLI when launched by a browser (see
// cli/src/browser.rs). The protocol version (`SPOKEN`) is independent of both the app and
// extension versions, since the extension is distributed through browser stores separately
// from the desktop app.

/** Native messaging host name registered with browsers. */
export const HOST = "app.nativewarden";

/**
 * Native messaging protocol version. Stays at 1 until the first public release, regardless
 * of pre-release protocol changes.
 */
export const SPOKEN = 1;

/** Status reported by the desktop app. */
export type State = "not_running" | "incompatible" | "off" | "logged_out" | "locked" | "unlocked";

/** A login returned by the app for display in the popup. Contains no secrets. */
export interface Login {
  id: string;
  name: string;
  username: string | null;
  /** Whether this login requires master password reprompt and cannot be auto-filled in a browser. */
  reprompt: boolean;
  /**
   * Whether this login matches the current page. Logins found via vault search have
   * `here: false` and require explicit user confirmation before filling.
   */
  here: boolean;
}

/** Metadata describing an input field on the page. */
export interface PageField {
  /** Index used to identify the field between the extension and the app. */
  field: number;
  kind: string;
  autocomplete: string;
  name: string;
  id: string;
  /** Index of the containing `<form>` in `document.forms`, or null if outside a form. */
  form: number | null;
  shown: boolean;
  editable: boolean;
  focused: boolean;
  /**
   * Screen-space bounding box for visible fields, relative to the top-left of the primary
   * display in browser window coordinates. Used by the desktop app to position helper
   * panels (such as a TOTP code) beside the filled fields.
   */
  screen: ScreenBox | null;
}

/** Screen-space bounding box. */
export interface ScreenBox {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** Instruction telling the extension which value to fill into a field. */
export interface Fill {
  field: number;
  value: string;
}

/** Error returned by the app when the vault is unlocked but a request is rejected. */
export interface Problem {
  code: string;
  message: string;
}

/**
 * A passkey that can answer a page's sign-in request, for display in the popup. Contains no
 * secrets: the passkey's private key never leaves the app.
 */
export interface Passkey {
  /** ID of the login holding the passkey. */
  id: string;
  /** Name of that login. */
  name: string;
  /** Credential ID of the passkey, in base64url. */
  credential_id: string;
  /** Name of the account the passkey signs in to. */
  user_name: string | null;
  /** Whether the login requires master password reprompt, so its passkey cannot be used in a browser. */
  reprompt: boolean;
}

/**
 * What a page asked of `navigator.credentials.get`, as relayed to the app. Binary values
 * are in base64url. The app checks that the page may name the website (`rp_id`) it names.
 */
export interface PasskeyGet {
  rp_id?: string;
  challenge: string;
  /** Credential IDs the page allows; empty asks for any passkey that needs no naming. */
  allowed: string[];
}

/** What a page asked of `navigator.credentials.create`, as relayed to the app. */
export interface PasskeyCreate {
  rp_id?: string;
  rp_name?: string;
  user_handle: string;
  user_name: string;
  user_display_name?: string;
  challenge: string;
  /** COSE algorithm identifiers the page accepts. */
  algorithms: number[];
  /** Credential IDs the website says the account already has. */
  excluded: string[];
}

/** A passkey's answer to a sign-in request, with the client data the app wrote for the page. */
export interface Assertion {
  credential_id: string;
  client_data: string;
  authenticator_data: string;
  signature: string;
  user_handle: string | null;
}

/** A newly created passkey, with the client data the app wrote for the page. */
export interface Registration {
  credential_id: string;
  client_data: string;
  authenticator_data: string;
  attestation_object: string;
  public_key: string;
  algorithm: number;
}

/** How the extension popup was opened. */
export type CalledBy = "browser" | "page";

/** Request sent from the extension to the native messaging host. */
export type Asked =
  | {
      ask: "logins";
      page: string;
      search?: string;
      /**
       * How the extension was invoked: via the browser toolbar button / shortcut
       * (`"browser"`), or via the in-page field button (`"page"`). The app never
       * auto-fills immediately for `"page"` invocations (or when omitted).
       */
      called?: CalledBy;
      /** Whether this page was already auto-filled immediately, so the user should now pick from the list. */
      filled_before?: boolean;
    }
  | { ask: "fill"; page: string; id: string; fields: PageField[]; elsewhere?: boolean }
  | { ask: "open" }
  | { ask: "stands" }
  | { ask: "passkeys"; page: string; asked: PasskeyGet }
  | { ask: "passkey_get"; page: string; asked: PasskeyGet; credential_id: string }
  | { ask: "passkey_homes"; page: string; asked: PasskeyCreate; search?: string }
  | { ask: "passkey_create"; page: string; asked: PasskeyCreate; home?: string };

/**
 * Response from the native messaging host. `no_host` is synthesized by the extension when
 * the browser cannot launch the native messaging host at all.
 */
export interface Answer {
  state: State | "no_host";
  /** Which side needs updating when `state` is `"incompatible"`. */
  update?: "app" | "extension";
  logins?: Login[];
  /** ID of the single matching login to auto-fill immediately without showing the list. */
  at_once?: string;
  /** Whether the desktop app is configured to auto-fill a single matching login immediately. */
  fills_at_once?: boolean;
  fills?: Fill[];
  opened?: boolean;
  /** Passkeys that can answer the page's sign-in request. */
  passkeys?: Passkey[];
  /** The chosen passkey's answer to the page's sign-in request. */
  assertion?: Assertion;
  /** The passkey created for the page. */
  registration?: Registration;
  problem?: Problem;
}
