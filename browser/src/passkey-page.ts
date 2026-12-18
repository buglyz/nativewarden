// Optional script that lets a page sign in with passkeys kept in NativeWarden, and save new
// ones there. Only registered when the user enables passkeys on the extension's options page.
//
// It runs in the page's own JavaScript world, which is the only place `navigator.credentials`
// can be answered from, and wraps its `get` and `create`. A wrapped call for a passkey is
// described to the extension's content script (passkey.ts), which asks the extension to show
// its popup; the page's promise settles with what the user chose there. Whenever NativeWarden
// has nothing to offer, or the user closes the popup, the call goes to the browser's own
// `navigator.credentials` exactly as the page made it, so security keys and the passkeys of
// the device and of other apps keep working.
//
// Nothing here is trusted by the extension, and nothing secret is here. Whatever a page could
// do to this script it could do to its own request: what the page asked for is checked by the
// NativeWarden app against the address the browser reports for the tab, the client data the
// passkey signs is written by the app, and what comes back is what the page was going to be
// given anyway (a signature, or a new passkey's public key).
//
// Requests it leaves to the browser untouched: ones that are not for a passkey, ones made in
// frames, sign-ins offered in a field's autofill menu (`mediation: "conditional"`), and new
// passkeys a website wants on a security key.
//
// Loaded as a standalone classic script (not an ES module) as required for content scripts.

(() => {
  // Guard against duplicate injection into the same page.
  const kept = globalThis as { nativewardenPasskeys?: boolean };
  if (kept.nativewardenPasskeys) return;
  const found: CredentialsContainer | undefined = navigator.credentials;
  if (!found || typeof PublicKeyCredential !== "function" || window.top !== window) return;
  const credentials: CredentialsContainer = found;
  kept.nativewardenPasskeys = true;

  /** Events exchanged with passkey.ts on `document`. Their details are JSON text. */
  const ASK = "nativewarden:passkey-ask";
  const ANSWER = "nativewarden:passkey-answer";
  const GONE = "nativewarden:passkey-gone";
  const STOP = "nativewarden:passkey-stop";

  /** The browser's own implementation, used for everything NativeWarden does not answer. */
  const theirs = {
    get: credentials.get,
    create: credentials.create,
    hasAPlatformAuthenticator: PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable,
  };

  interface Assertion {
    credential_id: string;
    client_data: string;
    authenticator_data: string;
    signature: string;
    user_handle: string | null;
  }
  interface Registration {
    credential_id: string;
    client_data: string;
    authenticator_data: string;
    attestation_object: string;
    public_key: string;
    algorithm: number;
  }
  interface Answered {
    id?: unknown;
    assertion?: Assertion;
    registration?: Registration;
  }

  /** Encodes bytes as base64url without padding, as the NativeWarden app takes them. */
  function text(bytes: BufferSource): string {
    const view =
      bytes instanceof ArrayBuffer
        ? new Uint8Array(bytes)
        : new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let binary = "";
    for (const byte of view) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  /** Decodes base64url without padding into a buffer of the page's own. */
  function bytes(encoded: string): ArrayBuffer {
    const binary = atob(encoded.replace(/-/g, "+").replace(/_/g, "/"));
    const buffer = new ArrayBuffer(binary.length);
    const view = new Uint8Array(buffer);
    for (let at = 0; at < binary.length; at++) view[at] = binary.charCodeAt(at);
    return buffer;
  }

  /**
   * Describes a request to passkey.ts and waits for what the user chose. Resolves with
   * `undefined` when the request is the browser's to answer: the extension is not listening,
   * NativeWarden has nothing to offer, or the user closed the popup. Rejects when the page
   * aborts the request.
   */
  function ask(kind: "get" | "create", asked: object, signal: AbortSignal | null | undefined): Promise<Answered | undefined> {
    return new Promise((given, refused) => {
      const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
      const done = (): void => {
        document.removeEventListener(ANSWER, answered);
        signal?.removeEventListener("abort", aborted);
      };
      const answered = (event: Event): void => {
        let said: Answered | null = null;
        try {
          said = JSON.parse(String((event as CustomEvent<unknown>).detail)) as Answered | null;
        } catch {
          return;
        }
        if (said?.id !== id) return;
        done();
        given(said.assertion || said.registration ? said : undefined);
      };
      const aborted = (): void => {
        done();
        document.dispatchEvent(new CustomEvent(GONE, { detail: JSON.stringify({ id }) }));
        refused(signal?.reason ?? new DOMException("The request was aborted.", "AbortError"));
      };
      document.addEventListener(ANSWER, answered);
      signal?.addEventListener("abort", aborted);
      // The content script cancels the event to say it heard; with nobody listening, the
      // request is the browser's.
      const heard = !document.dispatchEvent(
        new CustomEvent(ASK, { cancelable: true, detail: JSON.stringify({ id, kind, asked }) }),
      );
      if (!heard) {
        done();
        given(undefined);
      }
    });
  }

  /** The credential IDs of a list of descriptors a page gave, in base64url. */
  function ids(named: PublicKeyCredentialDescriptor[] | undefined): string[] {
    return (named ?? []).filter((one) => one.type === "public-key").map((one) => text(one.id));
  }

  /**
   * Makes what `navigator.credentials` returns out of plain values: an object that is a
   * `PublicKeyCredential` to `instanceof`, with the values as properties of its own, since the
   * real ones can only be made by the browser.
   */
  function credential(
    id: string,
    response: object,
    like: object,
    asJson: object,
    extensions: AuthenticationExtensionsClientOutputs,
  ): PublicKeyCredential {
    const made = {
      id,
      rawId: bytes(id),
      type: "public-key",
      authenticatorAttachment: "platform",
      response: Object.setPrototypeOf(response, like) as AuthenticatorResponse,
      getClientExtensionResults: () => extensions,
      toJSON: () => ({
        id,
        rawId: id,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: asJson,
        clientExtensionResults: extensions,
      }),
    };
    return Object.setPrototypeOf(made, PublicKeyCredential.prototype) as PublicKeyCredential;
  }

  async function get(this: CredentialsContainer, options?: CredentialRequestOptions): Promise<Credential | null> {
    const wanted = options?.publicKey;
    if (!wanted || options.mediation === "conditional" || options.signal?.aborted) {
      return theirs.get.call(credentials, options);
    }
    let asked: object;
    try {
      asked = {
        ...(wanted.rpId === undefined ? {} : { rp_id: String(wanted.rpId) }),
        challenge: text(wanted.challenge),
        allowed: ids(wanted.allowCredentials),
      };
    } catch {
      // Not a request the browser would take either; let it say so.
      return theirs.get.call(credentials, options);
    }
    const answer = await ask("get", asked, options.signal);
    const signed = answer?.assertion;
    if (!signed) return theirs.get.call(credentials, options);
    return credential(
      signed.credential_id,
      {
        clientDataJSON: bytes(signed.client_data),
        authenticatorData: bytes(signed.authenticator_data),
        signature: bytes(signed.signature),
        userHandle: signed.user_handle === null ? null : bytes(signed.user_handle),
      },
      AuthenticatorAssertionResponse.prototype,
      {
        clientDataJSON: signed.client_data,
        authenticatorData: signed.authenticator_data,
        signature: signed.signature,
        ...(signed.user_handle === null ? {} : { userHandle: signed.user_handle }),
      },
      {},
    );
  }

  async function create(this: CredentialsContainer, options?: CredentialCreationOptions): Promise<Credential | null> {
    const wanted = options?.publicKey;
    const onAKey = wanted?.authenticatorSelection?.authenticatorAttachment === "cross-platform";
    const quietly = (options as { mediation?: string } | undefined)?.mediation === "conditional";
    if (!wanted || onAKey || quietly || options?.signal?.aborted) {
      return theirs.create.call(credentials, options);
    }
    let asked: object;
    try {
      asked = {
        ...(wanted.rp.id === undefined ? {} : { rp_id: String(wanted.rp.id) }),
        rp_name: String(wanted.rp.name ?? ""),
        user_handle: text(wanted.user.id),
        user_name: String(wanted.user.name ?? ""),
        user_display_name: String(wanted.user.displayName ?? ""),
        challenge: text(wanted.challenge),
        algorithms: wanted.pubKeyCredParams.filter((one) => one.type === "public-key").map((one) => Number(one.alg)),
        excluded: ids(wanted.excludeCredentials),
      };
    } catch {
      return theirs.create.call(credentials, options);
    }
    const answer = await ask("create", asked, options?.signal);
    const made = answer?.registration;
    if (!made) return theirs.create.call(credentials, options);
    const transports = ["internal"];
    // A passkey kept in NativeWarden can always sign in without being named.
    const extensions: AuthenticationExtensionsClientOutputs = wanted.extensions?.credProps ? { credProps: { rk: true } } : {};
    return credential(
      made.credential_id,
      {
        clientDataJSON: bytes(made.client_data),
        attestationObject: bytes(made.attestation_object),
        getAuthenticatorData: () => bytes(made.authenticator_data),
        getPublicKey: () => bytes(made.public_key),
        getPublicKeyAlgorithm: () => made.algorithm,
        getTransports: () => [...transports],
      },
      AuthenticatorAttestationResponse.prototype,
      {
        clientDataJSON: made.client_data,
        attestationObject: made.attestation_object,
        authenticatorData: made.authenticator_data,
        publicKey: made.public_key,
        publicKeyAlgorithm: made.algorithm,
        transports,
      },
      extensions,
    );
  }

  /** Puts the browser's own functions back when passkeys are turned off or the extension is gone. */
  function stop(): void {
    document.removeEventListener(STOP, stop);
    if (credentials.get === get) credentials.get = theirs.get;
    if (credentials.create === create) credentials.create = theirs.create;
    if (PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === hasAPlatformAuthenticator) {
      PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = theirs.hasAPlatformAuthenticator;
    }
    delete kept.nativewardenPasskeys;
  }

  /**
   * Websites ask this before they offer to create a passkey. With passkeys turned on,
   * NativeWarden is somewhere to keep one, whatever the device itself has.
   */
  function hasAPlatformAuthenticator(): Promise<boolean> {
    return Promise.resolve(true);
  }

  credentials.get = get;
  credentials.create = create;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = hasAPlatformAuthenticator;
  document.addEventListener(STOP, stop);
})();
