# Passkeys

NativeWarden signs in to websites and apps with the passkeys kept in your vault, and saves new ones there. A passkey lives in a login item exactly as Bitwarden's own clients store one, so a passkey made in NativeWarden works in Bitwarden's apps and the other way around.

Where passkeys are offered:

- **Safari and Mac apps**, through macOS AutoFill on macOS 14 or later: see [AutoFill](../macos/README.md#autofill).
- **Chrome, Edge, other Chromium-based browsers, and Firefox**, through the browser extension, once you turn passkeys on in its settings: see [the browser extension](../browser/README.md#the-browser-extension).

The macOS and Windows apps show that a login has a passkey and when it was created, and `nw get ITEM --json` lists it. A passkey can be removed in the item editor, or with `nw edit ITEM --remove-passkey`. Removing it does not tell the website, which goes on expecting it, so sign in another way first if it is your only one.

## What is stored

A passkey is an entry in the login's `fido2Credentials`: a credential ID, the website it is for (its relying party ID), the account's identifier and names at that website, a signature counter, and a private key, each encrypted like any other field of the item. The private key is an ECDSA key on the P-256 curve as a PKCS#8 document, signing with SHA-256 (the WebAuthn algorithm ES256). That is the one kind of key Bitwarden's clients create, and the only kind NativeWarden creates or signs with; a passkey of any other kind is shown with its login and never offered.

Official clients keep one passkey in a login and use only the first, so NativeWarden never adds a second: a new passkey goes into a login that has none, or into a new login named after the website. Replacing a passkey means removing the old one first.

## What the core decides

Signing in with a passkey and creating one are operations of the core (`nw_core::Core::passkey_assert` and `passkey_create`), like everything else that is policy. A shell collects the request and shows the choice; it never sees a key.

- **The private key never leaves the core.** It is in no view of an item: not in a snapshot, not in what `nw get --json` prints, and not in any reply to the AutoFill extension or the browser extension. What leaves is a signature, or a new passkey's public key.
- **A passkey signs only for its own website.** A request names a relying party ID, and only passkeys created for exactly that ID answer it, never one from the trash.
- **A passkey signs only while the vault is unlocked.** A login that asks for your master password again signs only with it; the AutoFill sheet asks for it, and the browser extension, where the master password is never typed, cannot use that passkey.
- **Every signature says the user was present and verified.** NativeWarden does not ask for Touch ID, Windows Hello, or the master password at each use. Unlocking the vault is the verification, the auto-lock setting bounds how long it stands, and a shell asks before every use: macOS shows its own passkey sheet, and the extension shows its popup. This is how most password managers treat passkeys; Bitwarden's own clients ask again when a website requires verification and the vault was not just unlocked.
- **A new passkey is reported only once it is saved.** The website is told of a passkey after the server has stored it, so it never registers one the vault does not hold. If the website says the account already has a passkey that is in the vault, none is made.
- **The signature counter is left alone.** Passkeys made by NativeWarden and by Bitwarden's clients do not count their signatures (the counter stays at zero), as is usual for passkeys that sync. One brought in from elsewhere that does count has its next count saved on the server before it signs, so a website never sees the count go backwards; that takes a connection to the server.
- **New passkeys attest nothing.** A passkey in a vault is not bound to a device, so its attestation is `none`. Its authenticator data names NativeWarden's own AAGUID, `900082d3-90b2-4022-b882-6eff1b7603e5`, which websites use to tell where a passkey is kept, and reports it as backed up.

## The two roles

A WebAuthn ceremony has a client, which knows which website is asking and writes what gets signed (the client data), and an authenticator, which holds the key. NativeWarden is always the authenticator, and for browsers it is the client too.

- **System AutoFill:** macOS is the client. It has checked which website or app is asking, and hands the extension a relying party ID and the hash of the client data. The extension passes both to the app over the AutoFill socket, where each end has checked the other's code signature. Those requests are accepted only there: on the socket `nw` uses, a passkey can only be used through the browser requests below.
- **The browser extension:** the extension relays what a page asked of `navigator.credentials`, with the tab's address as the browser reports it. The core does what a browser does before it lets a page use WebAuthn: the page must be served over HTTPS (or from `localhost`) under a domain name, and may name only its own host or a parent domain of it that is not a public suffix, so `login.example.com` may ask for the passkeys of `example.com`, and no page can ask for another website's. Then the core writes the client data itself, with that page's origin in it, and the passkey signs it. A signature made for one page is of no use to another, because the website checks the origin it was made for.

## What is missing

See [what is missing](what-is-missing.md#what-is-missing) for the limits: among them passkeys offered in a field's autofill menu in browsers, a Windows passkey provider, and creating passkeys in accounts that use Bitwarden's newer encryption.
