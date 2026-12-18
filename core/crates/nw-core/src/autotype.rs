//! Auto-typing login fields into desktop windows via a global keyboard shortcut.
//!
//! When the user presses the global shortcut with a desktop app in focus, NativeWarden shows
//! the matching login's fields and types whichever single field the user selects at the current
//! cursor position.
//!
//! Because auto-type only sees a window title and process name—not form structure—it types one
//! explicitly chosen field at a time (username, password, TOTP code, or custom field) rather
//! than simulating `Tab` sequences across unknown UI layouts.
//!
//! - **Window matching** follows Bitwarden's `apptitle://` convention: a login matches when any
//!   URI starts with `apptitle://` and the remainder appears case-insensitively in the window
//!   title. Blank `apptitle://` entries are rejected so they cannot match every window.
//! - **Browser safety**: auto-type never skips the login picker for web browsers, because a web
//!   page controls the browser's window title. Use the browser extension for web pages.
//! - **Remembering a window**: when the user picks a login for an unmatched non-browser window,
//!   they can save an `apptitle://` URI to that login. By default we suggest the trailing segment
//!   of the window title (typically the application name).

use zeroize::Zeroizing;

use crate::{
    autofill,
    error::{Error, Result},
    model::{FieldKind, FillFacts, Item, ItemSummary},
    totp,
};

/// URI prefix identifying a window title match rule.
const TITLE_SCHEME: &str = "apptitle://";

/// Focused window metadata reported by the platform client when auto-type is invoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeTarget {
    /// Window title (on platforms where titles omit the app name, clients append it).
    pub title: String,
    /// Executable path or filename of the owning application, if available.
    pub program: Option<String>,
    /// Whether synthetic keystrokes can be delivered to this window (false for elevated windows
    /// on Windows or before accessibility permission is granted on macOS).
    pub reachable: bool,
}

/// Reason the picker must be shown instead of jumping straight to a single matched login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeCaution {
    /// Target window belongs to a web browser, whose title is controlled by untrusted web pages.
    Browser,
}

/// Category of an auto-typable login field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypedFieldKind {
    /// Login username.
    Username,
    /// Login password.
    Password,
    /// Live TOTP verification code.
    Code,
    /// User-defined custom text or hidden field.
    Custom,
}

/// Non-secret metadata for a field listed in the auto-type picker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedField {
    /// Field kind.
    pub kind: TypedFieldKind,
    /// Custom field label (empty for built-in fields, which the client localizes).
    pub label: String,
    /// Visible preview value for non-secret fields (username and plain custom fields); `None`
    /// for passwords, TOTP codes, and hidden custom fields.
    pub shown: Option<String>,
}

/// Returns `true` if `address` is an `apptitle://` URI matching the lowercase window `title`.
fn is_for_title(address: &str, title: &str) -> bool {
    address.strip_prefix(TITLE_SCHEME).is_some_and(|words| {
        // Reject empty/whitespace-only patterns, which would match every window title.
        !words.trim().is_empty() && title.contains(&words.to_lowercase())
    })
}

/// Returns `true` if this login matches the lowercase window `title` via an `apptitle://` URI.
pub(crate) fn offers(summary: &ItemSummary, facts: &FillFacts, title: &str) -> bool {
    autofill::can_fill(summary, facts)
        && summary
            .uris
            .iter()
            .any(|address| is_for_title(address, title))
}

/// Known web browser executable stems (lowercase, without `.exe`) across Windows, macOS, and Linux.
const BROWSERS: &[&str] = &[
    "arc",
    "brave",
    "brave browser",
    "browser",
    "chrome",
    "chromium",
    "dragon",
    "duckduckgo",
    "epiphany",
    "firefox",
    "floorp",
    "google chrome",
    "iexplore",
    "librewolf",
    "microsoft edge",
    "msedge",
    "opera",
    "opera_gx",
    "orion",
    "palemoon",
    "safari",
    "seamonkey",
    "thorium",
    "tor browser",
    "vivaldi",
    "waterfox",
    "yandex",
    "zen",
    "zen browser",
];

/// Returns `true` if `program` (executable path or filename) matches a known web browser.
pub fn is_browser(program: &str) -> bool {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let name = file.to_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    BROWSERS.contains(&name)
}

/// Returns a caution if `target` requires manual login confirmation (e.g., it is a browser).
pub(crate) fn caution(target: &TypeTarget) -> Option<TypeCaution> {
    target
        .program
        .as_deref()
        .is_some_and(is_browser)
        .then_some(TypeCaution::Browser)
}

/// Returns `true` if auto-type can skip the login picker (single match and no window caution).
pub(crate) fn opens_at_once(target: &TypeTarget, logins_for_it: usize) -> bool {
    logins_for_it == 1 && caution(target).is_none()
}

/// Maximum character length for a saved `apptitle://` match substring.
const REMEMBERED_AT_MOST: usize = 120;

/// Suggests a default window-title substring to remember for `target`, or `None` for browsers
/// or untitled windows.
///
/// Desktop windows commonly format titles as `"<document> - <App Name>"`. Suggesting the
/// trailing segment matches the application even when the open document changes; titles without
/// a dash separator are suggested in full.
pub(crate) fn remembered_words(target: &TypeTarget) -> Option<String> {
    if caution(target).is_some() {
        return None;
    }
    let title = target.title.trim();
    let last = [" - ", " \u{2013} ", " \u{2014} "]
        .iter()
        .filter_map(|dash| title.rfind(dash).map(|at| &title[at + dash.len()..]))
        .min_by_key(|part| part.len())
        .unwrap_or(title)
        .trim();
    let words = if last.is_empty() { title } else { last };
    (!words.is_empty() && words.chars().count() <= REMEMBERED_AT_MOST).then(|| words.to_owned())
}

/// Validates user-edited match text and formats it as an `apptitle://` URI for `target`.
/// Rejects browser windows, empty/overlong text, and text not present in the window's title.
pub(crate) fn remembering(words: &str, target: &TypeTarget) -> Result<String> {
    let words = words.trim();
    let no = |why: &str| Err(Error::InvalidInput(why.to_owned()));
    if caution(target).is_some() {
        return no("window titles cannot be remembered for web browsers");
    }
    if words.is_empty() {
        return no("window title text cannot be empty");
    }
    if words.chars().count() > REMEMBERED_AT_MOST {
        return no("window title text is too long");
    }
    if !target.title.to_lowercase().contains(&words.to_lowercase()) {
        return no("the window title does not contain that text");
    }
    Ok(format!("{TITLE_SCHEME}{words}"))
}

/// Collects all non-empty auto-typable fields from `item` along with their zeroizing values:
/// username, password, live TOTP code at `now`, and custom text/hidden fields (boolean and
/// linked custom fields are skipped).
fn typed(item: &Item, now: u64) -> Vec<(TypedField, Zeroizing<String>)> {
    let mut fields = Vec::new();
    let mut add = |kind, label: &str, value: Option<&str>, is_shown: bool| {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            fields.push((
                TypedField {
                    kind,
                    label: label.to_owned(),
                    shown: is_shown.then(|| value.to_owned()),
                },
                Zeroizing::new(value.to_owned()),
            ));
        }
    };
    let Some(login) = item.login.as_ref().filter(|_| !item.trashed) else {
        return fields;
    };
    add(
        TypedFieldKind::Username,
        "",
        login.username.as_deref(),
        true,
    );
    add(
        TypedFieldKind::Password,
        "",
        login.password.as_deref(),
        false,
    );
    // Ignore malformed TOTP secrets so username and password remain usable.
    let code = login
        .totp
        .as_deref()
        .filter(|key| !key.is_empty())
        .and_then(|key| totp::code(key, now).ok());
    add(TypedFieldKind::Code, "", code.as_deref(), false);
    for field in &item.fields {
        let is_shown = match field.kind {
            FieldKind::Text => true,
            FieldKind::Hidden => false,
            FieldKind::Boolean | FieldKind::Linked => continue,
        };
        add(
            TypedFieldKind::Custom,
            &field.name,
            field.value.as_deref(),
            is_shown,
        );
    }
    fields
}

/// Returns the non-secret field list to display in the auto-type picker.
pub(crate) fn fields(item: &Item, now: u64) -> Vec<TypedField> {
    typed(item, now)
        .into_iter()
        .map(|(field, _)| field)
        .collect()
}

/// Returns the zeroizing text value to type for the field at `index`.
pub(crate) fn text(item: &Item, index: usize, now: u64) -> Option<Zeroizing<String>> {
    typed(item, now)
        .into_iter()
        .nth(index)
        .map(|(_, text)| text)
}

/// Global keyboard shortcut that triggers auto-type.
///
/// Requires an ASCII letter or digit combined with at least one non-Shift modifier (`ctrl`,
/// `alt`/Option, or `meta`/Command/Windows) so normal typing keys cannot be registered.
/// Serialized in `+`-separated form, e.g. `ctrl+alt+b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shortcut {
    /// Control key.
    pub control: bool,
    /// Alt (Windows/Linux) or Option (macOS).
    pub alt: bool,
    /// Shift key.
    pub shift: bool,
    /// Windows/Super (Windows/Linux) or Command (macOS).
    pub meta: bool,
    /// Base key: uppercase ASCII letter (`A`–`Z`) or digit (`0`–`9`).
    pub key: char,
}

impl Shortcut {
    /// Default auto-type shortcut (`ctrl+alt+b`), matching Bitwarden Desktop.
    pub const USUAL: Shortcut = Shortcut {
        control: true,
        alt: true,
        shift: false,
        meta: false,
        key: 'B',
    };

    /// Canonical string representation of [`Shortcut::USUAL`].
    pub const USUAL_TEXT: &'static str = "ctrl+alt+b";

    /// Returns the quick-type hotkey for the field at `index` (`0..9`, using digits `1`–`9` with
    /// the same modifiers) while the non-focus-stealing picker is visible. Returns `None` past
    /// index 8 or if the digit collides with the main shortcut's own key.
    pub fn for_field(&self, index: usize) -> Option<Shortcut> {
        let digit = u32::try_from(index + 1)
            .ok()
            .filter(|place| *place <= 9)
            .and_then(|place| char::from_digit(place, 10))?;
        self.with_key(digit)
    }

    /// Returns a variant of this shortcut with `key` substituted, or `None` if `key` matches
    /// the shortcut's own key.
    pub fn with_key(&self, key: char) -> Option<Shortcut> {
        (key != self.key).then_some(Shortcut { key, ..*self })
    }

    /// Returns `true` if this is a valid global shortcut; see [`Shortcut`].
    pub fn is_one(&self) -> bool {
        (self.control || self.alt || self.meta)
            && (self.key.is_ascii_uppercase() || self.key.is_ascii_digit())
    }

    /// Parses a `+`-separated shortcut string (order- and case-insensitive).
    pub fn parse(text: &str) -> Result<Shortcut> {
        let no = || {
            Error::InvalidInput(format!(
                "`{text}` is not a valid shortcut: combine a letter or digit with at least one \
                 of ctrl, alt, or meta (for example, {})",
                Shortcut::USUAL_TEXT
            ))
        };
        let mut shortcut = Shortcut {
            control: false,
            alt: false,
            shift: false,
            meta: false,
            key: '\0',
        };
        for part in text.split('+').map(|part| part.trim().to_lowercase()) {
            match part.as_str() {
                "ctrl" | "control" => shortcut.control = true,
                "alt" | "option" | "opt" => shortcut.alt = true,
                "shift" => shortcut.shift = true,
                "meta" | "win" | "super" | "cmd" | "command" => shortcut.meta = true,
                key => {
                    let mut letters = key.chars();
                    match (letters.next(), letters.next(), shortcut.key) {
                        (Some(letter), None, '\0') => shortcut.key = letter.to_ascii_uppercase(),
                        _ => return Err(no()),
                    }
                }
            }
        }
        if shortcut.is_one() {
            Ok(shortcut)
        } else {
            Err(no())
        }
    }

    /// Formats the shortcut in canonical lowercase `ctrl+alt+shift+meta+<key>` order.
    pub fn to_text(&self) -> String {
        let mut keys = Vec::new();
        for (held, name) in [
            (self.control, "ctrl"),
            (self.alt, "alt"),
            (self.shift, "shift"),
            (self.meta, "meta"),
        ] {
            if held {
                keys.push(name.to_owned());
            }
        }
        keys.push(self.key.to_ascii_lowercase().to_string());
        keys.join("+")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FieldView, ItemKind, LoginView};

    fn login(uris: &[&str]) -> (ItemSummary, FillFacts) {
        let summary = ItemSummary {
            id: "a".into(),
            name: "Server".into(),
            kind: ItemKind::Login,
            username: Some("admin".into()),
            folder: None,
            organization: None,
            uris: uris.iter().map(|uri| (*uri).to_owned()).collect(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        };
        let facts = FillFacts {
            matches: vec![Default::default(); uris.len()],
            has_password: true,
            ..FillFacts::default()
        };
        (summary, facts)
    }

    fn target(program: Option<&str>) -> TypeTarget {
        TypeTarget {
            title: "Remote Desktop Connection".into(),
            program: program.map(str::to_owned),
            reachable: true,
        }
    }

    /// Matches Bitwarden's `apptitle://` rule (case-insensitive substring match).
    #[test]
    fn a_login_is_for_the_windows_whose_title_has_what_its_address_says() {
        let title = "remote desktop connection";
        let offered = |uris: &[&str]| {
            let (summary, facts) = login(uris);
            offers(&summary, &facts, title)
        };
        assert!(offered(&["apptitle://Remote Desktop"]));
        assert!(offered(&["apptitle://remote desktop connection"]));
        assert!(offered(&["apptitle://DESKTOP"]));
        // Any matching URI among several is sufficient.
        assert!(offered(&["https://example.com", "apptitle://desktop"]));
        // Trailing spaces in the pattern are significant.
        assert!(offered(&["apptitle://remote "]));
        assert!(!offered(&["apptitle://connection "]));
        // Non-matching titles and non-apptitle URIs.
        assert!(!offered(&["apptitle://Remote Desktop Manager"]));
        assert!(!offered(&["https://remote desktop connection"]));
        assert!(!offered(&["remote desktop connection"]));
        assert!(!offered(&[]));
        // Prefix must be exact lowercase `apptitle://` with no leading whitespace.
        assert!(!offered(&["AppTitle://Remote Desktop"]));
        assert!(!offered(&[" apptitle://Remote Desktop"]));
        // Reject empty or whitespace-only patterns.
        assert!(!offered(&["apptitle://"]));
        assert!(!offered(&["apptitle://  "]));

        // Exclude trashed items, empty logins, and non-logins.
        let (mut summary, mut facts) = login(&["apptitle://remote"]);
        summary.trashed = true;
        assert!(!offers(&summary, &facts, title));
        summary.trashed = false;
        summary.username = None;
        assert!(
            offers(&summary, &facts, title),
            "password-only login is still fillable"
        );
        facts.has_password = false;
        assert!(!offers(&summary, &facts, title));
        summary.kind = ItemKind::SecureNote;
        summary.username = Some("admin".into());
        assert!(!offers(&summary, &facts, title));
    }

    #[test]
    fn a_browser_is_known_by_the_name_of_its_file() {
        for browser in [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Mozilla Firefox\FIREFOX.EXE",
            "/usr/bin/firefox",
            "brave.exe",
            "/Applications/Safari.app/Contents/MacOS/Safari",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ] {
            assert!(is_browser(browser), "{browser}");
        }
        for other in [
            r"C:\Windows\System32\mstsc.exe",
            r"C:\Program Files\Chrome Remote Desktop\remoting_desktop.exe",
            r"C:\Tools\firefox-updater.exe",
            "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            "",
        ] {
            assert!(!is_browser(other), "{other}");
        }
    }

    /// Auto-type skips the picker only for a single match in a non-browser window.
    #[test]
    fn nothing_is_offered_unchosen_for_a_browser_or_where_there_is_a_choice() {
        let mstsc = Some(r"C:\Windows\System32\mstsc.exe");
        assert!(opens_at_once(&target(mstsc), 1));
        // Unknown process name is treated as a regular app.
        assert!(opens_at_once(&target(None), 1));
        // Zero or multiple matches always show the picker.
        assert!(!opens_at_once(&target(mstsc), 0));
        assert!(!opens_at_once(&target(mstsc), 2));

        let chrome = target(Some("chrome.exe"));
        assert_eq!(caution(&chrome), Some(TypeCaution::Browser));
        assert!(!opens_at_once(&chrome, 1));
        assert_eq!(caution(&target(mstsc)), None);
    }

    #[test]
    fn a_window_is_remembered_by_the_part_of_its_title_that_names_its_program() {
        let titled = |title: &str, program: Option<&str>| TypeTarget {
            title: title.to_owned(),
            program: program.map(str::to_owned),
            reachable: true,
        };
        let offered = |title: &str| remembered_words(&titled(title, None));
        assert_eq!(offered("notes.txt - Notepad").as_deref(), Some("Notepad"));
        assert_eq!(
            offered("server1 - example.com - Remote Desktop Connection").as_deref(),
            Some("Remote Desktop Connection")
        );
        assert_eq!(offered("Inbox \u{2014} Mail").as_deref(), Some("Mail"));
        // Titles without a dash (or ending in one) are suggested in full.
        assert_eq!(offered("  Example VPN  ").as_deref(), Some("Example VPN"));
        assert_eq!(offered("Example - ").as_deref(), Some("Example -"));
        // Reject blank titles, overlong titles, and browser windows.
        assert_eq!(offered("   "), None);
        assert_eq!(offered(&"x".repeat(121)), None);
        assert_eq!(
            remembered_words(&titled("Sign in - Example - Chrome", Some("chrome.exe"))),
            None
        );

        // Trimmed text is saved as an `apptitle://` URI matching the window.
        let window = titled("notes.txt - Notepad", Some(r"C:\Windows\notepad.exe"));
        assert_eq!(
            remembering("Notepad", &window).unwrap(),
            "apptitle://Notepad"
        );
        assert_eq!(
            remembering("  NOTES.txt ", &window).unwrap(),
            "apptitle://NOTES.txt"
        );
        // Verify the resulting URI matches the window title.
        let (summary, facts) = login(&[&remembering("notepad", &window).unwrap()]);
        assert!(offers(&summary, &facts, &window.title.to_lowercase()));
        // Reject empty, non-matching, overlong, and browser inputs.
        for words in ["", "   ", "Wordpad", &"n".repeat(121)] {
            assert!(remembering(words, &window).is_err(), "{words}");
        }
        let browser = titled("notes - Notepad", Some("firefox.exe"));
        assert!(remembering("Notepad", &browser).is_err());
    }

    fn item() -> Item {
        let field = |name: &str, value: Option<&str>, kind, linked_id| FieldView {
            name: name.into(),
            value: value.map(str::to_owned),
            kind,
            linked_id,
        };
        Item {
            id: "id".into(),
            name: "GitHub".into(),
            kind: ItemKind::Login,
            folder: None,
            organization: None,
            favorite: false,
            trashed: false,
            notes: None,
            login: Some(LoginView {
                username: Some("octocat".into()),
                password: Some("hunter2".into()),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
                uris: vec!["apptitle://GitHub Desktop".into()],
                uri_matches: vec![Default::default()],
                passkeys: Vec::new(),
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                field("Domain", Some("CORP"), FieldKind::Text, None),
                field("PIN", Some("1234"), FieldKind::Hidden, None),
                field("Remember", Some("true"), FieldKind::Boolean, None),
                field("Same as the username", None, FieldKind::Linked, Some(100)),
                field("Empty", Some(""), FieldKind::Text, None),
            ],
            attachments: Vec::new(),
            created: None,
            revised: None,
            reprompt: false,
            password_history: Vec::new(),
            collections: Vec::new(),
        }
    }

    /// Lists username, password, live TOTP code, and non-empty custom text/hidden fields.
    #[test]
    fn a_login_has_its_username_its_password_its_code_and_its_own_fields_to_type() {
        let item = item();
        let now = 59;
        let listed = fields(&item, now);
        let kinds: Vec<_> = listed.iter().map(|field| field.kind).collect();
        assert_eq!(
            kinds,
            [
                TypedFieldKind::Username,
                TypedFieldKind::Password,
                TypedFieldKind::Code,
                TypedFieldKind::Custom,
                TypedFieldKind::Custom,
            ]
        );
        // Only username and non-hidden custom fields expose a visible preview value.
        assert_eq!(listed[0].shown.as_deref(), Some("octocat"));
        assert_eq!(listed[1].shown, None);
        assert_eq!(listed[2].shown, None);
        assert_eq!(
            (listed[3].label.as_str(), listed[3].shown.as_deref()),
            ("Domain", Some("CORP"))
        );
        assert_eq!(
            (listed[4].label.as_str(), listed[4].shown.as_deref()),
            ("PIN", None)
        );
        assert!(listed[0].label.is_empty() && listed[1].label.is_empty());

        let typed = |index| text(&item, index, now).map(|text| text.as_str().to_owned());
        assert_eq!(typed(0).as_deref(), Some("octocat"));
        assert_eq!(typed(1).as_deref(), Some("hunter2"));
        let code = typed(2).unwrap();
        assert!(
            code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()),
            "{code}"
        );
        // TOTP code updates across 30-second periods.
        assert_ne!(text(&item, 2, now + 30).unwrap().as_str(), code);
        assert_eq!(typed(3).as_deref(), Some("CORP"));
        assert_eq!(typed(4).as_deref(), Some("1234"));
        assert_eq!(typed(5), None);

        // Missing or empty fields are omitted while preserving order.
        let mut bare = item.clone();
        bare.login = Some(LoginView {
            username: None,
            password: Some("only".into()),
            totp: Some(String::new()),
            uris: Vec::new(),
            uri_matches: Vec::new(),
            passkeys: Vec::new(),
        });
        bare.fields.clear();
        let listed = fields(&bare, now);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].kind, TypedFieldKind::Password);
        // Trashed items and non-logins yield no auto-type fields.
        let mut binned = item.clone();
        binned.trashed = true;
        assert!(fields(&binned, now).is_empty());
        let mut note = item.clone();
        note.login = None;
        assert!(fields(&note, now).is_empty());
    }

    #[test]
    fn a_shortcut_is_a_letter_or_a_digit_with_a_key_that_makes_a_shortcut_of_it() {
        assert_eq!(
            Shortcut::parse(Shortcut::USUAL_TEXT).unwrap(),
            Shortcut::USUAL
        );
        assert_eq!(Shortcut::USUAL.to_text(), Shortcut::USUAL_TEXT);
        // Order- and case-insensitive parsing with platform modifier aliases.
        assert_eq!(Shortcut::parse(" B + Alt+CTRL ").unwrap(), Shortcut::USUAL);
        let read = Shortcut::parse("cmd+shift+7").unwrap();
        assert_eq!(
            read,
            Shortcut {
                control: false,
                alt: false,
                shift: true,
                meta: true,
                key: '7'
            }
        );
        assert_eq!(read.to_text(), "shift+meta+7");
        assert_eq!(Shortcut::parse("option+k").unwrap().to_text(), "alt+k");
        // Per-field hotkeys bind digits 1-9 with the same modifiers, skipping the shortcut's own key.
        let usual = Shortcut::USUAL;
        assert_eq!(usual.for_field(0).unwrap().to_text(), "ctrl+alt+1");
        assert_eq!(usual.for_field(8).unwrap().to_text(), "ctrl+alt+9");
        assert_eq!(usual.for_field(9), None);
        let seven = Shortcut::parse("cmd+shift+7").unwrap();
        assert_eq!(seven.for_field(5).unwrap().to_text(), "shift+meta+6");
        assert_eq!(seven.for_field(6), None);
        assert!(seven.for_field(7).unwrap().is_one());
        // Reject bare keys, shift-only combos, missing keys, function keys, and non-ASCII keys.
        for not_one in [
            "b",
            "shift+b",
            "ctrl+alt",
            "ctrl+f5",
            "ctrl+b+c",
            "ctrl+",
            "",
            "ctrl+\u{e9}",
        ] {
            assert!(Shortcut::parse(not_one).is_err(), "{not_one}");
        }
    }
}
