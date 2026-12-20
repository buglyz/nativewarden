//! Presentation layer support for listing, viewing, and editing Sends.
//!
//! A Send is not a vault item, but clients display it using the same structures: a list row,
//! typed fields, and an editable draft. Send-specific behavior is expressed through field roles.

use std::path::PathBuf;

use super::{Detail, Draft, DraftField, FieldRole, Row, detail::FullField};
use crate::{
    error::{Error, Result},
    model::{ItemKind, UriMatch},
    send::{MAX_SEND_LIFETIME_SECS, NewSend, SendChange, SendContent, SendKind, SendView},
};

/// Allowed lifetime presets (in seconds) for deletion and expiration dates:
/// 1 hour, 1, 2, 3, 7, 14, and 30 days.
const LIFETIMES: [u64; 7] = [
    3_600, 86_400, 172_800, 259_200, 604_800, 1_209_600, 2_592_000,
];
/// Default lifetime for a new Send (7 days).
const DEFAULT_LIFETIME: u64 = crate::send::DEFAULT_SEND_LIFETIME_SECS;
/// Choice value indicating that a Send does not expire before its deletion date.
pub(super) const NEVER: &str = "never";

/// Converts a Send into a list row.
pub(super) fn row_of(send: &SendView) -> Row {
    Row {
        id: send.id.clone(),
        name: send.name.clone(),
        subtitle: send.file_name.clone().unwrap_or_default(),
        kind: ItemKind::Other,
        favorite: false,
        icon: None,
        send: Some(send.kind),
    }
}

/// Returns whether a Send matches the lowercased search query.
pub(super) fn matches(send: &SendView, needle: &str) -> bool {
    needle.is_empty()
        || send.name.to_lowercase().contains(needle)
        || send
            .file_name
            .as_ref()
            .is_some_and(|name| name.to_lowercase().contains(needle))
}

/// Builds the display fields of a Send in order: shared content, metadata, and notes.
/// The share link value is left empty here and fetched on demand when requested.
pub(super) fn fields_of(send: &SendView) -> Vec<FullField> {
    let mut fields = Vec::new();
    let mut add = |role: FieldRole, value: String, concealed: bool| {
        fields.push(FullField {
            role,
            label: String::new(),
            secret: value,
            concealed,
            matching: UriMatch::Default,
        });
    };
    if let Some(text) = &send.text {
        add(FieldRole::SendText, text.clone(), send.text_hidden);
    }
    if let Some(file) = &send.file_name {
        add(FieldRole::SendFile, file.clone(), false);
    }
    // Anyone with the share link can open the Send, so treat it as a secret.
    add(FieldRole::SendLink, String::new(), true);
    add(
        FieldRole::SendDeletion,
        send.deletion_date.to_string(),
        false,
    );
    if let Some(expires) = send.expiration_date {
        add(FieldRole::SendExpiration, expires.to_string(), false);
    }
    add(
        FieldRole::SendAccessCount,
        send.access_count.to_string(),
        false,
    );
    if let Some(most) = send.max_access_count {
        add(FieldRole::SendMaxAccessCount, most.to_string(), false);
    }
    for (role, is_so) in [
        (FieldRole::SendPassword, send.has_password),
        (FieldRole::SendHideEmail, send.hide_email),
        (FieldRole::SendDisabled, send.disabled),
    ] {
        if is_so {
            add(role, "true".into(), false);
        }
    }
    if let Some(notes) = send.notes.as_ref().filter(|notes| !notes.is_empty()) {
        add(FieldRole::Notes, notes.clone(), false);
    }
    fields
}

/// Builds the detail view of a Send with concealed values omitted.
pub(super) fn detail_of(send: &SendView) -> Detail {
    Detail {
        id: send.id.clone(),
        name: send.name.clone(),
        kind: ItemKind::Other,
        favorite: false,
        folder: None,
        organization: None,
        trashed: false,
        fields: fields_of(send).into_iter().map(FullField::shown).collect(),
        icon: None,
        attachments: Vec::new(),
        created: None,
        revised: send.revision_date,
        send: Some(send.kind),
        collections: Vec::new(),
        needs_password: false,
        password_history: Vec::new(),
        can_type: false,
    }
}

fn field(role: FieldRole, value: &str, concealed: bool) -> DraftField {
    DraftField {
        role,
        label: String::new(),
        value: value.to_owned(),
        concealed,
        matching: UriMatch::Default,
        choices: Vec::new(),
        fixed: false,
        required: false,
    }
}

fn chosen(role: FieldRole, value: &str, choices: Vec<String>) -> DraftField {
    DraftField {
        choices,
        ..field(role, value, false)
    }
}

fn yes_or_no(role: FieldRole, is_so: bool) -> DraftField {
    let value = if is_so { "true" } else { "false" };
    chosen(role, value, vec!["false".into(), "true".into()])
}

fn lifetimes() -> Vec<String> {
    LIFETIMES.iter().map(u64::to_string).collect()
}

/// Builds the editable draft fields for a Send.
///
/// Deletion and expiration dates are selected as relative durations from now; leaving them
/// unchanged on an existing Send preserves the current dates. A password can be set on a Send
/// that doesn't have one; an existing password remains until explicitly removed.
fn draft(
    kind: SendKind,
    send: Option<&SendView>,
    shared: DraftField,
    deletion: &str,
    expiration: &str,
) -> Draft {
    let mut fields = vec![shared];
    // New Sends have no existing dates to keep, so deletion and expiration choices are required.
    let required = send.is_none();
    fields.push(DraftField {
        required,
        ..chosen(FieldRole::SendDeletion, deletion, lifetimes())
    });
    let mut expirations = vec![NEVER.to_owned()];
    expirations.extend(lifetimes());
    fields.push(DraftField {
        required,
        ..chosen(FieldRole::SendExpiration, expiration, expirations)
    });
    let most = send.and_then(|send| send.max_access_count);
    fields.push(field(
        FieldRole::SendMaxAccessCount,
        &most.map(|most| most.to_string()).unwrap_or_default(),
        false,
    ));
    if !send.is_some_and(|send| send.has_password) {
        fields.push(field(FieldRole::SendPassword, "", true));
    }
    fields.push(yes_or_no(
        FieldRole::SendHideEmail,
        send.is_some_and(|send| send.hide_email),
    ));
    fields.push(yes_or_no(
        FieldRole::SendDisabled,
        send.is_some_and(|send| send.disabled),
    ));
    let notes = send.and_then(|send| send.notes.as_deref());
    fields.push(field(FieldRole::Notes, notes.unwrap_or_default(), false));
    Draft {
        kind: ItemKind::Other,
        name: send.map(|send| send.name.clone()).unwrap_or_default(),
        folder: None,
        favorite: false,
        fields,
        folders: Vec::new(),
        ssh_problem: None,
        send: Some(kind),
        reprompt: false,
    }
}

/// Creates a draft for a new Send: text input or a file path set by the client.
/// Defaults to a 7-day lifetime.
pub(super) fn new_draft(kind: SendKind) -> Result<Draft> {
    let shared = match kind {
        SendKind::Text => field(FieldRole::SendText, "", false),
        SendKind::File => field(FieldRole::SendFile, "", false),
        SendKind::Other => {
            return Err(Error::InvalidInput("unsupported Send type".into()));
        }
    };
    Ok(draft(
        kind,
        None,
        shared,
        &DEFAULT_LIFETIME.to_string(),
        NEVER,
    ))
}

/// Creates a draft from an existing Send. For file Sends, the filename is shown as read-only.
pub(super) fn draft_of(send: &SendView) -> Draft {
    let shared = match send.kind {
        SendKind::Text => field(
            FieldRole::SendText,
            send.text.as_deref().unwrap_or_default(),
            send.text_hidden,
        ),
        _ => DraftField {
            fixed: true,
            ..field(
                FieldRole::SendFile,
                send.file_name.as_deref().unwrap_or_default(),
                false,
            )
        },
    };
    draft(send.kind, Some(send), shared, "", "")
}

fn value(draft: &Draft, role: FieldRole) -> Option<&DraftField> {
    draft.fields.iter().find(|field| field.role == role)
}

fn text(draft: &Draft, role: FieldRole) -> String {
    value(draft, role)
        .map(|field| field.value.clone())
        .unwrap_or_default()
}

fn is_yes(draft: &Draft, role: FieldRole) -> bool {
    value(draft, role).is_some_and(|field| field.value == "true")
}

/// Parses the maximum access count field: empty means no limit, otherwise a positive integer.
fn most(draft: &Draft) -> std::result::Result<Option<u32>, &'static str> {
    let typed = text(draft, FieldRole::SendMaxAccessCount);
    match typed.trim() {
        "" => Ok(None),
        typed => match typed.parse::<u32>() {
            Ok(most) if most > 0 => Ok(Some(most)),
            _ => Err("max access count must be a whole number greater than zero"),
        },
    }
}

/// Converts a relative duration field (in seconds) into a Unix timestamp from `now`.
fn moment(draft: &Draft, role: FieldRole, now: u64) -> Option<u64> {
    let seconds: u64 = text(draft, role).parse().ok()?;
    Some(now + seconds.min(MAX_SEND_LIFETIME_SECS))
}

/// Returns a validation error message if the Send draft cannot be saved.
pub(super) fn problem(draft: &Draft, is_new: bool) -> Option<String> {
    if draft.name.trim().is_empty() {
        return Some("Send name is required".into());
    }
    let text_is_missing =
        value(draft, FieldRole::SendText).is_some_and(|text| text.value.is_empty());
    if text_is_missing {
        return Some("text Send cannot be empty".into());
    }
    if is_new && value(draft, FieldRole::SendFile).is_some_and(|file| file.value.is_empty()) {
        return Some("file Send requires a file".into());
    }
    if is_new && text(draft, FieldRole::SendDeletion).is_empty() {
        return Some("Send deletion date is required".into());
    }
    most(draft).err().map(str::to_owned)
}

/// Converts a draft into a [`NewSend`] creation request.
pub(super) fn new_send(draft: &Draft, now: u64) -> Result<NewSend> {
    let content = match draft.send {
        Some(SendKind::Text) => {
            let text = value(draft, FieldRole::SendText);
            SendContent::Text {
                text: text.map(|text| text.value.clone()).unwrap_or_default(),
                hidden: text.is_some_and(|text| text.concealed),
            }
        }
        _ => SendContent::File {
            path: PathBuf::from(text(draft, FieldRole::SendFile)),
        },
    };
    let password = text(draft, FieldRole::SendPassword);
    Ok(NewSend {
        name: draft.name.clone(),
        notes: Some(text(draft, FieldRole::Notes)).filter(|notes| !notes.is_empty()),
        content,
        deletion_date: moment(draft, FieldRole::SendDeletion, now)
            .ok_or_else(|| Error::InvalidInput("Send deletion date is required".into()))?,
        expiration_date: moment(draft, FieldRole::SendExpiration, now),
        max_access_count: most(draft).map_err(|why| Error::InvalidInput(why.into()))?,
        password: Some(password).filter(|password| !password.is_empty()),
        hide_email: is_yes(draft, FieldRole::SendHideEmail),
        disabled: is_yes(draft, FieldRole::SendDisabled),
    })
}

/// Computes the list of [`SendChange`] updates between two Send drafts.
pub(super) fn changes(old: &Draft, new: &Draft, now: u64) -> Vec<SendChange> {
    let mut changes = Vec::new();
    if new.name != old.name {
        changes.push(SendChange::Name(new.name.clone()));
    }
    if let (Some(was), Some(is)) = (
        value(old, FieldRole::SendText),
        value(new, FieldRole::SendText),
    ) {
        if is.value != was.value {
            changes.push(SendChange::Text(is.value.clone()));
        }
        if is.concealed != was.concealed {
            changes.push(SendChange::TextHidden(is.concealed));
        }
    }
    // Unselected durations leave the existing dates unchanged.
    if let Some(deletion) = moment(new, FieldRole::SendDeletion, now) {
        changes.push(SendChange::DeletionDate(deletion));
    }
    let expiration = text(new, FieldRole::SendExpiration);
    if expiration == NEVER {
        changes.push(SendChange::ExpirationDate(None));
    } else if let Some(expiration) = moment(new, FieldRole::SendExpiration, now) {
        changes.push(SendChange::ExpirationDate(Some(expiration)));
    }
    if text(new, FieldRole::SendMaxAccessCount) != text(old, FieldRole::SendMaxAccessCount)
        && let Ok(most) = most(new)
    {
        changes.push(SendChange::MaxAccessCount(most));
    }
    let password = text(new, FieldRole::SendPassword);
    if !password.is_empty() {
        changes.push(SendChange::Password(password));
    }
    for (role, change) in [
        (
            FieldRole::SendHideEmail,
            SendChange::HideEmail as fn(bool) -> SendChange,
        ),
        (FieldRole::SendDisabled, SendChange::Disabled),
    ] {
        if is_yes(new, role) != is_yes(old, role) {
            changes.push(change(is_yes(new, role)));
        }
    }
    if text(new, FieldRole::Notes) != text(old, FieldRole::Notes) {
        let notes = text(new, FieldRole::Notes);
        changes.push(SendChange::Notes(
            Some(notes).filter(|notes| !notes.is_empty()),
        ));
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_send() -> SendView {
        SendView {
            id: "send-id".into(),
            access_id: "access".into(),
            name: "Wifi".into(),
            kind: SendKind::Text,
            notes: Some("for the guests".into()),
            text: Some("the password is swordfish".into()),
            text_hidden: true,
            file_name: None,
            file_size: None,
            access_count: 2,
            max_access_count: Some(5),
            has_password: false,
            emails: Vec::new(),
            disabled: false,
            hide_email: true,
            deletion_date: 1_800_000_000,
            expiration_date: None,
            revision_date: Some(1_700_000_000),
        }
    }

    fn roles(draft: &Draft) -> Vec<FieldRole> {
        draft.fields.iter().map(|field| field.role).collect()
    }

    fn set(draft: &mut Draft, role: FieldRole, value: &str) {
        let field = draft.fields.iter_mut().find(|field| field.role == role);
        field.expect("draft contains the field").value = value.to_owned();
    }

    #[test]
    fn a_send_is_shown_field_by_field_and_its_secrets_are_not_in_the_view() {
        let send = text_send();
        let detail = detail_of(&send);
        assert_eq!(detail.send, Some(SendKind::Text));
        let shown: Vec<(FieldRole, Option<&str>)> = detail
            .fields
            .iter()
            .map(|field| (field.role, field.value.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                // Hidden text stays concealed in the detail view.
                (FieldRole::SendText, None),
                (FieldRole::SendLink, None),
                (FieldRole::SendDeletion, Some("1800000000")),
                (FieldRole::SendAccessCount, Some("2")),
                (FieldRole::SendMaxAccessCount, Some("5")),
                (FieldRole::SendHideEmail, Some("true")),
                (FieldRole::Notes, Some("for the guests")),
            ]
        );
        let row = row_of(&send);
        assert_eq!(
            (row.name.as_str(), row.send),
            ("Wifi", Some(SendKind::Text))
        );
        assert!(matches(&send, "wif") && matches(&send, "") && !matches(&send, "swordfish"));

        // A disabled file Send with a password and an expiration date.
        let file = SendView {
            kind: SendKind::File,
            text: None,
            text_hidden: false,
            file_name: Some("Report.pdf".into()),
            has_password: true,
            disabled: true,
            hide_email: false,
            expiration_date: Some(1_750_000_000),
            notes: None,
            max_access_count: None,
            ..send
        };
        let roles: Vec<FieldRole> = fields_of(&file).iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::SendFile,
                FieldRole::SendLink,
                FieldRole::SendDeletion,
                FieldRole::SendExpiration,
                FieldRole::SendAccessCount,
                FieldRole::SendPassword,
                FieldRole::SendDisabled,
            ]
        );
        assert_eq!(row_of(&file).subtitle, "Report.pdf");
        assert!(matches(&file, "report"));
    }

    #[test]
    fn a_new_send_lasts_a_week_and_needs_a_name_and_something_to_share() {
        let mut draft = new_draft(SendKind::Text).unwrap();
        assert_eq!(
            roles(&draft),
            [
                FieldRole::SendText,
                FieldRole::SendDeletion,
                FieldRole::SendExpiration,
                FieldRole::SendMaxAccessCount,
                FieldRole::SendPassword,
                FieldRole::SendHideEmail,
                FieldRole::SendDisabled,
                FieldRole::Notes,
            ]
        );
        assert_eq!(text(&draft, FieldRole::SendDeletion), "604800");
        assert_eq!(text(&draft, FieldRole::SendExpiration), NEVER);
        assert_eq!(
            value(&draft, FieldRole::SendDeletion)
                .unwrap()
                .choices
                .len(),
            7
        );
        assert_eq!(
            value(&draft, FieldRole::SendExpiration)
                .unwrap()
                .choices
                .len(),
            8
        );
        assert!(value(&draft, FieldRole::SendPassword).unwrap().concealed);

        assert_eq!(
            problem(&draft, true).as_deref(),
            Some("Send name is required")
        );
        draft.name = "Wifi".into();
        assert_eq!(
            problem(&draft, true).as_deref(),
            Some("text Send cannot be empty")
        );
        set(&mut draft, FieldRole::SendText, "swordfish");
        assert_eq!(problem(&draft, true), None);
        set(&mut draft, FieldRole::SendMaxAccessCount, "many");
        assert!(problem(&draft, true).unwrap().contains("whole number"));
        set(&mut draft, FieldRole::SendMaxAccessCount, "0");
        assert!(problem(&draft, true).is_some());
        set(&mut draft, FieldRole::SendMaxAccessCount, " 3 ");
        assert_eq!(problem(&draft, true), None);

        set(&mut draft, FieldRole::SendPassword, "open sesame");
        set(&mut draft, FieldRole::SendExpiration, "86400");
        set(&mut draft, FieldRole::SendDisabled, "true");
        draft.fields[0].concealed = true;
        let new = new_send(&draft, 1_000).unwrap();
        assert_eq!(new.name, "Wifi");
        assert!(matches!(
            &new.content,
            SendContent::Text { text, hidden: true } if text == "swordfish"
        ));
        assert_eq!(new.deletion_date, 1_000 + 604_800);
        assert_eq!(new.expiration_date, Some(1_000 + 86_400));
        assert_eq!(new.max_access_count, Some(3));
        assert_eq!(new.password.as_deref(), Some("open sesame"));
        assert!(new.disabled && !new.hide_email && new.notes.is_none());

        // File Sends store the selected file's path, populated by the client.
        let mut draft = new_draft(SendKind::File).unwrap();
        draft.name = "Report".into();
        assert_eq!(
            problem(&draft, true).as_deref(),
            Some("file Send requires a file")
        );
        set(&mut draft, FieldRole::SendFile, "/tmp/report.pdf");
        assert_eq!(problem(&draft, true), None);
        let new = new_send(&draft, 0).unwrap();
        assert!(matches!(
            &new.content,
            SendContent::File { path } if path == std::path::Path::new("/tmp/report.pdf")
        ));
        assert_eq!(new.expiration_date, None);
        assert!(new_draft(SendKind::Other).is_err());
    }

    #[test]
    fn an_edit_to_a_send_is_what_was_changed_and_nothing_else() {
        let send = text_send();
        let old = draft_of(&send);
        // Opening the editor leaves deletion and expiration dates unset so they aren't modified.
        assert_eq!(text(&old, FieldRole::SendDeletion), "");
        assert_eq!(text(&old, FieldRole::SendExpiration), "");
        assert!(changes(&old, &old, 5).is_empty());
        assert_eq!(problem(&old, false), None);

        let mut new = old.clone();
        new.name = "Guest wifi".into();
        set(&mut new, FieldRole::SendText, "the password is marlin");
        new.fields[0].concealed = false;
        set(&mut new, FieldRole::SendDeletion, "3600");
        set(&mut new, FieldRole::SendExpiration, NEVER);
        set(&mut new, FieldRole::SendMaxAccessCount, "");
        set(&mut new, FieldRole::SendPassword, "open sesame");
        set(&mut new, FieldRole::SendHideEmail, "false");
        set(&mut new, FieldRole::Notes, "");
        let made = changes(&old, &new, 100);
        assert_eq!(made.len(), 9);
        assert!(matches!(&made[0], SendChange::Name(name) if name == "Guest wifi"));
        assert!(matches!(&made[1], SendChange::Text(text) if text.ends_with("marlin")));
        assert!(matches!(made[2], SendChange::TextHidden(false)));
        assert!(matches!(made[3], SendChange::DeletionDate(3_700)));
        assert!(matches!(made[4], SendChange::ExpirationDate(None)));
        assert!(matches!(made[5], SendChange::MaxAccessCount(None)));
        assert!(matches!(&made[6], SendChange::Password(password) if password == "open sesame"));
        assert!(matches!(made[7], SendChange::HideEmail(false)));
        assert!(matches!(made[8], SendChange::Notes(None)));

        // Sends that already have a password omit the password field, and file names are read-only.
        let file = SendView {
            kind: SendKind::File,
            text: None,
            file_name: Some("Report.pdf".into()),
            has_password: true,
            ..send
        };
        let draft = draft_of(&file);
        assert!(value(&draft, FieldRole::SendPassword).is_none());
        assert!(value(&draft, FieldRole::SendFile).unwrap().fixed);
        assert_eq!(problem(&draft, false), None);
    }
}
