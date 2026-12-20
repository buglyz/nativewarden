//! Conversions across the C FFI boundary: C strings, byte buffers, and enum discriminants.

use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

use nw_core::{
    Command, ErrorCode, FieldGroup, FieldRole, ItemKind, Scope, SendKind, Setting, UriMatch,
};
use zeroize::Zeroize;

use super::{
    NwCommand, NwFieldGroup, NwFieldRole, NwItemKind, NwProblem, NwScope, NwSetting, NwUriMatch,
};

/// Converts a `NwCommand` integer discriminant into a `Command`, returning `None` if invalid.
pub(crate) fn command_of(command: u32) -> Option<Command> {
    [
        (NwCommand::Sync, Command::Sync),
        (NwCommand::Lock, Command::Lock),
        (NwCommand::LogOut, Command::LogOut),
        (NwCommand::Find, Command::Find),
        (NwCommand::ChoosePlace, Command::ChoosePlace),
        (NwCommand::NewItem, Command::NewItem),
        (NwCommand::NewFolder, Command::NewFolder),
        (NwCommand::NewSend, Command::NewSend),
        (NwCommand::RenameFolder, Command::RenameFolder),
        (NwCommand::DeleteFolder, Command::DeleteFolder),
        (NwCommand::Edit, Command::Edit),
        (NwCommand::Save, Command::Save),
        (NwCommand::ToggleFavorite, Command::ToggleFavorite),
        (NwCommand::AttachFile, Command::AttachFile),
        (NwCommand::MoveToTrash, Command::MoveToTrash),
        (NwCommand::Restore, Command::Restore),
        (NwCommand::Delete, Command::Delete),
        (NwCommand::CopySendLink, Command::CopySendLink),
        (NwCommand::RemoveSendPassword, Command::RemoveSendPassword),
        (NwCommand::CopyUsername, Command::CopyUsername),
        (NwCommand::CopyPassword, Command::CopyPassword),
        (NwCommand::CopyCode, Command::CopyCode),
        (NwCommand::SaveAttachment, Command::SaveAttachment),
        (NwCommand::RemoveAttachment, Command::RemoveAttachment),
        (NwCommand::SetUpSsh, Command::SetUpSsh),
        (NwCommand::ChangeSettings, Command::ChangeSettings),
        (NwCommand::Deselect, Command::Deselect),
        (NwCommand::TypeIntoApp, Command::TypeIntoApp),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == command).then_some(named))
}

/// Converts a parameterless `NwScope` integer discriminant into a `Scope`.
pub(crate) fn scope_of(scope: u32) -> Option<Scope> {
    [
        (NwScope::All, Scope::All),
        (NwScope::Favorites, Scope::Favorites),
        (NwScope::Trash, Scope::Trash),
        (NwScope::NoFolder, Scope::NoFolder),
        (NwScope::Sends, Scope::Sends),
    ]
    .into_iter()
    .find_map(|(number, scope_named)| (number as u32 == scope).then_some(scope_named))
}

pub(crate) fn scope_number(scope: &Scope) -> NwScope {
    match scope {
        Scope::All => NwScope::All,
        Scope::Favorites => NwScope::Favorites,
        Scope::Trash => NwScope::Trash,
        Scope::Kind(_) => NwScope::Kind,
        Scope::Folder(_) => NwScope::Folder,
        Scope::NoFolder => NwScope::NoFolder,
        Scope::Sends => NwScope::Sends,
        Scope::Collection(_) => NwScope::Collection,
    }
}

/// Returns the item kind for a `Scope::Kind`, or `NwItemKind::Other` for any other scope.
pub(crate) fn scope_kind(scope: &Scope) -> NwItemKind {
    match scope {
        Scope::Kind(kind) => item_kind(*kind),
        _ => NwItemKind::Other,
    }
}

/// Returns the folder name for a `Scope::Folder`, or `None` for any other scope.
pub(crate) fn folder_of(scope: &Scope) -> Option<CString> {
    match scope {
        Scope::Folder(name) => Some(text(name)),
        _ => None,
    }
}

/// Returns the collection ID for a `Scope::Collection`, or `None` for any other scope.
pub(crate) fn collection_of(scope: &Scope) -> Option<CString> {
    match scope {
        Scope::Collection(id) => Some(text(id)),
        _ => None,
    }
}

/// Converts a `NwSetting` integer discriminant into a `Setting`, returning `None` if invalid.
pub(crate) fn setting_of(setting: u32) -> Option<Setting> {
    [
        (NwSetting::LockTimeout, Setting::LockTimeout),
        (NwSetting::SyncInterval, Setting::SyncInterval),
        (NwSetting::ClearClipboard, Setting::ClearClipboard),
        (NwSetting::WebsiteIcons, Setting::WebsiteIcons),
        (NwSetting::SshAgent, Setting::SshAgent),
        (NwSetting::SshAgentAsk, Setting::SshAgentAsk),
        (NwSetting::GeneratorLength, Setting::GeneratorLength),
        (NwSetting::GeneratorLowercase, Setting::GeneratorLowercase),
        (NwSetting::GeneratorUppercase, Setting::GeneratorUppercase),
        (NwSetting::GeneratorDigits, Setting::GeneratorDigits),
        (NwSetting::GeneratorSymbols, Setting::GeneratorSymbols),
        (
            NwSetting::GeneratorAvoidAmbiguous,
            Setting::GeneratorAvoidAmbiguous,
        ),
        (NwSetting::StatusIcon, Setting::StatusIcon),
        (NwSetting::LockWhenAway, Setting::LockWhenAway),
        (NwSetting::Autotype, Setting::Autotype),
        (NwSetting::Browser, Setting::Browser),
        (NwSetting::BrowserFillsAtOnce, Setting::BrowserFillsAtOnce),
        (NwSetting::UpdateChecks, Setting::UpdateChecks),
        (NwSetting::AutotypeByShortcut, Setting::AutotypeByShortcut),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == setting).then_some(named))
}

/// Converts a `NwItemKind` integer discriminant into a creatable `ItemKind`.
pub(crate) fn kind_of(kind: u32) -> Option<ItemKind> {
    [
        ItemKind::Login,
        ItemKind::SecureNote,
        ItemKind::Card,
        ItemKind::Identity,
        ItemKind::SshKey,
    ]
    .into_iter()
    .find(|named| item_kind(*named) as u32 == kind)
}

const MATCHINGS: [(NwUriMatch, UriMatch); 7] = [
    (NwUriMatch::Default, UriMatch::Default),
    (NwUriMatch::Domain, UriMatch::Domain),
    (NwUriMatch::Host, UriMatch::Host),
    (NwUriMatch::StartsWith, UriMatch::StartsWith),
    (NwUriMatch::Exact, UriMatch::Exact),
    (NwUriMatch::RegularExpression, UriMatch::RegularExpression),
    (NwUriMatch::Never, UriMatch::Never),
];

/// Converts a `NwUriMatch` integer discriminant into a `UriMatch`, returning `None` if invalid.
pub(crate) fn matching_of(matching: u32) -> Option<UriMatch> {
    MATCHINGS
        .into_iter()
        .find_map(|(number, named)| (number as u32 == matching).then_some(named))
}

pub(crate) fn matching_number(matching: UriMatch) -> NwUriMatch {
    MATCHINGS
        .into_iter()
        .find_map(|(number, named)| (named == matching).then_some(number))
        .unwrap_or(NwUriMatch::Default)
}

/// Converts an optional Unix timestamp or byte count to `i64`, using `-1` for `None`.
pub(crate) fn moment(value: Option<u64>) -> i64 {
    value
        .and_then(|value| i64::try_from(value).ok())
        .unwrap_or(-1)
}

/// Converts a `NwFieldRole` integer discriminant into a repeatable `FieldRole`.
pub(crate) fn addable_role(role: u32) -> Option<FieldRole> {
    [
        (NwFieldRole::Uri, FieldRole::Uri),
        (NwFieldRole::Custom, FieldRole::Custom),
        (NwFieldRole::CustomBoolean, FieldRole::CustomBoolean),
        (NwFieldRole::CustomLinked, FieldRole::CustomLinked),
    ]
    .into_iter()
    .find_map(|(number, role_named)| (number as u32 == role).then_some(role_named))
}

/// Borrows a C byte buffer as a slice. Returns `None` for a null pointer; a non-null pointer
/// with `length == 0` returns `Some(&[])`.
///
/// # Safety
///
/// `bytes` must be null or point to `length` readable bytes valid for `'a`.
pub(crate) unsafe fn bytes_from<'a>(bytes: *const u8, length: usize) -> Option<&'a [u8]> {
    if bytes.is_null() {
        return None;
    }
    // SAFETY: the caller promises `bytes` points to `length` readable bytes.
    Some(unsafe { std::slice::from_raw_parts(bytes, length) })
}

/// Borrows a NUL-terminated C string as `&str`. Returns `None` for null or invalid UTF-8.
///
/// # Safety
///
/// `pointer` must be null or point to a NUL-terminated string valid for `'a`.
pub(crate) unsafe fn str_from<'a>(pointer: *const c_char) -> Option<&'a str> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller promises a NUL-terminated string.
    unsafe { CStr::from_ptr(pointer) }.to_str().ok()
}

/// Converts a Rust string into a `CString`, stripping any interior NUL bytes.
pub(crate) fn text(text: &str) -> CString {
    CString::new(text.replace('\0', "")).unwrap_or_default()
}

/// C string holding secret text that is zeroed on drop (or when freed via `nw_string_free`).
///
/// Zeroing prevents freed secrets from lingering in heap memory, swap files, or crash dumps.
/// This covers only the FFI buffer; if a shell copies the string into its own type, the shell
/// is responsible for clearing that copy.
pub(crate) struct SecretText(CString);

impl SecretText {
    /// Copies `secret` into a single-allocation `CString` and zeroes the original `String`.
    pub(crate) fn from(mut secret: String) -> Self {
        let mut bytes = Vec::with_capacity(secret.len() + 1);
        // Strip interior NUL bytes since C strings cannot represent them.
        bytes.extend(secret.bytes().filter(|byte| *byte != 0));
        secret.zeroize();
        Self(CString::new(bytes).unwrap_or_default())
    }

    pub(crate) fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr()
    }

    /// Transfers ownership to C; the caller must free the pointer with `nw_string_free`.
    pub(crate) fn into_raw(mut self) -> *mut c_char {
        std::mem::take(&mut self.0).into_raw()
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.zeroize();
    }
}

pub(crate) fn optional(text: &Option<CString>) -> *const c_char {
    text.as_ref().map_or(ptr::null(), |text| text.as_ptr())
}

pub(crate) fn problem_code(code: ErrorCode) -> NwProblem {
    match code {
        ErrorCode::NotLoggedIn => NwProblem::NotLoggedIn,
        ErrorCode::Locked => NwProblem::Locked,
        ErrorCode::InvalidCredentials => NwProblem::InvalidCredentials,
        ErrorCode::WrongPassword => NwProblem::WrongPassword,
        ErrorCode::TwoFactorRequired => NwProblem::TwoFactorRequired,
        ErrorCode::DeviceVerificationRequired => NwProblem::DeviceVerificationRequired,
        ErrorCode::InvalidCode => NwProblem::InvalidCode,
        ErrorCode::SessionExpired => NwProblem::SessionExpired,
        ErrorCode::PasswordRequired => NwProblem::PasswordRequired,
        ErrorCode::NotFound => NwProblem::NotFound,
        ErrorCode::Ambiguous => NwProblem::Ambiguous,
        ErrorCode::NoSuchField => NwProblem::NoSuchField,
        ErrorCode::Network => NwProblem::Network,
        ErrorCode::Server => NwProblem::Server,
        ErrorCode::Unsupported => NwProblem::Unsupported,
        ErrorCode::InvalidInput => NwProblem::InvalidInput,
        ErrorCode::Internal => NwProblem::Internal,
    }
}

/// Converts an item or Send kind into `NwItemKind`.
pub(crate) fn kind_number(kind: ItemKind, send: Option<SendKind>) -> NwItemKind {
    match send {
        None => item_kind(kind),
        Some(SendKind::Text) => NwItemKind::TextSend,
        Some(SendKind::File) => NwItemKind::FileSend,
        Some(SendKind::Other) => NwItemKind::OtherSend,
    }
}

pub(crate) fn item_kind(kind: ItemKind) -> NwItemKind {
    match kind {
        ItemKind::Login => NwItemKind::Login,
        ItemKind::SecureNote => NwItemKind::SecureNote,
        ItemKind::Card => NwItemKind::Card,
        ItemKind::Identity => NwItemKind::Identity,
        ItemKind::SshKey => NwItemKind::SshKey,
        ItemKind::Other => NwItemKind::Other,
    }
}

pub(crate) fn field_group(group: FieldGroup) -> NwFieldGroup {
    match group {
        FieldGroup::Main => NwFieldGroup::Main,
        FieldGroup::Websites => NwFieldGroup::Websites,
        FieldGroup::Identification => NwFieldGroup::Identification,
        FieldGroup::Contact => NwFieldGroup::Contact,
        FieldGroup::Address => NwFieldGroup::Address,
        FieldGroup::Custom => NwFieldGroup::Custom,
        FieldGroup::Notes => NwFieldGroup::Notes,
        FieldGroup::Sharing => NwFieldGroup::Sharing,
    }
}

pub(crate) fn field_role(role: FieldRole) -> NwFieldRole {
    match role {
        FieldRole::Username => NwFieldRole::Username,
        FieldRole::Password => NwFieldRole::Password,
        FieldRole::Totp => NwFieldRole::Totp,
        FieldRole::Uri => NwFieldRole::Uri,
        FieldRole::Notes => NwFieldRole::Notes,
        FieldRole::CardholderName => NwFieldRole::CardholderName,
        FieldRole::CardBrand => NwFieldRole::CardBrand,
        FieldRole::CardNumber => NwFieldRole::CardNumber,
        FieldRole::CardExpiryMonth => NwFieldRole::CardExpiryMonth,
        FieldRole::CardExpiryYear => NwFieldRole::CardExpiryYear,
        FieldRole::CardSecurityCode => NwFieldRole::CardSecurityCode,
        FieldRole::IdentityTitle => NwFieldRole::IdentityTitle,
        FieldRole::IdentityFirstName => NwFieldRole::IdentityFirstName,
        FieldRole::IdentityMiddleName => NwFieldRole::IdentityMiddleName,
        FieldRole::IdentityLastName => NwFieldRole::IdentityLastName,
        FieldRole::IdentityUsername => NwFieldRole::IdentityUsername,
        FieldRole::IdentityCompany => NwFieldRole::IdentityCompany,
        FieldRole::IdentitySsn => NwFieldRole::IdentitySsn,
        FieldRole::IdentityPassportNumber => NwFieldRole::IdentityPassportNumber,
        FieldRole::IdentityLicenseNumber => NwFieldRole::IdentityLicenseNumber,
        FieldRole::IdentityEmail => NwFieldRole::IdentityEmail,
        FieldRole::IdentityPhone => NwFieldRole::IdentityPhone,
        FieldRole::IdentityAddress1 => NwFieldRole::IdentityAddress1,
        FieldRole::IdentityAddress2 => NwFieldRole::IdentityAddress2,
        FieldRole::IdentityAddress3 => NwFieldRole::IdentityAddress3,
        FieldRole::IdentityCity => NwFieldRole::IdentityCity,
        FieldRole::IdentityState => NwFieldRole::IdentityState,
        FieldRole::IdentityPostalCode => NwFieldRole::IdentityPostalCode,
        FieldRole::IdentityCountry => NwFieldRole::IdentityCountry,
        FieldRole::SshPublicKey => NwFieldRole::SshPublicKey,
        FieldRole::SshFingerprint => NwFieldRole::SshFingerprint,
        FieldRole::SshPrivateKey => NwFieldRole::SshPrivateKey,
        FieldRole::Custom => NwFieldRole::Custom,
        FieldRole::CustomBoolean => NwFieldRole::CustomBoolean,
        FieldRole::SendText => NwFieldRole::SendText,
        FieldRole::SendFile => NwFieldRole::SendFile,
        FieldRole::SendLink => NwFieldRole::SendLink,
        FieldRole::SendDeletion => NwFieldRole::SendDeletion,
        FieldRole::SendExpiration => NwFieldRole::SendExpiration,
        FieldRole::SendAccessCount => NwFieldRole::SendAccessCount,
        FieldRole::SendMaxAccessCount => NwFieldRole::SendMaxAccessCount,
        FieldRole::SendPassword => NwFieldRole::SendPassword,
        FieldRole::SendHideEmail => NwFieldRole::SendHideEmail,
        FieldRole::SendDisabled => NwFieldRole::SendDisabled,
        FieldRole::CustomLinked => NwFieldRole::CustomLinked,
        FieldRole::Passkey => NwFieldRole::Passkey,
    }
}
