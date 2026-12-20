#include "pch.h"
#include "Words.h"

#include "AutoType.h"

#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")

#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>
#include <winrt/Windows.Globalization.DateTimeFormatting.h>
#include <winrt/Windows.Globalization.h>
#include <cwctype>
#include <winrt/Microsoft.UI.Xaml.Documents.h>

namespace nw
{
    winrt::hstring Word(std::wstring_view name)
    {
        static winrt::Microsoft::Windows::ApplicationModel::Resources::ResourceLoader words;
        return words.GetString(name);
    }

    winrt::hstring Word(std::wstring_view name, std::wstring_view inserted)
    {
        std::wstring text{ Word(name) };
        if (auto at = text.find(L"{0}"); at != std::wstring::npos)
        {
            text.replace(at, 3, inserted);
        }
        return winrt::hstring{ text };
    }

    winrt::hstring Word(std::wstring_view name, std::initializer_list<std::wstring_view> inserted)
    {
        std::wstring text{ Word(name) };
        size_t place = 0;
        for (auto const& piece : inserted)
        {
            auto mark = L"{" + std::to_wstring(place++) + L"}";
            if (auto at = text.find(mark); at != std::wstring::npos)
            {
                text.replace(at, mark.size(), piece);
            }
        }
        return winrt::hstring{ text };
    }

    namespace
    {
        // Converts a nullable UTF-8 snapshot string to a wide string.
        std::wstring Text(char const* text)
        {
            return text ? std::wstring{ winrt::to_hstring(text) } : std::wstring{};
        }
    }

    winrt::hstring SshPurpose(NwSnapshot const* snapshot)
    {
        // Identify the requesting process and, when informative, its parent process.
        auto process = Text(nw_snapshot_ssh_request_process(snapshot));
        auto parent = Text(nw_snapshot_ssh_request_parent(snapshot));
        std::wstring asker{ process.empty() ? Word(L"SshAskerUnknown")
                            : parent.empty() ? Word(L"SshAskerProgram", process)
                                             : Word(L"SshAskerStarted", { process, parent }) };
        // Describe the requested operation, including any detail provided by the core.
        auto detail = Text(nw_snapshot_ssh_request_use_detail(snapshot));
        switch (nw_snapshot_ssh_request_use(snapshot))
        {
        case NW_SSH_USE_LOGIN:
            return detail.empty() ? Word(L"SshPurposeLogin", asker) : Word(L"SshPurposeLoginAs", { asker, detail });
        case NW_SSH_USE_GIT:
            return Word(L"SshPurposeGit", asker);
        case NW_SSH_USE_SIGNATURE:
            return detail.empty() ? Word(L"SshPurposeUnknown", asker) : Word(L"SshPurposeSignatureOf", { asker, detail });
        case NW_SSH_USE_UNKNOWN:
            break;
        }
        return Word(L"SshPurposeUnknown", asker);
    }

    winrt::hstring SshWaiting(NwSnapshot const* snapshot)
    {
        std::wstring purpose{ SshPurpose(snapshot) };
        auto key = Text(nw_snapshot_ssh_request_key_name(snapshot));
        // The core decides whether unlocking grants the request immediately or prompts first.
        if (!nw_snapshot_ssh_request_asks_after_unlock(snapshot))
        {
            return Word(L"SshWaitingLet", { purpose, key });
        }
        std::wstring note{ Word(L"SshWaitingAsk", { purpose, key }) };
        if (nw_snapshot_ssh_request_forwarded(snapshot))
        {
            note += L" " + std::wstring{ Word(L"SshForwarded") };
        }
        return winrt::hstring{ note };
    }

    winrt::hstring Summary(NwProblem problem)
    {
        switch (problem)
        {
        case NW_PROBLEM_NONE: return {};
        case NW_PROBLEM_NOT_LOGGED_IN: return Word(L"ProblemNotLoggedIn");
        case NW_PROBLEM_LOCKED: return Word(L"ProblemLocked");
        case NW_PROBLEM_INVALID_CREDENTIALS: return Word(L"ProblemInvalidCredentials");
        case NW_PROBLEM_WRONG_PASSWORD: return Word(L"ProblemWrongPassword");
        case NW_PROBLEM_TWO_FACTOR_REQUIRED: return Word(L"ProblemTwoFactorRequired");
        case NW_PROBLEM_DEVICE_VERIFICATION_REQUIRED: return Word(L"ProblemDeviceVerificationRequired");
        case NW_PROBLEM_SESSION_EXPIRED: return Word(L"ProblemSessionExpired");
        case NW_PROBLEM_NOT_FOUND: return Word(L"ProblemNotFound");
        case NW_PROBLEM_AMBIGUOUS: return Word(L"ProblemAmbiguous");
        case NW_PROBLEM_NO_SUCH_FIELD: return Word(L"ProblemNoSuchField");
        case NW_PROBLEM_NETWORK: return Word(L"ProblemNetwork");
        case NW_PROBLEM_SERVER: return Word(L"ProblemServer");
        case NW_PROBLEM_UNSUPPORTED: return Word(L"ProblemUnsupported");
        case NW_PROBLEM_INVALID_INPUT: return Word(L"ProblemInvalidInput");
        case NW_PROBLEM_INVALID_CODE: return Word(L"ProblemInvalidCode");
        case NW_PROBLEM_PASSWORD_REQUIRED: return Word(L"ProblemPasswordRequired");
        case NW_PROBLEM_INTERNAL: break;
        }
        return Word(L"ProblemInternal");
    }

    winrt::hstring Name(NwTwoFactorProvider provider)
    {
        switch (provider)
        {
        case NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR: return Word(L"MethodAuthenticator");
        case NW_TWO_FACTOR_PROVIDER_EMAIL: return Word(L"MethodEmail");
        case NW_TWO_FACTOR_PROVIDER_DUO:
        case NW_TWO_FACTOR_PROVIDER_ORGANIZATION_DUO: return Word(L"MethodDuo");
        case NW_TWO_FACTOR_PROVIDER_YUBIKEY: return Word(L"MethodYubiKey");
        case NW_TWO_FACTOR_PROVIDER_WEB_AUTHN: return Word(L"MethodWebAuthn");
        case NW_TWO_FACTOR_PROVIDER_OTHER: break;
        }
        return Word(L"MethodOther");
    }

    winrt::hstring Instructions(NwTwoFactorProvider provider)
    {
        switch (provider)
        {
        case NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR: return Word(L"InstructionsAuthenticator");
        case NW_TWO_FACTOR_PROVIDER_EMAIL: return Word(L"InstructionsEmail");
        case NW_TWO_FACTOR_PROVIDER_YUBIKEY: return Word(L"InstructionsYubiKey");
        default: break;
        }
        return Word(L"InstructionsUnsupported");
    }

    winrt::hstring Name(NwItemKind kind)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return Word(L"KindLogin");
        case NW_ITEM_KIND_SECURE_NOTE: return Word(L"KindSecureNote");
        case NW_ITEM_KIND_CARD: return Word(L"KindCard");
        case NW_ITEM_KIND_IDENTITY: return Word(L"KindIdentity");
        case NW_ITEM_KIND_SSH_KEY: return Word(L"KindSshKey");
        case NW_ITEM_KIND_TEXT_SEND: return Word(L"KindTextSend");
        case NW_ITEM_KIND_FILE_SEND: return Word(L"KindFileSend");
        case NW_ITEM_KIND_OTHER_SEND: return Word(L"KindSend");
        case NW_ITEM_KIND_OTHER: break;
        }
        return Word(L"KindOther");
    }

    winrt::hstring Plural(NwItemKind kind)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return Word(L"KindLogins");
        case NW_ITEM_KIND_SECURE_NOTE: return Word(L"KindSecureNotes");
        case NW_ITEM_KIND_CARD: return Word(L"KindCards");
        case NW_ITEM_KIND_IDENTITY: return Word(L"KindIdentities");
        case NW_ITEM_KIND_SSH_KEY: return Word(L"KindSshKeys");
        case NW_ITEM_KIND_TEXT_SEND:
        case NW_ITEM_KIND_FILE_SEND:
        case NW_ITEM_KIND_OTHER_SEND: return Word(L"PlaceSends");
        case NW_ITEM_KIND_OTHER: break;
        }
        return Word(L"KindOthers");
    }

    // Uses Segoe Fluent Icons glyphs matching Windows 11 system icons.
    winrt::Microsoft::UI::Xaml::Media::Brush Tile(NwItemKind kind)
    {
        // System palette colors with a subtle top-to-bottom Fluent gradient, dark enough for
        // crisp white glyphs in both light and dark themes.
        auto shade = [](uint8_t channel, int delta) -> uint8_t
        {
            auto shifted = static_cast<int>(channel) + delta;
            return static_cast<uint8_t>(shifted < 0 ? 0 : shifted > 255 ? 255 : shifted);
        };
        auto colour = [&shade](uint8_t red, uint8_t green, uint8_t blue)
        {
            winrt::Microsoft::UI::Xaml::Media::LinearGradientBrush brush;
            brush.StartPoint(winrt::Windows::Foundation::Point{ 0, 0 });
            brush.EndPoint(winrt::Windows::Foundation::Point{ 0, 1 });
            winrt::Microsoft::UI::Xaml::Media::GradientStop top;
            top.Color(winrt::Windows::UI::Color{ 255, shade(red, 18), shade(green, 18), shade(blue, 18) });
            top.Offset(0.0);
            winrt::Microsoft::UI::Xaml::Media::GradientStop bottom;
            bottom.Color(winrt::Windows::UI::Color{ 255, shade(red, -14), shade(green, -14), shade(blue, -14) });
            bottom.Offset(1.0);
            brush.GradientStops().Append(top);
            brush.GradientStops().Append(bottom);
            return brush;
        };
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return colour(0x0F, 0x6C, 0xBD);
        case NW_ITEM_KIND_SECURE_NOTE: return colour(0xCA, 0x50, 0x10);
        case NW_ITEM_KIND_CARD: return colour(0x10, 0x7C, 0x10);
        case NW_ITEM_KIND_IDENTITY: return colour(0x87, 0x64, 0xB8);
        case NW_ITEM_KIND_SSH_KEY: return colour(0x03, 0x83, 0x87);
        case NW_ITEM_KIND_TEXT_SEND:
        case NW_ITEM_KIND_FILE_SEND:
        case NW_ITEM_KIND_OTHER_SEND: return colour(0xC2, 0x39, 0xB3);
        case NW_ITEM_KIND_OTHER: break;
        }
        return colour(0x69, 0x79, 0x7E);
    }

    winrt::hstring Glyph(NwItemKind kind)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return L"\uE8D7";
        case NW_ITEM_KIND_SECURE_NOTE: return L"\uE70B";
        case NW_ITEM_KIND_CARD: return L"\uE8C7";
        case NW_ITEM_KIND_IDENTITY: return L"\uE77B";
        case NW_ITEM_KIND_SSH_KEY: return L"\uE756";
        case NW_ITEM_KIND_TEXT_SEND:
        case NW_ITEM_KIND_FILE_SEND:
        case NW_ITEM_KIND_OTHER_SEND: return L"\uE724";
        case NW_ITEM_KIND_OTHER: break;
        }
        return L"\uE7C3";
    }

    winrt::hstring Name(NwScope scope, NwItemKind kind)
    {
        switch (scope)
        {
        case NW_SCOPE_ALL: return Word(L"PlaceAll");
        case NW_SCOPE_FAVORITES: return Word(L"PlaceFavorites");
        case NW_SCOPE_TRASH: return Word(L"PlaceTrash");
        case NW_SCOPE_KIND: return Plural(kind);
        case NW_SCOPE_NO_FOLDER: return Word(L"PlaceNoFolder");
        case NW_SCOPE_SENDS: return Word(L"PlaceSends");
        case NW_SCOPE_FOLDER:
        case NW_SCOPE_COLLECTION: break;
        }
        return {};
    }

    winrt::hstring Glyph(NwScope scope, NwItemKind kind)
    {
        switch (scope)
        {
        case NW_SCOPE_ALL: return L"\uE8A9";
        case NW_SCOPE_FAVORITES: return L"\uE734";
        case NW_SCOPE_TRASH: return L"\uE74D";
        case NW_SCOPE_KIND: return Glyph(kind);
        case NW_SCOPE_FOLDER:
        case NW_SCOPE_NO_FOLDER: return L"\uE8B7";
        case NW_SCOPE_COLLECTION: return L"\uE8F1";
        case NW_SCOPE_SENDS: return L"\uE724";
        }
        return L"\uE8B7";
    }

    winrt::hstring EmptyWord(NwScope scope, NwItemKind kind)
    {
        switch (scope)
        {
        case NW_SCOPE_ALL: return Word(L"EmptyAll");
        case NW_SCOPE_FAVORITES: return Word(L"EmptyFavorites");
        case NW_SCOPE_TRASH: return Word(L"EmptyTrash");
        case NW_SCOPE_KIND: return Word(L"EmptyKind", Plural(kind));
        case NW_SCOPE_SENDS: return Word(L"EmptySends");
        case NW_SCOPE_FOLDER:
        case NW_SCOPE_NO_FOLDER:
        case NW_SCOPE_COLLECTION: break;
        }
        return Word(L"EmptyHere");
    }

    winrt::hstring Heading(NwPlaceSection section)
    {
        switch (section)
        {
        case NW_PLACE_SECTION_KINDS: return Word(L"SectionKinds");
        case NW_PLACE_SECTION_FOLDERS: return Word(L"SectionFolders");
        case NW_PLACE_SECTION_COLLECTIONS: return Word(L"SectionCollections");
        case NW_PLACE_SECTION_EVERYTHING:
        case NW_PLACE_SECTION_APART: break;
        }
        return {};
    }

    winrt::hstring Label(NwFieldRole role)
    {
        switch (role)
        {
        case NW_FIELD_ROLE_USERNAME: return Word(L"FieldUsername");
        case NW_FIELD_ROLE_PASSWORD: return Word(L"FieldPassword");
        case NW_FIELD_ROLE_TOTP: return Word(L"FieldTotp");
        case NW_FIELD_ROLE_URI: return Word(L"FieldUri");
        case NW_FIELD_ROLE_NOTES: return Word(L"FieldNotes");
        case NW_FIELD_ROLE_CARDHOLDER_NAME: return Word(L"FieldCardholderName");
        case NW_FIELD_ROLE_CARD_BRAND: return Word(L"FieldCardBrand");
        case NW_FIELD_ROLE_CARD_NUMBER: return Word(L"FieldCardNumber");
        case NW_FIELD_ROLE_CARD_EXPIRY_MONTH: return Word(L"FieldCardExpiryMonth");
        case NW_FIELD_ROLE_CARD_EXPIRY_YEAR: return Word(L"FieldCardExpiryYear");
        case NW_FIELD_ROLE_CARD_SECURITY_CODE: return Word(L"FieldCardSecurityCode");
        case NW_FIELD_ROLE_IDENTITY_TITLE: return Word(L"FieldIdentityTitle");
        case NW_FIELD_ROLE_IDENTITY_FIRST_NAME: return Word(L"FieldIdentityFirstName");
        case NW_FIELD_ROLE_IDENTITY_MIDDLE_NAME: return Word(L"FieldIdentityMiddleName");
        case NW_FIELD_ROLE_IDENTITY_LAST_NAME: return Word(L"FieldIdentityLastName");
        case NW_FIELD_ROLE_IDENTITY_USERNAME: return Word(L"FieldUsername");
        case NW_FIELD_ROLE_IDENTITY_COMPANY: return Word(L"FieldIdentityCompany");
        case NW_FIELD_ROLE_IDENTITY_SSN: return Word(L"FieldIdentitySsn");
        case NW_FIELD_ROLE_IDENTITY_PASSPORT_NUMBER: return Word(L"FieldIdentityPassportNumber");
        case NW_FIELD_ROLE_IDENTITY_LICENSE_NUMBER: return Word(L"FieldIdentityLicenseNumber");
        case NW_FIELD_ROLE_IDENTITY_EMAIL: return Word(L"FieldIdentityEmail");
        case NW_FIELD_ROLE_IDENTITY_PHONE: return Word(L"FieldIdentityPhone");
        case NW_FIELD_ROLE_IDENTITY_ADDRESS1: return Word(L"FieldIdentityAddress1");
        case NW_FIELD_ROLE_IDENTITY_ADDRESS2: return Word(L"FieldIdentityAddress2");
        case NW_FIELD_ROLE_IDENTITY_ADDRESS3: return Word(L"FieldIdentityAddress3");
        case NW_FIELD_ROLE_IDENTITY_CITY: return Word(L"FieldIdentityCity");
        case NW_FIELD_ROLE_IDENTITY_STATE: return Word(L"FieldIdentityState");
        case NW_FIELD_ROLE_IDENTITY_POSTAL_CODE: return Word(L"FieldIdentityPostalCode");
        case NW_FIELD_ROLE_IDENTITY_COUNTRY: return Word(L"FieldIdentityCountry");
        case NW_FIELD_ROLE_SSH_PUBLIC_KEY: return Word(L"FieldSshPublicKey");
        case NW_FIELD_ROLE_SSH_FINGERPRINT: return Word(L"FieldSshFingerprint");
        case NW_FIELD_ROLE_SSH_PRIVATE_KEY: return Word(L"FieldSshPrivateKey");
        case NW_FIELD_ROLE_SEND_TEXT: return Word(L"FieldSendText");
        case NW_FIELD_ROLE_SEND_FILE: return Word(L"FieldSendFile");
        case NW_FIELD_ROLE_SEND_LINK: return Word(L"FieldSendLink");
        case NW_FIELD_ROLE_SEND_DELETION: return Word(L"FieldSendDeletion");
        case NW_FIELD_ROLE_SEND_EXPIRATION: return Word(L"FieldSendExpiration");
        case NW_FIELD_ROLE_SEND_ACCESS_COUNT: return Word(L"FieldSendAccessCount");
        case NW_FIELD_ROLE_SEND_MAX_ACCESS_COUNT: return Word(L"FieldSendMaxAccessCount");
        case NW_FIELD_ROLE_SEND_PASSWORD: return Word(L"FieldPassword");
        case NW_FIELD_ROLE_SEND_HIDE_EMAIL: return Word(L"FieldSendHideEmail");
        case NW_FIELD_ROLE_SEND_DISABLED: return Word(L"FieldSendDisabled");
        case NW_FIELD_ROLE_PASSKEY: return Word(L"FieldPasskey");
        case NW_FIELD_ROLE_CUSTOM:
        case NW_FIELD_ROLE_CUSTOM_BOOLEAN:
        case NW_FIELD_ROLE_CUSTOM_LINKED: break;
        }
        return Word(L"FieldCustom");
    }

    winrt::hstring Title(NwFieldGroup group)
    {
        switch (group)
        {
        case NW_FIELD_GROUP_WEBSITES: return Word(L"GroupWebsites");
        case NW_FIELD_GROUP_IDENTIFICATION: return Word(L"GroupIdentification");
        case NW_FIELD_GROUP_CONTACT: return Word(L"GroupContact");
        case NW_FIELD_GROUP_ADDRESS: return Word(L"GroupAddress");
        case NW_FIELD_GROUP_CUSTOM: return Word(L"GroupCustom");
        case NW_FIELD_GROUP_NOTES: return Word(L"GroupNotes");
        case NW_FIELD_GROUP_SHARING: return Word(L"GroupSharing");
        case NW_FIELD_GROUP_MAIN: break;
        }
        return {};
    }

    winrt::hstring Shown(std::wstring_view value, NwValueKind kind)
    {
        switch (kind)
        {
        case NW_VALUE_KIND_YES_OR_NO:
            return Word(value == L"true" ? L"ValueYes" : L"ValueNo");
        case NW_VALUE_KIND_STANDS_FOR:
        {
            // References one of the item's built-in fields by its numeric ID.
            uint32_t number = 0;
            for (auto digit : value)
            {
                if (digit < L'0' || digit > L'9')
                {
                    return Word(L"ValueStandsForAnother");
                }
                number = number * 10 + static_cast<uint32_t>(digit - L'0');
            }
            auto role = nw_linked_field_role(number);
            return role == NW_FIELD_ROLE_CUSTOM ? Word(L"ValueStandsForAnother") : Word(L"ValueStandsFor", Label(role));
        }
        case NW_VALUE_KIND_MOMENT:
        {
            // Unix timestamp in seconds, formatted in the user's locale.
            wchar_t* end = nullptr;
            std::wstring text{ value };
            auto seconds = std::wcstoll(text.c_str(), &end, 10);
            if (end == text.c_str())
            {
                return winrt::hstring{ value };
            }
            return Moment(seconds);
        }
        case NW_VALUE_KIND_TEXT:
        case NW_VALUE_KIND_COUNT:
        case NW_VALUE_KIND_MONTH: break;
        }
        return winrt::hstring{ value };
    }

    winrt::hstring Name(NwActivity activity)
    {
        switch (activity)
        {
        case NW_ACTIVITY_LOGGING_IN: return Word(L"ActivityLoggingIn");
        case NW_ACTIVITY_UNLOCKING: return Word(L"ActivityUnlocking");
        case NW_ACTIVITY_SYNCING: return Word(L"ActivitySyncing");
        case NW_ACTIVITY_SAVING: return Word(L"ActivitySaving");
        case NW_ACTIVITY_DOWNLOADING: return Word(L"ActivityDownloading");
        case NW_ACTIVITY_VERIFYING: return Word(L"ActivityVerifying");
        case NW_ACTIVITY_IDLE: break;
        }
        return {};
    }

    winrt::hstring Moment(int64_t seconds)
    {
        auto moment = winrt::clock::from_time_t(static_cast<time_t>(seconds));
        winrt::Windows::Globalization::DateTimeFormatting::DateTimeFormatter format{ L"shortdate shorttime" };
        return format.Format(moment);
    }

    winrt::hstring Size(int64_t bytes)
    {
        wchar_t written[32]{};
        return StrFormatByteSizeW(bytes, written, ARRAYSIZE(written)) ? winrt::hstring{ written } : winrt::hstring{};
    }

    Question Asked(NwConfirm what, std::wstring_view subject)
    {
        switch (what)
        {
        case NW_CONFIRM_LOG_OUT:
            // Email addresses can be long, so display the account in the dialog body rather than the title.
            return { Word(L"LogOutTitle"), subject.empty() ? Word(L"LogOutBody") : Word(L"LogOutBodyFor", subject),
                     Word(L"LogOutConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DELETE_ITEM:
            return { Word(L"DeleteItemTitle"), Word(L"DeleteItemBody", subject), Word(L"DeleteConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DELETE_SEND:
            return { Word(L"DeleteSendTitle"), Word(L"DeleteSendBody", subject), Word(L"DeleteConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_REMOVE_ATTACHMENT:
            return { Word(L"RemoveFileTitle"), Word(L"RemoveFileBody", subject), Word(L"RemoveFileConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DELETE_FOLDER:
            return { Word(L"DeleteFolderTitle"), Word(L"DeleteFolderBody", subject), Word(L"DeleteConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DISCARD_EDITS:
            return { Word(L"DiscardTitle"), Word(L"DiscardBody"), Word(L"DiscardConfirm"), Word(L"DiscardKeep") };
        case NW_CONFIRM_NONE:
            break;
        }
        return {};
    }

    winrt::Microsoft::UI::Xaml::Style Styled(wchar_t const* name)
    {
        using namespace winrt::Microsoft::UI::Xaml;
        return Application::Current().Resources().Lookup(winrt::box_value(name)).as<Style>();
    }

    winrt::hstring EditorTitle(NwItemKind kind, bool isNew)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return Word(isNew ? L"EditorNewLogin" : L"EditorEditLogin");
        case NW_ITEM_KIND_SECURE_NOTE: return Word(isNew ? L"EditorNewSecureNote" : L"EditorEditSecureNote");
        case NW_ITEM_KIND_CARD: return Word(isNew ? L"EditorNewCard" : L"EditorEditCard");
        case NW_ITEM_KIND_IDENTITY: return Word(isNew ? L"EditorNewIdentity" : L"EditorEditIdentity");
        case NW_ITEM_KIND_SSH_KEY: return Word(isNew ? L"EditorNewSshKey" : L"EditorEditSshKey");
        case NW_ITEM_KIND_TEXT_SEND: return Word(isNew ? L"EditorNewTextSend" : L"EditorEditTextSend");
        case NW_ITEM_KIND_FILE_SEND: return Word(isNew ? L"EditorNewFileSend" : L"EditorEditFileSend");
        case NW_ITEM_KIND_OTHER_SEND:
        case NW_ITEM_KIND_OTHER: break;
        }
        return Word(isNew ? L"EditorNewOther" : L"EditorEditOther");
    }

    winrt::hstring EditingLabel(NwFieldRole role)
    {
        switch (role)
        {
        case NW_FIELD_ROLE_TOTP: return Word(L"EditingTotp");
        case NW_FIELD_ROLE_CUSTOM:
        case NW_FIELD_ROLE_CUSTOM_LINKED: return Word(L"EditingValue");
        case NW_FIELD_ROLE_CUSTOM_BOOLEAN: return Word(L"EditingChecked");
        case NW_FIELD_ROLE_SEND_DELETION: return Word(L"EditingSendDeletion");
        case NW_FIELD_ROLE_SEND_EXPIRATION: return Word(L"EditingSendExpiration");
        case NW_FIELD_ROLE_SEND_MAX_ACCESS_COUNT: return Word(L"EditingSendMaxAccessCount");
        case NW_FIELD_ROLE_SEND_PASSWORD: return Word(L"EditingSendPassword");
        case NW_FIELD_ROLE_SEND_HIDE_EMAIL: return Word(L"EditingSendHideEmail");
        case NW_FIELD_ROLE_SEND_DISABLED: return Word(L"EditingSendDisabled");
        default: break;
        }
        return Label(role);
    }

    winrt::hstring ChoiceLabel(NwFieldRole role, std::wstring_view choice)
    {
        auto number = [&choice]() -> std::optional<long long>
        {
            std::wstring text{ choice };
            wchar_t* end = nullptr;
            auto value = std::wcstoll(text.c_str(), &end, 10);
            return (!text.empty() && end == text.c_str() + text.size()) ? std::optional<long long>{ value } : std::nullopt;
        }();
        switch (role)
        {
        case NW_FIELD_ROLE_CARD_EXPIRY_MONTH:
            // Format as "01 – January" using the user's locale month names.
            if (number && *number >= 1 && *number <= 12)
            {
                winrt::Windows::Globalization::Calendar calendar;
                calendar.Month(static_cast<int32_t>(*number));
                wchar_t digits[8]{};
                swprintf_s(digits, L"%02lld", *number);
                return winrt::hstring{ std::wstring{ digits } + L" \u2013 " + std::wstring{ calendar.MonthAsSoloString() } };
            }
            break;
        case NW_FIELD_ROLE_CUSTOM_LINKED:
            // Resolve the numeric linked-field ID to its built-in field label.
            if (number)
            {
                auto stood = nw_linked_field_role(static_cast<uint32_t>(*number));
                if (stood != NW_FIELD_ROLE_CUSTOM)
                {
                    return Label(stood);
                }
            }
            break;
        case NW_FIELD_ROLE_SEND_DELETION:
        case NW_FIELD_ROLE_SEND_EXPIRATION:
            // Duration from now in seconds, displayed in hours under a day and in days otherwise.
            if (choice == L"never")
            {
                return Word(L"LifetimeNever");
            }
            if (number && *number > 0)
            {
                auto isHours = *number < 86400;
                auto count = *number / (isHours ? 3600 : 86400);
                if (count == 1)
                {
                    return Word(isHours ? L"LifetimeHour" : L"LifetimeDay");
                }
                return Word(isHours ? L"LifetimeHours" : L"LifetimeDays", std::to_wstring(count));
            }
            break;
        default: break;
        }
        return winrt::hstring{ choice };
    }

    winrt::hstring NoChoiceLabel(NwFieldRole role)
    {
        switch (role)
        {
        case NW_FIELD_ROLE_SEND_DELETION:
        case NW_FIELD_ROLE_SEND_EXPIRATION: return Word(L"ChoiceLeave");
        default: break;
        }
        return Word(L"ChoiceNone");
    }

    winrt::hstring AddLabel(NwFieldRole role)
    {
        switch (role)
        {
        case NW_FIELD_ROLE_URI: return Word(L"AddWebsite");
        case NW_FIELD_ROLE_CUSTOM_BOOLEAN: return Word(L"AddCheckbox");
        case NW_FIELD_ROLE_CUSTOM_LINKED: return Word(L"AddLinkedField");
        default: break;
        }
        return Word(L"AddField");
    }

    winrt::hstring Name(NwUriMatch matching)
    {
        switch (matching)
        {
        case NW_URI_MATCH_DOMAIN: return Word(L"MatchDomain");
        case NW_URI_MATCH_HOST: return Word(L"MatchHost");
        case NW_URI_MATCH_STARTS_WITH: return Word(L"MatchStartsWith");
        case NW_URI_MATCH_EXACT: return Word(L"MatchExact");
        case NW_URI_MATCH_REGULAR_EXPRESSION: return Word(L"MatchRegularExpression");
        case NW_URI_MATCH_NEVER: return Word(L"MatchNever");
        case NW_URI_MATCH_DEFAULT: break;
        }
        return Word(L"MatchDefault");
    }

    winrt::hstring Title(NwSetting setting)
    {
        switch (setting)
        {
        case NW_SETTING_LOCK_TIMEOUT: return Word(L"SettingLockTimeout");
        case NW_SETTING_SYNC_INTERVAL: return Word(L"SettingSyncInterval");
        case NW_SETTING_CLEAR_CLIPBOARD: return Word(L"SettingClearClipboard");
        case NW_SETTING_WEBSITE_ICONS: return Word(L"SettingWebsiteIcons");
        case NW_SETTING_SSH_AGENT: return Word(L"SettingSshAgent");
        case NW_SETTING_SSH_AGENT_ASK: return Word(L"SettingSshAgentAsk");
        case NW_SETTING_GENERATOR_LENGTH: return Word(L"SettingGeneratorLength");
        case NW_SETTING_GENERATOR_LOWERCASE: return Word(L"SettingGeneratorLowercase");
        case NW_SETTING_GENERATOR_UPPERCASE: return Word(L"SettingGeneratorUppercase");
        case NW_SETTING_GENERATOR_DIGITS: return Word(L"SettingGeneratorDigits");
        case NW_SETTING_GENERATOR_SYMBOLS: return Word(L"SettingGeneratorSymbols");
        case NW_SETTING_GENERATOR_AVOID_AMBIGUOUS: return Word(L"SettingGeneratorAvoidAmbiguous");
        case NW_SETTING_STATUS_ICON: return Word(L"SettingStatusIcon");
        case NW_SETTING_LOCK_WHEN_AWAY: return Word(L"SettingLockWhenAway");
        case NW_SETTING_AUTOTYPE: return Word(L"SettingAutotype");
        case NW_SETTING_AUTOTYPE_BY_SHORTCUT: return Word(L"SettingAutotypeByShortcut");
        case NW_SETTING_BROWSER: return Word(L"SettingBrowser");
        case NW_SETTING_BROWSER_FILLS_AT_ONCE: return Word(L"SettingBrowserFillsAtOnce");
        case NW_SETTING_UPDATE_CHECKS: return Word(L"SettingUpdateChecks");
        }
        return {};
    }

    winrt::hstring Description(NwSetting setting)
    {
        switch (setting)
        {
        case NW_SETTING_LOCK_TIMEOUT: return Word(L"SettingLockTimeoutDescription");
        case NW_SETTING_CLEAR_CLIPBOARD: return Word(L"SettingClearClipboardDescription");
        case NW_SETTING_SYNC_INTERVAL: return Word(L"SettingSyncIntervalDescription");
        case NW_SETTING_WEBSITE_ICONS: return Word(L"SettingWebsiteIconsDescription");
        case NW_SETTING_SSH_AGENT: return Word(L"SettingSshAgentDescription");
        case NW_SETTING_SSH_AGENT_ASK: return Word(L"SettingSshAgentAskDescription");
        case NW_SETTING_UPDATE_CHECKS: return Word(L"SettingUpdateChecksDescription");
        case NW_SETTING_AUTOTYPE_BY_SHORTCUT: return Word(L"SettingAutotypeByShortcutDescription");
        default: break;
        }
        return {};
    }

    winrt::hstring Glyph(NwSetting setting)
    {
        switch (setting)
        {
        case NW_SETTING_LOCK_TIMEOUT: return L"\uE72E";
        case NW_SETTING_LOCK_WHEN_AWAY: return L"\uE708";
        case NW_SETTING_CLEAR_CLIPBOARD: return L"\uE77F";
        case NW_SETTING_SYNC_INTERVAL: return L"\uE895";
        case NW_SETTING_WEBSITE_ICONS: return L"\uE91B";
        case NW_SETTING_SSH_AGENT: return L"\uE756";
        case NW_SETTING_SSH_AGENT_ASK: return L"\uEA18";
        case NW_SETTING_STATUS_ICON: return L"\uE7F4";
        case NW_SETTING_AUTOTYPE: return L"\uE765";
        case NW_SETTING_AUTOTYPE_BY_SHORTCUT: return L"\uE92E";
        case NW_SETTING_BROWSER: return L"\uE774";
        case NW_SETTING_BROWSER_FILLS_AT_ONCE: return L"\uE945";
        case NW_SETTING_UPDATE_CHECKS: return L"\uE777";
        default: break;
        }
        return {};
    }

    void ShowSecret(winrt::Microsoft::UI::Xaml::Controls::TextBlock const& block, std::wstring_view secret)
    {
        using namespace winrt::Microsoft::UI::Xaml;
        // Use theme brushes for accent and caution colors so digits and symbols stand out
        // in light, dark, and high-contrast themes; fall back to default text if unavailable.
        auto brush = [](wchar_t const* name)
        {
            auto found = Application::Current().Resources().TryLookup(winrt::box_value(name));
            return found ? found.try_as<Media::Brush>() : Media::Brush{ nullptr };
        };
        auto digits = brush(L"AccentTextFillColorPrimaryBrush");
        auto signs = brush(L"SystemFillColorCautionBrush");
        enum class Kind { Letter, Digit, Sign };
        auto kindOf = [](wchar_t one)
        {
            if (iswdigit(one))
            {
                return Kind::Digit;
            }
            return iswalpha(one) || iswspace(one) ? Kind::Letter : Kind::Sign;
        };
        block.Inlines().Clear();
        size_t from = 0;
        while (from < secret.size())
        {
            auto kind = kindOf(secret[from]);
            auto to = from + 1;
            while (to < secret.size() && kindOf(secret[to]) == kind)
            {
                ++to;
            }
            Documents::Run run;
            run.Text(winrt::hstring{ secret.substr(from, to - from) });
            if (auto colour = kind == Kind::Digit ? digits : kind == Kind::Sign ? signs : Media::Brush{ nullptr })
            {
                run.Foreground(colour);
            }
            block.Inlines().Append(run);
            from = to;
        }
    }

    winrt::hstring Value(NwSetting setting, uint64_t value)
    {
        // Format the setting value according to the kind reported by the core.
        switch (nw_setting_kind(setting))
        {
        case NW_SETTING_KIND_YES_OR_NO:
            return Word(value != 0 ? L"ValueYes" : L"ValueNo");
        case NW_SETTING_KIND_COUNT:
            return Word(L"SettingCharacters", std::to_wstring(value));
        case NW_SETTING_KIND_SSH_ASK:
            switch (value)
            {
            case NW_SSH_ASK_ALWAYS: return Word(L"SshAskAlways");
            case NW_SSH_ASK_UNTIL_LOCKED: return Word(L"SshAskUntilLocked");
            default: return Word(L"SshAskNever");
            }
        case NW_SETTING_KIND_DURATION:
            break;
        }
        // Format durations in the largest whole unit. Zero means "Never", except for
        // sync interval where it means "Manual only".
        if (value == 0)
        {
            return Word(setting == NW_SETTING_SYNC_INTERVAL ? L"DurationOnlyWhenAsked" : L"DurationNever");
        }
        struct Unit
        {
            uint64_t seconds;
            wchar_t const* one;
            wchar_t const* several;
        };
        for (auto const& unit : { Unit{ 86400, L"DurationDay", L"DurationDays" }, Unit{ 3600, L"DurationHour", L"DurationHours" },
                                  Unit{ 60, L"DurationMinute", L"DurationMinutes" } })
        {
            if (value % unit.seconds == 0)
            {
                auto count = value / unit.seconds;
                return count == 1 ? Word(unit.one) : Word(unit.several, std::to_wstring(count));
            }
        }
        return value == 1 ? Word(L"DurationSecond") : Word(L"DurationSeconds", std::to_wstring(value));
    }

    std::wstring_view Tag(NwItemKind kind)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return L"Login";
        case NW_ITEM_KIND_SECURE_NOTE: return L"SecureNote";
        case NW_ITEM_KIND_CARD: return L"Card";
        case NW_ITEM_KIND_IDENTITY: return L"Identity";
        case NW_ITEM_KIND_SSH_KEY: return L"SshKey";
        case NW_ITEM_KIND_TEXT_SEND: return L"TextSend";
        case NW_ITEM_KIND_FILE_SEND: return L"FileSend";
        case NW_ITEM_KIND_OTHER_SEND:
        case NW_ITEM_KIND_OTHER: break;
        }
        return L"Other";
    }

    std::wstring_view Tag(NwFieldRole role)
    {
        switch (role)
        {
        case NW_FIELD_ROLE_URI: return L"Website";
        case NW_FIELD_ROLE_CUSTOM_BOOLEAN: return L"Checkbox";
        case NW_FIELD_ROLE_CUSTOM_LINKED: return L"LinkedField";
        default: break;
        }
        return L"Field";
    }
}
