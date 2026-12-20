#pragma once

#include "nativewarden.h"

// C++ wrapper around the Rust core.
//
// The core owns all application logic and UI state. This wrapper opens the core,
// marshals state-change notifications onto the UI thread, returns immutable state
// snapshots for rendering, and forwards user actions as commands. No business logic
// lives on this side.
namespace nw
{
    struct TypedText;

    // Converts UTF-8 text from the core to UTF-16. Returns an empty string for null.
    std::wstring Wide(char const* text);

    // Copy of an item currently being edited in the core. Holds item secrets, which are
    // zeroed when destroyed.
    class Draft
    {
    public:
        explicit Draft(NwDraft* draft) noexcept : m_draft(draft) {}
        Draft(Draft&& other) noexcept : m_draft(std::exchange(other.m_draft, nullptr)) {}
        Draft(Draft const&) = delete;
        Draft& operator=(Draft const&) = delete;
        Draft& operator=(Draft&&) = delete;
        ~Draft() { nw_draft_free(m_draft); }

        // Raw pointer for C FFI draft accessors.
        NwDraft const* get() const noexcept { return m_draft; }

    private:
        NwDraft* m_draft;
    };

    // What an area of the screen shows, as the pixels the core looks for a QR code in: four
    // bytes each (blue, green, red, and one unused), in rows `stride` bytes apart from the
    // top of the area down.
    struct ScreenPicture
    {
        std::vector<uint8_t> pixels;
        size_t width{};
        size_t height{};
        size_t stride{};
    };

    // Immutable snapshot of UI state to render. Freed back to the core on destruction.
    class Snapshot
    {
    public:
        explicit Snapshot(NwSnapshot* snapshot) noexcept : m_snapshot(snapshot) {}
        Snapshot(Snapshot&& other) noexcept : m_snapshot(std::exchange(other.m_snapshot, nullptr)) {}
        Snapshot(Snapshot const&) = delete;
        Snapshot& operator=(Snapshot const&) = delete;
        Snapshot& operator=(Snapshot&&) = delete;
        ~Snapshot() { nw_snapshot_free(m_snapshot); }

        // Raw pointer for C FFI snapshot accessors.
        NwSnapshot const* get() const noexcept { return m_snapshot; }

        NwScreen Screen() const noexcept { return nw_snapshot_screen(m_snapshot); }
        NwActivity Activity() const noexcept { return nw_snapshot_activity(m_snapshot); }
        // Error code and optional detail message from the last failed command.
        NwProblem Problem() const noexcept { return nw_snapshot_problem(m_snapshot); }
        std::wstring ProblemDetail() const { return Wide(nw_snapshot_problem_detail(m_snapshot)); }
        // Pending login challenge and available two-step verification methods.
        NwChallenge Challenge() const noexcept { return nw_snapshot_challenge(m_snapshot); }
        std::vector<NwTwoFactorProvider> TwoFactorProviders() const;
        // Login form state managed by the core: server URL, unencrypted-connection warning
        // and override state, selected two-step method, whether multiple methods or email
        // codes are available, and whether a verification code can be entered. The UI
        // simply renders these flags without adding its own rules.
        std::wstring LoginServer() const { return Wide(nw_snapshot_login_server(m_snapshot)); }
        bool LoginWarnsUnencrypted() const noexcept { return nw_snapshot_login_warns_unencrypted(m_snapshot); }
        bool LoginAllowsUnencrypted() const noexcept { return nw_snapshot_login_allows_unencrypted(m_snapshot); }
        size_t TwoFactorChosen() const noexcept { return nw_snapshot_two_factor_chosen(m_snapshot); }
        bool LoginOffersMethods() const noexcept { return nw_snapshot_login_offers_methods(m_snapshot); }
        bool LoginOffersEmailCode() const noexcept { return nw_snapshot_login_offers_email_code(m_snapshot); }
        bool LoginTakesCode() const noexcept { return nw_snapshot_login_takes_code(m_snapshot); }
        // Account email and server URL for the active vault.
        std::wstring Email() const { return Wide(nw_snapshot_email(m_snapshot)); }
        std::wstring Server() const { return Wide(nw_snapshot_server(m_snapshot)); }
        // Whether a command is currently enabled, as determined by the core.
        bool Can(NwCommand command) const noexcept { return nw_snapshot_can(m_snapshot, command); }
        // Current search filter text.
        std::wstring Search() const { return Wide(nw_snapshot_search(m_snapshot)); }
        // Whether a command applies to the selected item (even if currently disabled);
        // used to decide which action buttons to display.
        bool Offers(NwCommand command) const noexcept { return nw_snapshot_offers(m_snapshot, command); }
        // Status bar message for the vault.
        NwStatusLine Status() const noexcept { return nw_snapshot_status(m_snapshot); }
        // Whether device unlock (Windows Hello) is enabled, and whether to prompt for it
        // automatically right now. Both are decided by the core.
        bool DeviceUnlock() const noexcept { return nw_snapshot_device_unlock(m_snapshot); }
        bool AsksDevice() const noexcept { return nw_snapshot_asks_device(m_snapshot); }
        // Pending notification for the user, if any.
        NwNotice Notice() const noexcept { return nw_snapshot_notice(m_snapshot); }
        // Active auto-type request: current stage, request ID, and target window title.
        NwTypingStage TypingStage() const noexcept { return nw_snapshot_typing_stage(m_snapshot); }
        uint64_t TypingRequest() const noexcept { return nw_snapshot_typing_request(m_snapshot); }
        std::wstring TypingWindow() const { return Wide(nw_snapshot_typing_window(m_snapshot)); }
        // Pending TOTP code offer after auto-filling a login into a page without a code
        // field: offer ID (0 if none), login name, and whether it can be auto-typed.
        uint64_t CodeOffer() const noexcept { return nw_snapshot_code_offer(m_snapshot); }
        std::wstring CodeLogin() const { return Wide(nw_snapshot_code_login(m_snapshot)); }
        bool CodeTypes() const noexcept { return nw_snapshot_code_types(m_snapshot); }
        // Screen rectangle of the filled login fields reported by the browser, if known.
        std::optional<RECT> CodeNear() const noexcept
        {
            int32_t x = 0;
            int32_t y = 0;
            uint32_t width = 0;
            uint32_t height = 0;
            if (!nw_snapshot_code_near(m_snapshot, &x, &y, &width, &height) || width == 0 || height == 0)
            {
                return std::nullopt;
            }
            return RECT{ x, y, x + static_cast<LONG>(width), y + static_cast<LONG>(height) };
        }
        // Pending offer to save or update a login submitted in a browser: offer ID (0 if
        // none), action kind, site name, submitted username (if any), and the name of the
        // existing vault login that would be updated.
        uint64_t SaveOffer() const noexcept { return nw_snapshot_save_offer(m_snapshot); }
        NwSaveKind SaveKind() const noexcept { return nw_snapshot_save_kind(m_snapshot); }
        std::wstring SaveSite() const { return Wide(nw_snapshot_save_site(m_snapshot)); }
        std::optional<std::wstring> SaveUsername() const
        {
            auto typed = nw_snapshot_save_username(m_snapshot);
            return typed ? std::optional<std::wstring>{ Wide(typed) } : std::nullopt;
        }
        std::wstring SaveLogin() const { return Wide(nw_snapshot_save_login(m_snapshot)); }
        // Whether saving requires master password reprompt because the target login has
        // reprompt enabled.
        bool SaveAsksPassword() const noexcept { return nw_snapshot_save_asks_password(m_snapshot); }
        // Whether the offered login can be opened in the editor before saving, and whether
        // the site can be added to the never-save list (for new logins).
        bool SaveCanEdit() const noexcept { return nw_snapshot_save_can_edit(m_snapshot); }
        bool SaveCanNever() const noexcept { return nw_snapshot_save_can_never(m_snapshot); }
        // Whether saving is currently in progress, plus error code and detail if a save
        // attempt failed.
        bool SaveSaving() const noexcept { return nw_snapshot_save_saving(m_snapshot); }
        NwProblem SaveProblem() const noexcept { return nw_snapshot_save_problem(m_snapshot); }
        std::wstring SaveProblemDetail() const { return Wide(nw_snapshot_save_problem_message(m_snapshot)); }
        // Screen rectangle of the submitted form fields, in the same coordinates as CodeNear.
        std::optional<RECT> SaveNear() const noexcept
        {
            int32_t x = 0;
            int32_t y = 0;
            uint32_t width = 0;
            uint32_t height = 0;
            if (!nw_snapshot_save_near(m_snapshot, &x, &y, &width, &height) || width == 0 || height == 0)
            {
                return std::nullopt;
            }
            return RECT{ x, y, x + static_cast<LONG>(width), y + static_cast<LONG>(height) };
        }
        // Currently selected item shown in the detail pane, if any.
        bool HasDetail() const noexcept { return nw_snapshot_has_detail(m_snapshot); }
        std::wstring DetailId() const { return Wide(nw_snapshot_detail_id(m_snapshot)); }

    private:
        NwSnapshot* m_snapshot;
    };

    class Core
    {
    public:
        // Opens the core on the UI thread so change notifications arrive on that thread.
        // Returns null on failure and writes the error message to `problem`.
        static std::shared_ptr<Core> Open(std::wstring& problem);

        Core(Core const&) = delete;
        Core& operator=(Core const&) = delete;
        ~Core();

        // Version of the Rust core library.
        static std::wstring Version();

        // Returns a snapshot of the current UI state.
        Snapshot Take() const;

        // Registers `changed` to run on the UI thread after each state change until
        // removed with `Unfollow`. Listeners take a new snapshot and re-render from it.
        uint32_t Follow(std::function<void()> changed);
        void Unfollow(uint32_t following);

        // User actions. Each returns immediately; results arrive via state change
        // notifications.
        //
        // Login flow: server URL, unencrypted-connection override, credentials, two-step
        // method selection, email code request, and verification code submission.
        void SetLoginServer(std::wstring_view server);
        void SetLoginAllowsUnencrypted(bool allows);
        void Login(std::wstring_view email, std::wstring_view password);
        void ChooseTwoFactor(size_t method);
        void RequestEmailCode();
        void AnswerCode(std::wstring_view code);
        void CancelLogin();
        void Unlock(std::wstring_view password);
        void Lock();
        // Initiates logout confirmation; the snapshot exposes the confirmation prompt and
        // `AnswerConfirm(true)` completes the logout.
        void Logout();
        // Responds to a pending core confirmation prompt.
        void AnswerConfirm(bool yes);
        // Marks the current notice as seen.
        void DismissNotice();
        // Whether the app should start hidden in the tray (for example, on auto-start).
        bool StartsQuietly(bool byTheUser) const;

        // Auto-type flow for another window: trigger request (returns request ID or 0),
        // filter logins, choose a login, provide master password if required, or cancel.
        uint64_t TypeInto(std::wstring_view title, std::wstring_view program, bool reachable);
        // Starts typing the selected login into another app (after `ReadyFor` with
        // NW_WANTED_TYPE_INTO_APP); the request waits at NW_TYPING_STAGE_TARGET until
        // `TypingTarget` reports the window to type into.
        uint64_t TypeSelected();
        void TypingTarget(uint64_t request, std::wstring_view title, std::wstring_view program, bool reachable);
        void TypingSearch(std::wstring_view text);
        // `remember` specifies the window identifier to associate with the chosen login,
        // or nullopt to skip remembering the match.
        void TypingChoose(std::wstring_view item, std::optional<std::wstring> const& remember = std::nullopt);
        // Encoded keyboard shortcut for typing the field at `field`, or 0 if none.
        uint32_t TypingFieldShortcut(size_t field) const;
        void TypingPassword(std::wstring_view password);
        void TypingCancel();
        // Retrieves the text to type for a field in an active auto-type request, or
        // nullopt if unavailable. The returned secret is zeroed when destroyed.
        std::optional<TypedText> TakeTyping(uint64_t request, size_t field);
        // Gets or sets the encoded global shortcut for auto-typing, listened for while
        // `UsesTypingShortcut` (Auto-Type and its shortcut are both on).
        uint32_t TypingShortcut() const;
        bool UsesTypingShortcut() const;
        void SetTypingShortcut(uint32_t shortcut);

        // Vault navigation: sync with the server, select a sidebar place by index,
        // update the search filter, and select an item (or empty string to clear).
        void Sync();
        void ChoosePlace(size_t place);
        void SetSearch(std::wstring_view text);
        void Select(std::wstring_view itemId);

        // Returns a field's value (concealed or plain), or nullopt if the core refuses
        // (for example, when master password reprompt is required).
        std::optional<std::wstring> Reveal(std::wstring_view itemId, size_t field);
        // Current TOTP code for an item, along with remaining seconds and period length.
        struct Code
        {
            std::wstring text;
            uint32_t secondsLeft{ 0 };
            uint32_t period{ 30 };
        };
        std::optional<Code> CodeOf(std::wstring_view itemId);
        // Pending TOTP code offer: current code (nullopt if expired), encoded shortcut,
        // taking the code to type or copy (which completes the offer), and dismissing it.
        std::optional<Code> OfferedCode(uint64_t offer);
        uint32_t CodeShortcut(NwCodeUse use) const;
        std::optional<TypedText> TakeCodeToType(uint64_t offer);
        std::optional<std::wstring> TakeCodeToCopy(uint64_t offer);
        void DismissCode();
        // Browser save-login offer: saves to the server (with optional master password
        // when reprompt is required), marks the prompt as active so it won't auto-expire
        // while the user is typing, or dismisses it without saving.
        void SaveTyped(uint64_t offer, std::optional<std::wstring_view> password = std::nullopt);
        void AttendSave(uint64_t offer);
        void DismissSave();
        // Opens the offered login in the editor (ending the offer; nothing is saved until
        // the editor is saved), or permanently excludes the site from save prompts.
        bool EditTyped(uint64_t offer);
        void NeverSaveTyped(uint64_t offer);
        // Lists excluded sites in order, or removes a site from the exclusion list.
        std::vector<std::wstring> NeverSavedSites() const;
        void AllowSaving(std::wstring_view site);
        // Formats a verification code for display (split into two halves when applicable).
        static std::wstring Grouped(std::wstring_view code);

        // Checks whether `wanted` can proceed immediately on the selected item. If master
        // password reprompt is required, opens the prompt and remembers the request;
        // `TakeGranted` returns it once after verification succeeds. `index` identifies
        // the specific field, past password, or attachment when relevant.
        bool ReadyFor(NwWanted wanted, size_t index = 0);
        struct Granted
        {
            NwWanted wanted;
            size_t index;
        };
        std::optional<Granted> TakeGranted();
        void ConfirmPassword(std::wstring_view password);
        void DeclinePassword();

        // Seconds before clearing copied secrets from the clipboard, or 0 for never.
        uint32_t ClearClipboardSeconds() const;

        // Actions on the selected item. Trashing and deleting require a prior `ReadyFor`
        // check; deleting an item or removing an attachment triggers a confirmation prompt.
        void SetFavorite(bool isFavorite);
        void TrashSelected();
        void RestoreSelected();
        void DeleteSelected();
        // Returns a previous password from the item's password history by index.
        std::optional<std::wstring> PastPassword(std::wstring_view itemId, size_t index);
        // Attachment operations by index: download to path, remove, or upload a new file.
        void SaveAttachment(size_t index, std::wstring_view path);
        void RemoveAttachment(size_t index);
        void AttachFile(std::wstring_view path);

        // Reports that the user locked or stepped away from the machine; the core decides
        // whether to lock the vault.
        void NoteAway();
        // Reports that the user returned to the app; the core decides whether to trigger
        // Windows Hello unlock and reflects that in the snapshot.
        void NotePresent();

        // Device unlock (Windows Hello). Enabling takes a device-bound secret, its opaque
        // key handle (stored by the core), and the master password to verify in the
        // background. The caller's secret buffer should be zeroed once passed in.
        void EnableDeviceUnlock(std::vector<uint8_t> const& secret, std::vector<uint8_t> const& handle, std::wstring_view password);
        void DisableDeviceUnlock();
        std::optional<std::vector<uint8_t>> DeviceUnlockHandle() const;

        // Returns cached website icon bytes for `host`, or empty if unavailable or still
        // loading. The snapshot's icon counter increments when newly fetched icons arrive.
        std::vector<uint8_t> Icon(std::wstring_view host);

        // Reports the outcome of a Windows Hello verification prompt (with optional secret
        // and SSH request ID, or 0 if not for SSH). The core handles the result.
        void DeviceAnswered(uint64_t request, NwDeviceAnswer answer, std::vector<uint8_t> const& secret = {});

        // SSH agent: approves or denies a pending signing request by ID, and retrieves
        // global or per-host SSH configuration snippets to display or copy.
        void AnswerSshRequest(uint64_t request, bool allows);
        std::wstring SshSetup(NwSshSetup part);
        std::optional<std::wstring> SshHostSetup(std::wstring_view itemId, NwSshHostSetup part);

        // Settings: read current value, list allowed choices in display order, and update
        // immediately.
        uint64_t Setting(NwSetting setting) const;
        std::vector<uint64_t> SettingChoices(NwSetting setting) const;
        void SetSetting(NwSetting setting, uint64_t value);
        // Generates a password using the current generator settings.
        std::optional<std::wstring> GeneratePassword();

        // Folder management by name. Deleting prompts for confirmation; items in the
        // folder remain in the vault.
        void CreateFolder(std::wstring_view name);
        void RenameFolder(std::wstring_view name, std::wstring_view newName);
        void DeleteFolder(std::wstring_view name);
        // Sends: opens the editor for a new text or file Send, or removes the password
        // from the selected Send.
        void NewSend(NwItemKind kind);
        void RemoveSendPassword();

        // Item editor: create a new item, edit the selected item, save, or cancel
        // (prompting if there are unsaved changes).
        void NewItem(NwItemKind kind);
        void EditSelected();
        void Save();
        void CancelEdit();
        // Returns a copy of the active edit draft for rendering, or nullopt if the editor
        // is closed. Release it promptly since it contains secrets.
        std::optional<Draft> TakeDraft();
        // Forwards edits to the core immediately. Fields are addressed by index.
        void SetDraftName(std::wstring_view name);
        void SetDraftValue(size_t field, std::wstring_view value);
        void SetDraftLabel(size_t field, std::wstring_view label);
        void SetDraftConcealed(size_t field, bool isConcealed);
        void SetDraftMatching(size_t field, NwUriMatch matching);
        void AddDraftField(NwFieldRole role);
        void RemoveDraftField(size_t field);
        // Moves the draft into the named folder, or removes it from any folder.
        void SetDraftFolder(std::optional<std::wstring> const& folder);
        void SetDraftFavorite(bool isFavorite);
        void SetDraftReprompt(bool asksAgain);
        // Generates a password or SSH key into the draft.
        void GenerateDraftPassword();
        void GenerateDraftSshKey();
        // Has the core look for a QR code in `picture`, which shows the area of the screen
        // the user selected, and read the authenticator key it holds into the draft. Null
        // stands for an area that could not be captured. The answer arrives as a new draft
        // revision, or as a problem if no code in the area holds a key.
        void ScanDraftKey(ScreenPicture const* picture);

    private:
        Core() = default;

        static void OnChange(void* context);
        static void Dispatch(void* context, void (*function)(void*), void* argument);

        NwApp* m_app{ nullptr };
        winrt::Microsoft::UI::Dispatching::DispatcherQueue m_queue{ nullptr };
        // Released when the core closes so any queued UI-thread callbacks become no-ops.
        std::shared_ptr<int> m_open{ std::make_shared<int>(0) };
        std::map<uint32_t, std::function<void()>> m_followers;
        uint32_t m_lastFollowing{ 0 };
    };

    // App-wide shared core instance. Null if opening the core failed (in which case no
    // views depending on it are created).
    std::shared_ptr<Core> const& Shared();
    void Share(std::shared_ptr<Core> core);
}
