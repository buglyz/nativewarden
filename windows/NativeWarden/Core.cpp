#include "pch.h"
#include "Core.h"

#include "AutoType.h"

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;

namespace nw
{
    namespace
    {
        std::shared_ptr<Core> s_shared;

        // UTF-8 buffer passed to the core; zeroed on destruction in case it holds a secret.
        class Narrow
        {
        public:
            explicit Narrow(std::wstring_view text) : m_text(winrt::to_string(text)) {}
            Narrow(Narrow const&) = delete;
            Narrow& operator=(Narrow const&) = delete;
            ~Narrow() { SecureZeroMemory(m_text.data(), m_text.size()); }
            char const* get() const noexcept { return m_text.c_str(); }

        private:
            std::string m_text;
        };
    }

    std::wstring Wide(char const* text)
    {
        return text ? std::wstring{ winrt::to_hstring(text) } : std::wstring{};
    }

    std::shared_ptr<Core> const& Shared()
    {
        return s_shared;
    }

    void Share(std::shared_ptr<Core> core)
    {
        s_shared = std::move(core);
    }

    std::vector<NwTwoFactorProvider> Snapshot::TwoFactorProviders() const
    {
        std::vector<NwTwoFactorProvider> providers;
        auto count = nw_snapshot_two_factor_count(m_snapshot);
        for (size_t index = 0; index < count; ++index)
        {
            providers.push_back(nw_snapshot_two_factor_provider(m_snapshot, index));
        }
        return providers;
    }

    std::shared_ptr<Core> Core::Open(std::wstring& problem)
    {
        std::shared_ptr<Core> core{ new Core() };
        core->m_queue = DispatcherQueue::GetForCurrentThread();

        NwAppOptions options{};
        // Host the local IPC agent so the `nw` CLI shares this unlocked vault.
        options.host_agent = true;
        options.on_change = &Core::OnChange;
        options.dispatch = &Core::Dispatch;
        options.context = core.get();

        char* error = nullptr;
        core->m_app = nw_app_new(&options, &error);
        if (!core->m_app)
        {
            problem = Wide(error);
            nw_string_free(error);
            return nullptr;
        }
        return core;
    }

    Core::~Core()
    {
        // nw_app_free() stops further callbacks. Resetting m_open ensures any work
        // already enqueued on m_queue is dropped (see Dispatch).
        nw_app_free(m_app);
        m_open.reset();
    }

    std::wstring Core::Version()
    {
        return Wide(nw_version());
    }

    Snapshot Core::Take() const
    {
        return Snapshot{ nw_app_snapshot(m_app) };
    }

    uint32_t Core::Follow(std::function<void()> changed)
    {
        m_followers.emplace(++m_lastFollowing, std::move(changed));
        return m_lastFollowing;
    }

    void Core::Unfollow(uint32_t following)
    {
        m_followers.erase(following);
    }

    void Core::SetLoginServer(std::wstring_view server)
    {
        nw_app_set_login_server(m_app, Narrow{ server }.get());
    }

    void Core::SetLoginAllowsUnencrypted(bool allows)
    {
        nw_app_set_login_allows_unencrypted(m_app, allows);
    }

    void Core::Login(std::wstring_view email, std::wstring_view password)
    {
        nw_app_login(m_app, Narrow{ email }.get(), Narrow{ password }.get());
    }

    void Core::ChooseTwoFactor(size_t method)
    {
        nw_app_choose_two_factor(m_app, method);
    }

    void Core::RequestEmailCode()
    {
        nw_app_request_email_code(m_app);
    }

    void Core::AnswerCode(std::wstring_view code)
    {
        nw_app_answer_code(m_app, Narrow{ code }.get());
    }

    void Core::CancelLogin()
    {
        nw_app_cancel_login(m_app);
    }

    void Core::Unlock(std::wstring_view password)
    {
        nw_app_unlock(m_app, Narrow{ password }.get());
    }

    void Core::Lock()
    {
        nw_app_lock(m_app);
    }

    void Core::AnswerConfirm(bool yes)
    {
        nw_app_answer_confirm(m_app, yes);
    }

    void Core::Logout()
    {
        nw_app_logout(m_app);
    }

    void Core::Sync()
    {
        nw_app_sync(m_app);
    }

    void Core::ChoosePlace(size_t place)
    {
        nw_app_choose_place(m_app, place);
    }

    void Core::SetSearch(std::wstring_view text)
    {
        nw_app_set_search(m_app, Narrow{ text }.get());
    }

    void Core::Select(std::wstring_view itemId)
    {
        nw_app_select(m_app, itemId.empty() ? nullptr : Narrow{ itemId }.get());
    }

    namespace
    {
        // Converts a core-allocated UTF-8 string to UTF-16 and frees (zeroes) the original.
        std::optional<std::wstring> Taken(char* text)
        {
            if (!text)
            {
                return std::nullopt;
            }
            std::wstring taken = Wide(text);
            nw_string_free(text);
            return taken;
        }
    }

    std::optional<std::wstring> Core::Reveal(std::wstring_view itemId, size_t field)
    {
        return Taken(nw_app_reveal(m_app, Narrow{ itemId }.get(), field));
    }

    std::optional<Core::Code> Core::CodeOf(std::wstring_view itemId)
    {
        Code code;
        auto text = Taken(nw_app_totp(m_app, Narrow{ itemId }.get(), &code.secondsLeft, &code.period));
        if (!text)
        {
            return std::nullopt;
        }
        code.text = std::move(*text);
        return code;
    }

    std::optional<Core::Code> Core::OfferedCode(uint64_t offer)
    {
        Code code;
        auto text = Taken(nw_app_offered_code(m_app, offer, &code.secondsLeft, &code.period));
        if (!text)
        {
            return std::nullopt;
        }
        code.text = std::move(*text);
        return code;
    }

    uint32_t Core::CodeShortcut(NwCodeUse use) const
    {
        return nw_app_code_shortcut(m_app, use);
    }

    std::optional<TypedText> Core::TakeCodeToType(uint64_t offer)
    {
        auto taken = nw_app_take_code(m_app, offer, NW_CODE_USE_TYPE);
        if (!taken)
        {
            return std::nullopt;
        }
        auto typed = Typed(taken);
        // Zero and free the FFI buffer now that it's copied into TypedText.
        nw_string_free(taken);
        return typed;
    }

    std::optional<std::wstring> Core::TakeCodeToCopy(uint64_t offer)
    {
        return Taken(nw_app_take_code(m_app, offer, NW_CODE_USE_COPY));
    }

    void Core::DismissCode()
    {
        nw_app_dismiss_code(m_app);
    }

    void Core::SaveTyped(uint64_t offer, std::optional<std::wstring_view> password)
    {
        if (password)
        {
            nw_app_save_typed(m_app, offer, Narrow{ *password }.get());
        }
        else
        {
            nw_app_save_typed(m_app, offer, nullptr);
        }
    }

    void Core::AttendSave(uint64_t offer)
    {
        nw_app_attend_save(m_app, offer);
    }

    bool Core::EditTyped(uint64_t offer)
    {
        return nw_app_edit_typed(m_app, offer);
    }

    void Core::NeverSaveTyped(uint64_t offer)
    {
        nw_app_never_save_typed(m_app, offer);
    }

    std::vector<std::wstring> Core::NeverSavedSites() const
    {
        std::vector<std::wstring> sites;
        auto count = nw_app_never_saved_count(m_app);
        for (size_t index = 0; index < count; ++index)
        {
            if (auto site = Taken(nw_app_never_saved_site(m_app, index)))
            {
                sites.push_back(std::move(*site));
            }
        }
        return sites;
    }

    void Core::AllowSaving(std::wstring_view site)
    {
        nw_app_allow_saving(m_app, Narrow{ site }.get());
    }

    void Core::DismissSave()
    {
        nw_app_dismiss_save(m_app);
    }

    std::wstring Core::Grouped(std::wstring_view code)
    {
        return Taken(nw_code_grouped(Narrow{ code }.get())).value_or(std::wstring{ code });
    }

    bool Core::ReadyFor(NwWanted wanted, size_t index)
    {
        return nw_app_ready_for(m_app, wanted, index);
    }

    std::optional<Core::Granted> Core::TakeGranted()
    {
        Granted granted{ NW_WANTED_DELETE, 0 };
        if (!nw_app_take_granted(m_app, &granted.wanted, &granted.index))
        {
            return std::nullopt;
        }
        return granted;
    }

    void Core::ConfirmPassword(std::wstring_view password)
    {
        nw_app_confirm_password(m_app, Narrow{ password }.get());
    }

    void Core::DeclinePassword()
    {
        nw_app_decline_password(m_app);
    }

    uint32_t Core::ClearClipboardSeconds() const
    {
        return nw_app_clear_clipboard_seconds(m_app);
    }

    void Core::SetFavorite(bool isFavorite)
    {
        nw_app_set_favorite(m_app, isFavorite);
    }

    void Core::TrashSelected()
    {
        nw_app_trash_selected(m_app);
    }

    void Core::RestoreSelected()
    {
        nw_app_restore_selected(m_app);
    }

    void Core::DeleteSelected()
    {
        nw_app_delete_selected(m_app);
    }

    std::optional<std::wstring> Core::PastPassword(std::wstring_view itemId, size_t index)
    {
        return Taken(nw_app_past_password(m_app, Narrow{ itemId }.get(), index));
    }

    void Core::SaveAttachment(size_t index, std::wstring_view path)
    {
        nw_app_save_attachment(m_app, index, Narrow{ path }.get());
    }

    void Core::RemoveAttachment(size_t index)
    {
        nw_app_remove_attachment(m_app, index);
    }

    void Core::AttachFile(std::wstring_view path)
    {
        nw_app_attach_file(m_app, Narrow{ path }.get());
    }

    void Core::NoteAway()
    {
        nw_app_note_away(m_app);
    }

    std::vector<uint8_t> Core::Icon(std::wstring_view host)
    {
        size_t length = 0;
        auto bytes = nw_app_icon(m_app, Narrow{ host }.get(), &length);
        if (!bytes)
        {
            return {};
        }
        std::vector<uint8_t> icon{ bytes, bytes + length };
        nw_bytes_free(bytes, length);
        return icon;
    }

    void Core::AnswerSshRequest(uint64_t request, bool allows)
    {
        nw_app_answer_ssh_request(m_app, request, allows);
    }

    void Core::DeviceAnswered(uint64_t request, NwDeviceAnswer answer, std::vector<uint8_t> const& secret)
    {
        nw_app_device_answered(m_app, request, answer, secret.empty() ? nullptr : secret.data(), secret.size());
    }

    void Core::DismissNotice()
    {
        nw_app_dismiss_notice(m_app);
    }

    bool Core::StartsQuietly(bool byTheUser) const
    {
        return nw_app_starts_quietly(m_app, byTheUser);
    }

    uint64_t Core::TypeInto(std::wstring_view title, std::wstring_view program, bool reachable)
    {
        return nw_app_type_into(m_app, Narrow{ title }.get(), program.empty() ? nullptr : Narrow{ program }.get(), reachable);
    }

    uint64_t Core::TypeSelected()
    {
        return nw_app_type_selected(m_app);
    }

    void Core::TypingTarget(uint64_t request, std::wstring_view title, std::wstring_view program, bool reachable)
    {
        nw_app_typing_target(m_app, request, Narrow{ title }.get(), program.empty() ? nullptr : Narrow{ program }.get(), reachable);
    }

    void Core::TypingSearch(std::wstring_view text)
    {
        nw_app_typing_search(m_app, Narrow{ text }.get());
    }

    void Core::TypingChoose(std::wstring_view item, std::optional<std::wstring> const& remember)
    {
        if (remember)
        {
            nw_app_typing_choose(m_app, Narrow{ item }.get(), Narrow{ *remember }.get());
        }
        else
        {
            nw_app_typing_choose(m_app, Narrow{ item }.get(), nullptr);
        }
    }

    uint32_t Core::TypingFieldShortcut(size_t field) const
    {
        return nw_app_typing_field_shortcut(m_app, field);
    }

    void Core::TypingPassword(std::wstring_view password)
    {
        nw_app_typing_password(m_app, Narrow{ password }.get());
    }

    void Core::TypingCancel()
    {
        nw_app_typing_cancel(m_app);
    }

    std::optional<TypedText> Core::TakeTyping(uint64_t request, size_t field)
    {
        auto taken = nw_app_take_typing(m_app, request, field);
        if (!taken)
        {
            return std::nullopt;
        }
        auto typed = Typed(taken);
        // Zero and free the FFI buffer now that it's copied into TypedText.
        nw_string_free(taken);
        return typed;
    }

    bool Core::UsesTypingShortcut() const
    {
        return nw_app_uses_typing_shortcut(m_app);
    }

    uint32_t Core::TypingShortcut() const
    {
        return nw_app_typing_shortcut(m_app);
    }

    void Core::SetTypingShortcut(uint32_t shortcut)
    {
        nw_app_set_typing_shortcut(m_app, shortcut);
    }

    void Core::NotePresent()
    {
        nw_app_note_present(m_app);
    }

    void Core::EnableDeviceUnlock(std::vector<uint8_t> const& secret, std::vector<uint8_t> const& handle, std::wstring_view password)
    {
        nw_app_enable_device_unlock(m_app, secret.data(), secret.size(), handle.data(), handle.size(), Narrow{ password }.get());
    }

    void Core::DisableDeviceUnlock()
    {
        nw_app_disable_device_unlock(m_app);
    }

    std::optional<std::vector<uint8_t>> Core::DeviceUnlockHandle() const
    {
        size_t length = 0;
        auto bytes = nw_app_device_unlock_handle(m_app, &length);
        if (!bytes)
        {
            return std::nullopt;
        }
        std::vector<uint8_t> handle{ bytes, bytes + length };
        nw_bytes_free(bytes, length);
        return handle;
    }

    std::wstring Core::SshSetup(NwSshSetup part)
    {
        return Taken(nw_app_ssh_setup(m_app, part)).value_or(std::wstring{});
    }

    std::optional<std::wstring> Core::SshHostSetup(std::wstring_view itemId, NwSshHostSetup part)
    {
        return Taken(nw_app_ssh_host_setup(m_app, Narrow{ itemId }.get(), part));
    }

    uint64_t Core::Setting(NwSetting setting) const
    {
        return nw_app_setting(m_app, setting);
    }

    std::vector<uint64_t> Core::SettingChoices(NwSetting setting) const
    {
        std::vector<uint64_t> choices;
        auto count = nw_app_setting_choice_count(m_app, setting);
        for (size_t at = 0; at < count; ++at)
        {
            choices.push_back(nw_app_setting_choice(m_app, setting, at));
        }
        return choices;
    }

    void Core::SetSetting(NwSetting setting, uint64_t value)
    {
        nw_app_set_setting(m_app, setting, value);
    }

    std::optional<std::wstring> Core::GeneratePassword()
    {
        return Taken(nw_app_generate_password(m_app));
    }

    void Core::CreateFolder(std::wstring_view name)
    {
        nw_app_create_folder(m_app, Narrow{ name }.get());
    }

    void Core::RenameFolder(std::wstring_view name, std::wstring_view newName)
    {
        nw_app_rename_folder(m_app, Narrow{ name }.get(), Narrow{ newName }.get());
    }

    void Core::DeleteFolder(std::wstring_view name)
    {
        nw_app_delete_folder(m_app, Narrow{ name }.get());
    }

    void Core::NewSend(NwItemKind kind)
    {
        nw_app_new_send(m_app, kind);
    }

    void Core::RemoveSendPassword()
    {
        nw_app_remove_send_password(m_app);
    }

    void Core::NewItem(NwItemKind kind)
    {
        nw_app_new_item(m_app, kind);
    }

    void Core::EditSelected()
    {
        nw_app_edit_selected(m_app);
    }

    void Core::Save()
    {
        nw_app_save(m_app);
    }

    void Core::CancelEdit()
    {
        nw_app_cancel_edit(m_app);
    }

    std::optional<Draft> Core::TakeDraft()
    {
        auto draft = nw_app_draft(m_app);
        if (!draft)
        {
            return std::nullopt;
        }
        return std::optional<Draft>{ std::in_place, draft };
    }

    void Core::SetDraftName(std::wstring_view name)
    {
        nw_app_draft_set_name(m_app, Narrow{ name }.get());
    }

    void Core::SetDraftValue(size_t field, std::wstring_view value)
    {
        nw_app_draft_set_value(m_app, field, Narrow{ value }.get());
    }

    void Core::SetDraftLabel(size_t field, std::wstring_view label)
    {
        nw_app_draft_set_label(m_app, field, Narrow{ label }.get());
    }

    void Core::SetDraftConcealed(size_t field, bool isConcealed)
    {
        nw_app_draft_set_concealed(m_app, field, isConcealed);
    }

    void Core::SetDraftMatching(size_t field, NwUriMatch matching)
    {
        nw_app_draft_set_matching(m_app, field, matching);
    }

    void Core::AddDraftField(NwFieldRole role)
    {
        nw_app_draft_add_field(m_app, role);
    }

    void Core::RemoveDraftField(size_t field)
    {
        nw_app_draft_remove_field(m_app, field);
    }

    void Core::SetDraftFolder(std::optional<std::wstring> const& folder)
    {
        if (folder)
        {
            nw_app_draft_set_folder(m_app, Narrow{ *folder }.get());
        }
        else
        {
            nw_app_draft_set_folder(m_app, nullptr);
        }
    }

    void Core::SetDraftFavorite(bool isFavorite)
    {
        nw_app_draft_set_favorite(m_app, isFavorite);
    }

    void Core::SetDraftReprompt(bool asksAgain)
    {
        nw_app_draft_set_reprompt(m_app, asksAgain);
    }

    void Core::GenerateDraftPassword()
    {
        nw_app_draft_generate_password(m_app);
    }

    void Core::GenerateDraftSshKey()
    {
        nw_app_draft_generate_ssh_key(m_app);
    }

    void Core::ScanDraftKey(ScreenPicture const* picture)
    {
        if (!picture)
        {
            nw_app_draft_scan_totp(m_app, nullptr);
            return;
        }
        // The core copies the pixels before the call returns.
        NwPicture lent{ picture->pixels.data(), picture->width, picture->height, picture->stride };
        nw_app_draft_scan_totp(m_app, &lent);
    }

    // Called by the core on a background thread to marshal work onto the UI thread.
    void Core::Dispatch(void* context, void (*function)(void*), void* argument)
    {
        auto core = static_cast<Core*>(context);
        std::weak_ptr<int> open{ core->m_open };
        core->m_queue.TryEnqueue([open, function, argument]
        {
            if (!open.expired())
            {
                function(argument);
            }
        });
    }

    // Runs on the UI thread via Dispatch().
    void Core::OnChange(void* context)
    {
        auto core = static_cast<Core*>(context);
        // Iterate a copy in case a subscriber calls Follow() or Unfollow() during callback.
        auto followers = core->m_followers;
        for (auto const& [following, changed] : followers)
        {
            if (core->m_followers.contains(following))
            {
                changed();
            }
        }
    }
}
