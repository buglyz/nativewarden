#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>

#include <cmath>

#include "LoginPage.xaml.h"
#include "UnlockPage.xaml.h"
#include "VaultPage.xaml.h"
#include "Desktop.h"
#include "Hello.h"
#include "Layout.h"
#include "Updater.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Input;

namespace winrt::NativeWarden::implementation
{
    MainWindow::~MainWindow()
    {
        nw::WhenWayBackChanges(nullptr);
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
        if (auto updater = nw::Updater::Get())
        {
            updater->Unfollow(m_followingUpdates);
        }
    }

    void MainWindow::FollowUpdates()
    {
        if (auto updater = nw::Updater::Get())
        {
            m_followingUpdates = updater->Follow([this] { ShowUpdate(); });
            ShowUpdate();
        }
    }

    void MainWindow::ShowUpdate()
    {
        auto updater = nw::Updater::Get();
        if (!updater)
        {
            return;
        }
        auto const& state = updater->State();
        auto bar = UpdateBar();
        auto failedInstalling = state.phase == nw::UpdatePhase::Failed && !state.whileChecking;
        auto shows = state.noticed
            && (state.phase == nw::UpdatePhase::Available || state.phase == nw::UpdatePhase::Downloading
                || state.phase == nw::UpdatePhase::Installing || failedInstalling);
        if (!shows)
        {
            bar.IsOpen(false);
            m_updateShows.reset();
            m_updateProgress = nullptr;
            return;
        }
        auto phase = static_cast<int>(state.phase);
        // While downloading, only the progress moves.
        if (m_updateShows == phase && state.phase == nw::UpdatePhase::Downloading)
        {
            if (m_updateProgress)
            {
                m_updateProgress.Value(state.progress * 100);
            }
            return;
        }
        m_updateShows = phase;
        m_updateProgress = nullptr;
        bar.ActionButton(nullptr);
        bar.Content(nullptr);
        bar.Message({});
        auto act = [](wchar_t const* word, wchar_t const* id)
        {
            Button button;
            button.Content(box_value(nw::Word(word)));
            button.Style(nw::Styled(L"AccentButtonStyle"));
            AutomationProperties::SetAutomationId(button, id);
            button.Click([](auto&&, auto&&)
            {
                if (auto updater = nw::Updater::Get())
                {
                    updater->Install();
                }
            });
            return button;
        };
        switch (state.phase)
        {
        case nw::UpdatePhase::Available:
        {
            auto installs = updater->InstallsItself();
            bar.Severity(InfoBarSeverity::Informational);
            bar.Title(nw::Word(L"UpdateAvailableTitle", state.version));
            bar.Message(nw::Word(installs ? L"UpdateAvailableMessage" : L"UpdateAvailableFromZip"));
            bar.IsClosable(true);
            bar.ActionButton(act(installs ? L"UpdateNow" : L"UpdateDownload", L"UpdateNow"));
            StackPanel links;
            links.Orientation(Orientation::Horizontal);
            links.Margin(Thickness{ -12, 0, 0, 8 });
            if (installs)
            {
                HyperlinkButton whatsNew;
                whatsNew.Content(box_value(nw::Word(L"UpdateWhatsNew")));
                AutomationProperties::SetAutomationId(whatsNew, L"UpdateWhatsNew");
                whatsNew.Click([](auto&&, auto&&)
                {
                    if (auto updater = nw::Updater::Get())
                    {
                        updater->OpenPage();
                    }
                });
                links.Children().Append(whatsNew);
            }
            HyperlinkButton skip;
            skip.Content(box_value(nw::Word(L"UpdateSkip")));
            AutomationProperties::SetAutomationId(skip, L"UpdateSkip");
            skip.Click([](auto&&, auto&&)
            {
                if (auto updater = nw::Updater::Get())
                {
                    updater->Skip();
                }
            });
            links.Children().Append(skip);
            bar.Content(links);
            break;
        }
        case nw::UpdatePhase::Downloading:
        {
            bar.Severity(InfoBarSeverity::Informational);
            bar.Title(nw::Word(L"UpdateDownloading", state.version));
            bar.IsClosable(false);
            ProgressBar progress;
            progress.Maximum(100);
            progress.Value(state.progress * 100);
            progress.Margin(Thickness{ 0, 0, 0, 12 });
            AutomationProperties::SetAutomationId(progress, L"UpdateProgress");
            m_updateProgress = progress;
            bar.Content(progress);
            break;
        }
        case nw::UpdatePhase::Installing:
        {
            bar.Severity(InfoBarSeverity::Informational);
            bar.Title(nw::Word(L"UpdateInstalling", state.version));
            bar.IsClosable(false);
            ProgressBar progress;
            progress.IsIndeterminate(true);
            progress.Margin(Thickness{ 0, 0, 0, 12 });
            bar.Content(progress);
            break;
        }
        default:
            bar.Severity(InfoBarSeverity::Error);
            bar.Title(nw::Word(L"UpdateFailedTitle"));
            bar.Message(state.problem);
            bar.IsClosable(true);
            bar.ActionButton(act(L"UpdateTryAgain", L"UpdateTryAgain"));
            break;
        }
        bar.IsOpen(true);
    }

    void MainWindow::OnUpdateClosed(InfoBar const&, Windows::Foundation::IInspectable const&)
    {
        if (auto updater = nw::Updater::Get())
        {
            updater->Later();
        }
    }

    void MainWindow::InitializeComponent()
    {
        MainWindowT::InitializeComponent();
        // Use a custom title bar extending into the Mica backdrop.
        ExtendsContentIntoTitleBar(true);
        SetTitleBar(AppTitleBar());
        // The bar drags the window except where its parts take clicks. Work those areas out
        // again after every layout, not only when the bar resizes: the Sync and Lock buttons
        // appear on unlock, and FitTitleBar moves them, without the bar changing size.
        AppTitleBar().AutoRefreshDragRegions(true);
        // Use the tall title bar so the search box fits comfortably and caption buttons
        // align vertically with the rest of the bar.
        AppWindow().TitleBar().PreferredHeightOption(Microsoft::UI::Windowing::TitleBarHeightOption::Tall);
        // Show the app icon next to the title.
        if (auto picture = nw::AppIconPicture(16))
        {
            ImageIconSource icon;
            icon.ImageSource(picture);
            AppTitleBar().IconSource(icon);
        }
        // Show the back button whenever a subpage registers a back handler.
        nw::WhenWayBackChanges([this] { AppTitleBar().IsBackButtonVisible(nw::HasWayBack()); });
        // Show the search box only while the vault item list is visible.
        nw::WhenListInSightChanges([this] { ShowSearch(m_isShowing && m_shown == NW_SCREEN_UNLOCKED); });
    }

    void MainWindow::OnBack(TitleBar const&, Windows::Foundation::IInspectable const&)
    {
        nw::GoBack();
    }

    void MainWindow::OnBackKey(KeyboardAccelerator const&, KeyboardAcceleratorInvokedEventArgs const& args)
    {
        if (nw::HasWayBack())
        {
            args.Handled(true);
            nw::GoBack();
        }
    }

    void MainWindow::Follow(std::shared_ptr<nw::Core> core)
    {
        m_core = std::move(core);
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void MainWindow::ShowCoreProblem(std::wstring const& problem)
    {
        InfoBar bar;
        bar.Severity(InfoBarSeverity::Error);
        bar.IsClosable(false);
        bar.Title(nw::Word(L"CoreProblem"));
        bar.Message(problem);
        bar.IsOpen(true);
        bar.HorizontalAlignment(HorizontalAlignment::Center);
        bar.VerticalAlignment(VerticalAlignment::Center);
        Screen().Content(bar);
    }

    // Title-bar actions

    void MainWindow::OnSearchChanged(AutoSuggestBox const& sender, AutoSuggestBoxTextChangedEventArgs const& args)
    {
        // Only forward user edits; programmatic updates from Update() already match core state.
        if (m_core && args.Reason() == AutoSuggestionBoxTextChangeReason::UserInput)
        {
            m_core->SetSearch(sender.Text());
        }
    }

    void MainWindow::OnFind(KeyboardAccelerator const&, KeyboardAcceleratorInvokedEventArgs const& args)
    {
        auto page = Screen().Content().try_as<NativeWarden::VaultPage>();
        if (!page || !m_core || !m_core->Take().Can(NW_COMMAND_FIND))
        {
            return;
        }
        // If Settings or Generator is currently open, switch back to the item list first
        // so the search box becomes visible.
        get_self<VaultPage>(page)->ShowList();
        if (Search().Visibility() == Visibility::Visible)
        {
            args.Handled(true);
            // Flush layout if the search box just became visible so Focus() succeeds.
            Search().UpdateLayout();
            Search().Focus(FocusState::Keyboard);
        }
    }

    // Show the search box only when the vault is unlocked and the item list is visible.
    void MainWindow::ShowSearch(bool isOpen)
    {
        auto shown = isOpen && nw::IsListInSight() ? Visibility::Visible : Visibility::Collapsed;
        if (Search().Visibility() != shown)
        {
            Search().Visibility(shown);
        }
    }

    void MainWindow::OnSync(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Sync();
        }
    }

    void MainWindow::OnLock(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Lock();
        }
    }

    // Fallback Escape handler. Menus, popups, dialogs, and the item editor handle Escape
    // themselves; if it bubbles up here while the vault is unlocked, clear item selection.
    void MainWindow::OnKeyDown(Windows::Foundation::IInspectable const&, KeyRoutedEventArgs const& args)
    {
        if (args.Key() != Windows::System::VirtualKey::Escape)
        {
            return;
        }
        if (auto page = Screen().Content().try_as<NativeWarden::VaultPage>())
        {
            if (get_self<VaultPage>(page)->LetGoOfSelection())
            {
                args.Handled(true);
            }
        }
    }

    void MainWindow::OnTitleBarLaidOut(Windows::Foundation::IInspectable const&, Windows::Foundation::IInspectable const&)
    {
        FitTitleBar();
        PlaceSearch();
    }

    void MainWindow::FitTitleBar()
    {
        auto bar = AppTitleBar();
        if (!bar.XamlRoot() || Media::VisualTreeHelper::GetChildrenCount(bar) == 0)
        {
            return;
        }
        auto root = Media::VisualTreeHelper::GetChild(bar, 0).try_as<FrameworkElement>();
        if (!root)
        {
            return;
        }
        auto scale = bar.XamlRoot().RasterizationScale();
        if (!(scale > 0.0))
        {
            return;
        }

        // The window reports the room its caption buttons take in physical pixels.
        // While minimizing or restoring, an inset can transiently be negative (for example,
        // -8 for the invisible frame), which GridLengthHelper::FromPixels rejects with E_INVALIDARG.
        auto insets = AppWindow().TitleBar();
        auto isLeftToRight = bar.FlowDirection() == FlowDirection::LeftToRight;
        auto fit = [&](wchar_t const* name, int inset)
        {
            if (inset < 0)
            {
                return;
            }
            if (auto column = root.FindName(name).try_as<ColumnDefinition>())
            {
                auto wanted = inset / scale;
                if (std::abs(column.Width().Value - wanted) > 0.5)
                {
                    column.Width(GridLengthHelper::FromPixels(wanted));
                }
            }
        };
        fit(L"LeftPaddingColumn", isLeftToRight ? insets.LeftInset() : insets.RightInset());
        fit(L"RightPaddingColumn", isLeftToRight ? insets.RightInset() : insets.LeftInset());
    }

    void MainWindow::PlaceSearch()
    {
        if (Search().Visibility() != Visibility::Visible || !Search().IsLoaded())
        {
            return;
        }
        // Match the item list width minus its horizontal insets.
        auto width = nw::ListWidth - 2 * nw::ListInset;
        if (Search().Width() != width)
        {
            Search().Width(width);
        }
        // Offset the search box from the title bar's leading content (back button, icon,
        // and title) so its left edge lines up with the item list below.
        auto margin = Search().Margin();
        auto at = Search().TransformToVisual(Root()).TransformPoint({ 0, 0 });
        auto begins = at.X - margin.Left;
        auto wanted = (std::max)(0.0, nw::PaneWidth + nw::ListInset - begins);
        if (std::abs(margin.Left - wanted) > 0.5)
        {
            Search().Margin(Thickness{ wanted, 0, 0, 0 });
        }
    }

    // Keep the active confirmation dialog in sync with the core snapshot.
    void MainWindow::FollowConfirm(nw::Snapshot const& snapshot)
    {
        auto what = nw_snapshot_confirm(snapshot.get());
        auto subject = nw::Wide(nw_snapshot_confirm_subject(snapshot.get()));
        if (m_question && (what != m_asked || subject != m_askedOf))
        {
            // Prompt was resolved elsewhere or superseded; hide without sending an answer.
            std::exchange(m_question, nullptr).Hide();
        }
        if (what != NW_CONFIRM_NONE && !m_question)
        {
            Ask(what, std::move(subject));
        }
    }

    winrt::fire_and_forget MainWindow::Ask(NwConfirm what, std::wstring subject)
    {
        auto alive = get_strong();
        auto words = nw::Asked(what, subject);

        ContentDialog question;
        question.XamlRoot(Content().XamlRoot());
        question.Title(box_value(words.title));
        TextBlock says;
        says.Text(words.body);
        says.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(says, L"ConfirmBody");
        question.Content(says);
        question.PrimaryButtonText(words.yes);
        question.CloseButtonText(words.no);
        // Default to Cancel/Close so pressing Enter never confirms a destructive action.
        question.DefaultButton(ContentDialogButton::Close);
        // Forward the answer in Closing (not after ShowAsync completes) so it cannot be
        // applied to a newer prompt. If FollowConfirm already cleared m_question, ignore.
        question.Closing([this, what](ContentDialog const& sender, ContentDialogClosingEventArgs const& args)
        {
            if (m_question == sender && m_core)
            {
                m_question = nullptr;
                auto isYes = args.Result() == ContentDialogResult::Primary;
                // Logging out clears the stored Windows Hello handle in the core; delete
                // the orphaned Windows Hello key once the core drops it.
                auto key = isYes && what == NW_CONFIRM_LOG_OUT ? m_core->DeviceUnlockHandle() : std::nullopt;
                m_core->AnswerConfirm(isYes);
                if (key && !m_core->DeviceUnlockHandle())
                {
                    nw::HelloForgetKey(std::move(*key));
                }
            }
        });

        m_question = question;
        m_asked = what;
        m_askedOf = subject;
        try
        {
            co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another ContentDialog is already open or closing; retry shortly.
            if (m_question == question)
            {
                m_question = nullptr;
            }
            LookAgainShortly();
            co_return;
        }
        // Dialog finished closing; check for any queued confirmation or notice.
        if (m_core)
        {
            auto snapshot = m_core->Take();
            FollowConfirm(snapshot);
            FollowNotice(snapshot);
        }
    }

    void MainWindow::LookAgainShortly()
    {
        if (!m_askAgain)
        {
            m_askAgain = DispatcherQueue().CreateTimer();
            m_askAgain.Interval(std::chrono::milliseconds{ 200 });
            m_askAgain.IsRepeating(false);
            m_askAgain.Tick([weak = get_weak()](auto&&, auto&&)
            {
                if (auto self = weak.get(); self && self->m_core)
                {
                    auto snapshot = self->m_core->Take();
                    self->FollowConfirm(snapshot);
                    self->FollowSshRequest(snapshot);
                    self->FollowNotice(snapshot);
                }
            });
        }
        m_askAgain.Start();
    }

    void MainWindow::FollowNotice(nw::Snapshot const& snapshot)
    {
        auto notice = snapshot.Notice();
        if (m_notice && notice == NW_NOTICE_NONE)
        {
            // Dismissed elsewhere (e.g., via CLI); hide without notifying the core again.
            std::exchange(m_notice, nullptr).Hide();
        }
        if (notice != NW_NOTICE_NONE && !m_notice)
        {
            Tell(notice);
        }
    }

    winrt::fire_and_forget MainWindow::Tell(NwNotice notice)
    {
        auto alive = get_strong();

        ContentDialog told;
        told.XamlRoot(Content().XamlRoot());
        TextBlock says;
        switch (notice)
        {
        case NW_NOTICE_SETTINGS_RESET:
        default:
            told.Title(box_value(nw::Word(L"NoticeSettingsResetTitle")));
            says.Text(nw::Word(L"NoticeSettingsResetBody"));
            break;
        }
        says.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(says, L"NoticeBody");
        told.Content(says);
        told.CloseButtonText(nw::Word(L"NoticeRead"));
        told.DefaultButton(ContentDialogButton::Close);
        // Dismiss in Closing only when closed by the user (same pattern as Ask()).
        told.Closing([this](ContentDialog const& sender, auto&&)
        {
            if (m_notice == sender && m_core)
            {
                m_notice = nullptr;
                m_core->DismissNotice();
            }
        });

        m_notice = told;
        try
        {
            co_await told.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another ContentDialog is active; retry shortly.
            if (m_notice == told)
            {
                m_notice = nullptr;
            }
            LookAgainShortly();
            co_return;
        }
        if (m_core)
        {
            auto snapshot = m_core->Take();
            FollowConfirm(snapshot);
            FollowSshRequest(snapshot);
        }
    }

    void MainWindow::FollowSshRequest(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto request = nw_snapshot_ssh_request(raw);
        auto question = nw_snapshot_ssh_question(raw);
        if (m_keyQuestion && (request != m_askedRequest || question != NW_SSH_QUESTION_WORDS))
        {
            // Request completed or canceled elsewhere; close the dialog.
            std::exchange(m_keyQuestion, nullptr).Hide();
        }
        if (request == 0)
        {
            m_noticedRequest = 0;
            return;
        }
        // Bring the window forward when the user needs to interact with it (locked vault
        // banner or text confirmation dialog). When Windows Hello handles an unlocked
        // vault request, its own system prompt appears on top without stealing window focus.
        auto showsSomething = snapshot.Screen() != NW_SCREEN_UNLOCKED || question == NW_SSH_QUESTION_WORDS;
        if (showsSomething && request != m_noticedRequest)
        {
            m_noticedRequest = request;
            nw::ComeForward();
        }
        // While locked, UnlockPage displays the waiting banner.
        if (snapshot.Screen() != NW_SCREEN_UNLOCKED)
        {
            return;
        }
        switch (question)
        {
        case NW_SSH_QUESTION_NONE:
            break;
        case NW_SSH_QUESTION_DEVICE:
            // Prompt with Windows Hello; if it is unavailable or fails, the core falls
            // back to a standard confirmation dialog.
            if (m_helloRequest != request)
            {
                m_helloRequest = request;
                auto says = std::wstring{ nw::Word(L"SshAskTitle", nw::Wide(nw_snapshot_ssh_request_key_name(raw))) }
                    + L"\n" + std::wstring{ nw::SshPurpose(raw) };
                nw::HelloAgree(says, [core = m_core, request](nw::HelloAnswer const& answer)
                {
                    core->DeviceAnswered(request, answer.answer);
                });
            }
            break;
        case NW_SSH_QUESTION_WORDS:
            if (!m_keyQuestion)
            {
                std::wstring body{ nw::SshPurpose(raw) };
                if (nw_snapshot_ssh_request_forwarded(raw))
                {
                    body += L"\n\n" + std::wstring{ nw::Word(L"SshForwarded") };
                }
                body += L"\n\n" + nw::Wide(nw_snapshot_ssh_request_fingerprint(raw));
                AskAboutKey(request, nw::Word(L"SshAskTitle", nw::Wide(nw_snapshot_ssh_request_key_name(raw))), hstring{ body });
            }
            break;
        }
    }

    winrt::fire_and_forget MainWindow::AskAboutKey(uint64_t request, hstring title, hstring body)
    {
        auto alive = get_strong();

        ContentDialog question;
        question.XamlRoot(Content().XamlRoot());
        question.Title(box_value(title));
        TextBlock says;
        says.Text(body);
        says.TextWrapping(TextWrapping::Wrap);
        says.IsTextSelectionEnabled(true);
        Automation::AutomationProperties::SetAutomationId(says, L"SshAskBody");
        question.Content(says);
        question.PrimaryButtonText(nw::Word(L"SshAllow"));
        question.CloseButtonText(nw::Word(L"SshDeny"));
        // Default to Deny so an accidental Enter press while switching windows cannot
        // approve key use.
        question.DefaultButton(ContentDialogButton::Close);
        // Forward the decision in Closing (same pattern as Ask()).
        question.Closing([this, request](ContentDialog const& sender, ContentDialogClosingEventArgs const& args)
        {
            if (m_keyQuestion == sender && m_core)
            {
                m_keyQuestion = nullptr;
                m_core->AnswerSshRequest(request, args.Result() == ContentDialogResult::Primary);
            }
        });

        m_keyQuestion = question;
        m_askedRequest = request;
        try
        {
            co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another ContentDialog is active; retry shortly.
            if (m_keyQuestion == question)
            {
                m_keyQuestion = nullptr;
            }
            LookAgainShortly();
            co_return;
        }
        if (m_core)
        {
            auto snapshot = m_core->Take();
            FollowConfirm(snapshot);
            FollowSshRequest(snapshot);
            FollowNotice(snapshot);
        }
    }

    void MainWindow::Update()
    {
        auto snapshot = m_core->Take();
        auto screen = snapshot.Screen();
        FollowConfirm(snapshot);
        FollowSshRequest(snapshot);
        FollowNotice(snapshot);

        // Search, Sync, and Lock are only shown when the vault is unlocked.
        auto isOpen = screen == NW_SCREEN_UNLOCKED;
        ShowSearch(isOpen);
        VaultActions().Visibility(isOpen ? Visibility::Visible : Visibility::Collapsed);
        if (isOpen)
        {
            if (Search().Text() != snapshot.Search())
            {
                Search().Text(snapshot.Search());
            }
            Search().IsEnabled(snapshot.Can(NW_COMMAND_FIND));
            SyncButton().IsEnabled(snapshot.Can(NW_COMMAND_SYNC));
            LockButton().IsEnabled(snapshot.Can(NW_COMMAND_LOCK));
        }

        if (m_isShowing && screen == m_shown)
        {
            return;
        }
        m_isShowing = true;
        m_shown = screen;
        if (!isOpen)
        {
            // Clear stale search text when leaving the unlocked vault.
            Search().Text(L"");
        }
        switch (screen)
        {
        case NW_SCREEN_LOGGED_OUT:
            Screen().Content(make<LoginPage>());
            break;
        case NW_SCREEN_LOCKED:
            Screen().Content(make<UnlockPage>());
            break;
        case NW_SCREEN_UNLOCKED:
            Screen().Content(make<VaultPage>());
            break;
        }
    }
}
