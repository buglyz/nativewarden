#include "pch.h"
#include "TypingPicker.h"

#include <microsoft.ui.xaml.window.h>
#include <shellscalingapi.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Windows.Graphics.h>
#include <winrt/Windows.System.h>

#include "Desktop.h"
#include "Words.h"

#pragma comment(lib, "shcore.lib")

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace nw
{
    namespace
    {
        // Dialog dimensions in DIPs for each auto-type stage, of the client area that holds the
        // content (see PlaceClient).
        constexpr int Width = 580;
        int HeightFor(NwTypingStage stage, bool remembers)
        {
            switch (stage)
            {
            case NW_TYPING_STAGE_PASSWORD: return 290;
            case NW_TYPING_STAGE_UNREACHABLE: return 230;
            // Extra vertical space when the "remember this window" controls are shown.
            default: return remembers ? 570 : 480;
            }
        }

        Visibility Shown(bool isShown)
        {
            return isShown ? Visibility::Visible : Visibility::Collapsed;
        }

        bool IsTicked(CheckBox const& box)
        {
            auto ticked = box.IsChecked();
            return ticked && ticked.Value();
        }
    }

    TypingPicker::TypingPicker(std::shared_ptr<Core> core) : m_core(std::move(core))
    {
        // Dismiss and cancel if the user switches to another application.
        m_whenLeft = WhenLeft([this]
        {
            if (m_isShown)
            {
                Cancel();
            }
        });
    }

    TypingPicker::~TypingPicker()
    {
        NoLongerWhenLeft(m_whenLeft);
        // Close the window on teardown so a hidden picker cannot keep the process alive.
        m_isGoing = true;
        m_isShown = false;
        if (m_window)
        {
            m_window.Close();
            m_window = nullptr;
        }
    }

    HWND TypingPicker::Handle() const
    {
        HWND handle = nullptr;
        if (m_window)
        {
            if (auto native = m_window.try_as<::IWindowNative>())
            {
                native->get_WindowHandle(&handle);
            }
        }
        return handle;
    }

    void TypingPicker::Build()
    {
        m_window = Window{};
        m_window.Title(Word(L"TypingTitle"));
        // Always-on-top borderless dialog with acrylic backdrop, hidden from taskbar/Alt+Tab.
        auto presenter = Microsoft::UI::Windowing::OverlappedPresenter::CreateForDialog();
        presenter.IsAlwaysOnTop(true);
        presenter.SetBorderAndTitleBar(true, false);
        m_window.AppWindow().SetPresenter(presenter);
        m_window.AppWindow().IsShownInSwitchers(false);
        m_window.SystemBackdrop(Media::DesktopAcrylicBackdrop{});
        // Hide instead of destroying on system close so the window can be reused.
        m_window.AppWindow().Closing([this](auto&&, Microsoft::UI::Windowing::AppWindowClosingEventArgs const& args)
        {
            if (!m_isGoing)
            {
                args.Cancel(true);
                Cancel();
            }
        });

        Grid root;
        root.Padding(Thickness{ 20, 18, 20, 18 });
        root.RowSpacing(12);
        for (auto height : { GridLengthHelper::Auto(), GridLengthHelper::Auto(), GridLength{ 1, GridUnitType::Star }, GridLengthHelper::Auto() })
        {
            RowDefinition row;
            row.Height(height);
            root.RowDefinitions().Append(row);
        }

        // Dialog title and target window subtitle.
        StackPanel heading;
        heading.Spacing(2);
        TextBlock title;
        title.Text(Word(L"TypingTitle"));
        title.Style(Styled(L"SubtitleTextBlockStyle"));
        heading.Children().Append(title);
        m_into = TextBlock{};
        m_into.Style(Styled(L"FieldLabel"));
        m_into.TextTrimming(TextTrimming::CharacterEllipsis);
        AutomationProperties::SetAutomationId(m_into, L"TypingInto");
        heading.Children().Append(m_into);
        root.Children().Append(heading);

        // Optional warning banner (for example, auto-typing into a browser window).
        m_caution = InfoBar{};
        m_caution.Severity(InfoBarSeverity::Warning);
        m_caution.IsClosable(false);
        AutomationProperties::SetAutomationId(m_caution, L"TypingCaution");
        Grid::SetRow(m_caution, 1);
        root.Children().Append(m_caution);

        // Login chooser: search box and matching login list.
        m_choosing = Grid{};
        m_choosing.RowSpacing(8);
        RowDefinition searchRow;
        searchRow.Height(GridLengthHelper::Auto());
        m_choosing.RowDefinitions().Append(searchRow);
        m_choosing.RowDefinitions().Append(RowDefinition{});
        for (int more = 0; more < 2; ++more)
        {
            RowDefinition under;
            under.Height(GridLengthHelper::Auto());
            m_choosing.RowDefinitions().Append(under);
        }
        m_search = TextBox{};
        m_search.PlaceholderText(Word(L"TypingSearch"));
        AutomationProperties::SetAutomationId(m_search, L"TypingSearch");
        AutomationProperties::SetName(m_search, Word(L"TypingSearch"));
        m_search.TextChanged([this](auto&&, auto&&)
        {
            if (!m_isDrawing && m_core)
            {
                m_core->TypingSearch(m_search.Text());
            }
        });
        m_choosing.Children().Append(m_search);
        m_logins = ListView{};
        m_logins.SelectionMode(ListViewSelectionMode::Single);
        AutomationProperties::SetAutomationId(m_logins, L"TypingLogins");
        AutomationProperties::SetName(m_logins, Word(L"TypingLogins"));
        m_logins.DoubleTapped([this](auto&&, auto&&) { Choose(); });
        Grid::SetRow(m_logins, 1);
        m_choosing.Children().Append(m_logins);
        m_empty = TextBlock{};
        m_empty.Style(Styled(L"FieldLabel"));
        m_empty.TextWrapping(TextWrapping::Wrap);
        m_empty.HorizontalAlignment(HorizontalAlignment::Center);
        m_empty.VerticalAlignment(VerticalAlignment::Center);
        m_empty.HorizontalTextAlignment(TextAlignment::Center);
        AutomationProperties::SetAutomationId(m_empty, L"TypingEmpty");
        Grid::SetRow(m_empty, 1);
        m_choosing.Children().Append(m_empty);

        // Optional "remember this window" checkbox and editable match pattern.
        m_remembering = StackPanel{};
        m_remembering.Spacing(6);
        m_remember = CheckBox{};
        m_remember.Content(box_value(Word(L"TypingRemember")));
        AutomationProperties::SetAutomationId(m_remember, L"TypingRemember");
        auto follow = [this](auto&&, auto&&) { m_rememberWords.IsEnabled(IsTicked(m_remember)); };
        m_remember.Checked(follow);
        m_remember.Unchecked(follow);
        m_remembering.Children().Append(m_remember);
        m_rememberWords = TextBox{};
        m_rememberWords.IsEnabled(false);
        AutomationProperties::SetAutomationId(m_rememberWords, L"TypingRememberWords");
        AutomationProperties::SetName(m_rememberWords, Word(L"TypingRememberWords"));
        m_remembering.Children().Append(m_rememberWords);
        Grid::SetRow(m_remembering, 2);
        m_choosing.Children().Append(m_remembering);

        // Validation error for the match pattern.
        m_problem = InfoBar{};
        m_problem.Severity(InfoBarSeverity::Error);
        m_problem.IsClosable(false);
        AutomationProperties::SetAutomationId(m_problem, L"TypingProblem");
        Grid::SetRow(m_problem, 3);
        m_choosing.Children().Append(m_problem);
        Grid::SetRow(m_choosing, 2);
        root.Children().Append(m_choosing);

        // Master password reprompt stage.
        m_asking = StackPanel{};
        m_asking.Spacing(8);
        m_askedFor = TextBlock{};
        m_askedFor.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(m_askedFor, L"TypingAskedFor");
        m_asking.Children().Append(m_askedFor);
        m_masterPassword = PasswordBox{};
        m_masterPassword.PlaceholderText(Word(L"TypingMasterPassword"));
        AutomationProperties::SetAutomationId(m_masterPassword, L"TypingMasterPassword");
        AutomationProperties::SetName(m_masterPassword, Word(L"TypingMasterPassword"));
        m_asking.Children().Append(m_masterPassword);
        m_wrong = InfoBar{};
        m_wrong.Severity(InfoBarSeverity::Error);
        m_wrong.IsClosable(false);
        m_wrong.Message(Word(L"TypingWrong"));
        AutomationProperties::SetAutomationId(m_wrong, L"TypingWrong");
        m_asking.Children().Append(m_wrong);
        Grid::SetRow(m_asking, 2);
        root.Children().Append(m_asking);

        // Unreachable target window message (for example, an elevated process).
        m_unreachable = TextBlock{};
        m_unreachable.Text(Word(L"TypingUnreachable"));
        m_unreachable.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(m_unreachable, L"TypingUnreachable");
        Grid::SetRow(m_unreachable, 2);
        root.Children().Append(m_unreachable);

        // Action buttons: Choose / Submit and Cancel / Close.
        Grid buttons;
        buttons.ColumnSpacing(8);
        buttons.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        buttons.ColumnDefinitions().Append(narrow);
        StackPanel does;
        does.Orientation(Orientation::Horizontal);
        does.Spacing(8);
        auto button = [&does](wchar_t const* word, wchar_t const* id, bool isTheUsual)
        {
            Button made;
            made.Content(box_value(Word(word)));
            if (isTheUsual)
            {
                made.Style(Styled(L"AccentButtonStyle"));
            }
            AutomationProperties::SetAutomationId(made, id);
            does.Children().Append(made);
            return made;
        };
        m_choose = button(L"TypingChoose", L"TypingChoose", true);
        m_choose.Click([this](auto&&, auto&&) { Choose(); });
        m_submit = button(L"TypingSubmit", L"TypingSubmit", true);
        m_submit.Click([this](auto&&, auto&&) { GivePassword(); });
        buttons.Children().Append(does);
        m_cancel = Button{};
        AutomationProperties::SetAutomationId(m_cancel, L"TypingCancel");
        m_cancel.Click([this](auto&&, auto&&) { Cancel(); });
        Grid::SetColumn(m_cancel, 1);
        buttons.Children().Append(m_cancel);
        Grid::SetRow(buttons, 3);
        root.Children().Append(buttons);

        // Keyboard navigation across the picker: Escape cancels, Enter confirms, and
        // Up/Down move list selection while focus remains in the search box.
        root.PreviewKeyDown([this](auto&&, Input::KeyRoutedEventArgs const& args)
        {
            using Windows::System::VirtualKey;
            auto key = args.Key();
            if (key == VirtualKey::Escape)
            {
                args.Handled(true);
                Cancel();
                return;
            }
            // Let focused buttons handle Enter themselves.
            auto isOnButton = args.OriginalSource().try_as<Primitives::ButtonBase>() != nullptr;
            if (key == VirtualKey::Enter && !isOnButton)
            {
                args.Handled(true);
                switch (m_stage)
                {
                case NW_TYPING_STAGE_CHOOSE: Choose(); break;
                case NW_TYPING_STAGE_PASSWORD: GivePassword(); break;
                case NW_TYPING_STAGE_UNREACHABLE: Cancel(); break;
                default: break;
                }
                return;
            }
            if (m_stage != NW_TYPING_STAGE_CHOOSE)
            {
                return;
            }
            if (key == VirtualKey::Down || key == VirtualKey::Up)
            {
                args.Handled(true);
                MoveSelection(key == VirtualKey::Down ? 1 : -1);
            }
        });

        m_window.Content(root);
    }

    void TypingPicker::Place(HWND beside)
    {
        // Center horizontally in the upper third of the target window's monitor, DPI-scaled.
        auto monitor = MonitorFromWindow(beside && IsWindow(beside) ? beside : GetForegroundWindow(), MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO described{};
        described.cbSize = sizeof(described);
        if (!GetMonitorInfoW(monitor, &described))
        {
            return;
        }
        UINT across = 96;
        UINT down = 96;
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &across, &down);
        auto width = MulDiv(Width, static_cast<int>(across), 96);
        auto height = MulDiv(HeightFor(m_stage, !m_offered.empty()), static_cast<int>(down), 96);
        auto const& area = described.rcWork;
        width = (std::min)(width, static_cast<int>(area.right - area.left));
        height = (std::min)(height, static_cast<int>(area.bottom - area.top));
        auto left = area.left + (area.right - area.left - width) / 2;
        auto top = area.top + (area.bottom - area.top - height) / 3;
        PlaceClient(m_window.AppWindow(), Handle(), RECT{ left, top, left + width, top + height });
    }

    void TypingPicker::ShowLogins(Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto count = nw_snapshot_typing_login_count(raw);
        std::vector<std::wstring> ids;
        for (size_t at = 0; at < count; ++at)
        {
            ids.push_back(Wide(nw_snapshot_typing_login_id(raw, at)));
        }
        // Only rebuild list rows when the candidate IDs change, preserving selection.
        if (ids != m_ids || m_logins.Items().Size() != count)
        {
            m_ids = std::move(ids);
            m_logins.Items().Clear();
            for (size_t at = 0; at < count; ++at)
            {
                auto name = Wide(nw_snapshot_typing_login_name(raw, at));
                auto username = Wide(nw_snapshot_typing_login_username(raw, at));
                StackPanel texts;
                texts.Padding(Thickness{ 0, 6, 0, 6 });
                TextBlock called;
                called.Text(name);
                called.TextTrimming(TextTrimming::CharacterEllipsis);
                texts.Children().Append(called);
                if (!username.empty())
                {
                    TextBlock whose;
                    whose.Text(username);
                    // Muted secondary text that adapts automatically in high-contrast themes.
                    whose.Style(Styled(L"RowSecondLine"));
                    whose.TextTrimming(TextTrimming::CharacterEllipsis);
                    texts.Children().Append(whose);
                }
                ListViewItem row;
                row.Content(texts);
                AutomationProperties::SetName(row, name);
                AutomationProperties::SetAutomationId(row, L"TypingRow");
                m_logins.Items().Append(row);
            }
            m_logins.SelectedIndex(count > 0 ? 0 : -1);
        }
        auto isLookedFor = !Wide(nw_snapshot_typing_search(raw)).empty();
        m_empty.Text(Word(isLookedFor ? L"TypingNoneFound" : L"TypingNoneForWindow"));
        m_empty.Visibility(Shown(count == 0));
        m_logins.Visibility(Shown(count > 0));
        m_choose.IsEnabled(count > 0);
    }

    void TypingPicker::Show(Snapshot const& snapshot, HWND beside)
    {
        if (!m_window)
        {
            Build();
        }
        auto raw = snapshot.get();
        auto request = snapshot.TypingRequest();
        auto stage = snapshot.TypingStage();
        auto isAnother = request != m_request || !m_isShown;
        auto isAnotherStage = stage != m_stage;
        m_request = request;
        m_stage = stage;

        m_isDrawing = true;
        if (isAnother)
        {
            m_search.Text(L"");
            m_ids.clear();
            m_logins.Items().Clear();
            m_remember.IsChecked(false);
            m_offered.clear();
        }
        if (isAnother || isAnotherStage)
        {
            m_masterPassword.Password(L"");
        }
        m_into.Text(Word(L"TypingInto", snapshot.TypingWindow()));
        auto isChoosing = stage == NW_TYPING_STAGE_CHOOSE;
        auto isAsking = stage == NW_TYPING_STAGE_PASSWORD;
        auto isUnreachable = stage == NW_TYPING_STAGE_UNREACHABLE;

        auto caution = nw_snapshot_typing_caution(raw);
        auto hasCaution = isChoosing && caution != NW_TYPING_CAUTION_NONE;
        if (hasCaution)
        {
            m_caution.Message(Word(L"TypingCautionBrowser"));
        }
        m_caution.Visibility(Shown(hasCaution));
        m_caution.IsOpen(hasCaution);

        m_choosing.Visibility(Shown(isChoosing));
        m_asking.Visibility(Shown(isAsking));
        m_unreachable.Visibility(Shown(isUnreachable));
        m_choose.Visibility(Shown(isChoosing));
        m_submit.Visibility(Shown(isAsking));
        m_cancel.Content(box_value(Word(isUnreachable ? L"TypingClose" : L"TypingCancel")));
        if (isChoosing)
        {
            ShowLogins(snapshot);
            // Seed the match pattern once when first offered; preserve subsequent user edits.
            auto offered = Wide(nw_snapshot_typing_remember(raw));
            auto offers = !offered.empty();
            if (offers && offered != m_offered)
            {
                m_rememberWords.Text(offered);
            }
            auto offeredBefore = !m_offered.empty();
            m_offered = offered;
            m_remembering.Visibility(Shown(offers));
            if (offers != offeredBefore)
            {
                isAnotherStage = true;
            }
            // Show request-scoped validation errors (distinct from vault-level errors).
            auto problem = nw_snapshot_typing_remember_problem(raw);
            auto hasProblem = problem != NW_PROBLEM_NONE;
            if (hasProblem)
            {
                m_problem.Title(Summary(problem));
                m_problem.Message(Wide(nw_snapshot_typing_remember_problem_message(raw)));
            }
            m_problem.Visibility(Shown(hasProblem));
            m_problem.IsOpen(hasProblem);
        }
        if (isAsking)
        {
            m_askedFor.Text(Word(L"TypingAsksPassword", Wide(nw_snapshot_typing_login(raw))));
            auto isChecking = snapshot.Activity() == NW_ACTIVITY_VERIFYING;
            auto isWrong = nw_snapshot_typing_wrong(raw) && !isChecking;
            m_masterPassword.IsEnabled(!isChecking);
            m_submit.IsEnabled(!isChecking);
            if (isWrong && !m_wrong.IsOpen())
            {
                // Clear the incorrect password so the user can immediately retype it.
                m_masterPassword.Password(L"");
            }
            m_wrong.Visibility(Shown(isWrong));
            m_wrong.IsOpen(isWrong);
        }
        m_isDrawing = false;

        if (isAnother || isAnotherStage)
        {
            Place(beside);
        }
        if (!m_isShown)
        {
            m_isShown = true;
            m_window.Activate();
            PutInFront(Handle());
        }
        if (isAnother || isAnotherStage || (isAsking && m_wrong.IsOpen()))
        {
            GiveKeyboard();
        }
    }

    void TypingPicker::GiveKeyboard()
    {
        // Defer focus until after the current layout pass makes the target control visible.
        m_window.DispatcherQueue().TryEnqueue(Microsoft::UI::Dispatching::DispatcherQueuePriority::Low, [this]
        {
            if (!m_isShown)
            {
                return;
            }
            switch (m_stage)
            {
            case NW_TYPING_STAGE_CHOOSE: m_search.Focus(FocusState::Programmatic); break;
            case NW_TYPING_STAGE_PASSWORD: m_masterPassword.Focus(FocusState::Programmatic); break;
            default: m_cancel.Focus(FocusState::Programmatic); break;
            }
        });
    }

    void TypingPicker::Hide()
    {
        if (!m_isShown)
        {
            return;
        }
        m_isShown = false;
        m_request = 0;
        m_stage = NW_TYPING_STAGE_NONE;
        m_isDrawing = true;
        m_masterPassword.Password(L"");
        m_isDrawing = false;
        m_window.AppWindow().Hide();
    }

    void TypingPicker::MoveSelection(int by)
    {
        auto count = static_cast<int>(m_logins.Items().Size());
        if (count == 0)
        {
            return;
        }
        auto at = std::clamp(m_logins.SelectedIndex() + by, 0, count - 1);
        m_logins.SelectedIndex(at);
        m_logins.ScrollIntoView(m_logins.Items().GetAt(static_cast<uint32_t>(at)));
    }

    void TypingPicker::Choose()
    {
        auto at = m_logins.SelectedIndex();
        if (m_stage != NW_TYPING_STAGE_CHOOSE || at < 0 || static_cast<size_t>(at) >= m_ids.size() || !m_core)
        {
            return;
        }
        // Include the match pattern if "remember this window" is checked.
        std::optional<std::wstring> remember;
        if (!m_offered.empty() && IsTicked(m_remember))
        {
            remember = std::wstring{ m_rememberWords.Text() };
        }
        m_core->TypingChoose(m_ids[static_cast<size_t>(at)], remember);
    }

    void TypingPicker::GivePassword()
    {
        if (m_stage != NW_TYPING_STAGE_PASSWORD || !m_core || !m_masterPassword.IsEnabled())
        {
            return;
        }
        auto given = m_masterPassword.Password();
        if (!given.empty())
        {
            m_core->TypingPassword(given);
        }
    }

    void TypingPicker::Cancel()
    {
        if (m_core)
        {
            m_core->TypingCancel();
        }
    }
}
