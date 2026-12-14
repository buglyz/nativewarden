#include "pch.h"
#include "SavePanel.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <microsoft.ui.xaml.window.h>
#include <winrt/Microsoft.UI.Input.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Windows.Graphics.h>
#include <winrt/Windows.System.h>

#include "AutoType.h"
#include "Desktop.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace nw
{
    namespace
    {
        // Panel width and min/max height in DIPs, of the client area that holds the content
        // (see PlaceClient). Height adapts to the visible rows.
        constexpr int Width = 340;
        constexpr int Least = 140;
        constexpr int Most = 320;
        constexpr int HeaderHeight = 40;
        // Fallback height increments used before the first XAML layout pass completes.
        constexpr int Line = 18;
        constexpr int Box = 44;

        // Returns true if `window` belongs to the current process.
        bool IsOwn(HWND window)
        {
            DWORD process = 0;
            GetWindowThreadProcessId(window, &process);
            return process == GetCurrentProcessId();
        }
    }

    SavePanel::SavePanel(std::shared_ptr<Core> core, std::function<void()> showEditor)
        : m_core(std::move(core)), m_showEditor(std::move(showEditor))
    {
    }

    SavePanel::~SavePanel()
    {
        // Close the window on teardown so it cannot keep the app process alive.
        m_isGoing = true;
        m_isShown = false;
        if (m_watch)
        {
            m_watch.Stop();
        }
        if (m_window)
        {
            m_window.Close();
            m_window = nullptr;
        }
    }

    HWND SavePanel::Handle() const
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

    std::optional<RECT> SavePanel::Frame() const
    {
        if (!m_isShown)
        {
            return std::nullopt;
        }
        return ClientOf(Handle());
    }

    void SavePanel::Build()
    {
        m_window = Window{};
        m_window.Title(Word(L"SaveTitle"));
        // Always-on-top borderless dialog with acrylic backdrop, hidden from taskbar/Alt+Tab.
        auto presenter = Microsoft::UI::Windowing::OverlappedPresenter::CreateForDialog();
        presenter.IsAlwaysOnTop(true);
        presenter.SetBorderAndTitleBar(true, false);
        m_window.AppWindow().SetPresenter(presenter);
        m_window.AppWindow().IsShownInSwitchers(false);
        m_window.SystemBackdrop(Media::DesktopAcrylicBackdrop{});
        // Prevent clicks from stealing focus from the browser window.
        KeepOutOfFront(Handle(), [this]
        {
            // If Windows still activates this panel, restore the previous foreground window.
            m_window.DispatcherQueue().TryEnqueue([this]
            {
                if (m_isShown && m_target && IsWindow(m_target) && GetForegroundWindow() == Handle())
                {
                    PutInFront(m_target);
                }
            });
        });
        m_window.AppWindow().Closing([this](auto&&, Microsoft::UI::Windowing::AppWindowClosingEventArgs const& args)
        {
            if (!m_isGoing)
            {
                args.Cancel(true);
                if (m_core)
                {
                    m_core->DismissSave();
                }
            }
        });

        Grid root;
        root.Padding(Thickness{ 16, 4, 12, 14 });
        root.VerticalAlignment(VerticalAlignment::Top);
        // Resize to exact measured height once XAML has loaded and applied control templates.
        root.Loaded([this](auto&&, auto&&)
        {
            m_isLoaded = true;
            Fit();
        });
        for (int rows = 0; rows < 5; ++rows)
        {
            RowDefinition row;
            row.Height(GridLengthHelper::Auto());
            root.RowDefinitions().Append(row);
        }

        // Draggable header bar with title and dismiss button.
        m_header = Grid{};
        m_header.Height(HeaderHeight);
        m_header.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        m_header.ColumnDefinitions().Append(narrow);
        m_title = TextBlock{};
        m_title.Style(Styled(L"FieldLabel"));
        m_title.TextTrimming(TextTrimming::CharacterEllipsis);
        m_title.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_title, L"SavePanelTitle");
        m_header.Children().Append(m_title);
        m_close = Button{};
        m_close.Style(Styled(L"PanelCloseButton"));
        FontIcon cross;
        cross.Glyph(L"\xE8BB");
        cross.FontSize(10);
        m_close.Content(cross);
        m_close.IsTabStop(false);
        AutomationProperties::SetAutomationId(m_close, L"SavePanelClose");
        AutomationProperties::SetName(m_close, Word(L"SaveNotNow"));
        ToolTipService::SetToolTip(m_close, box_value(Word(L"SaveNotNow")));
        m_close.Click([this](auto&&, auto&&)
        {
            if (m_core)
            {
                m_core->DismissSave();
            }
        });
        Grid::SetColumn(m_close, 1);
        m_header.Children().Append(m_close);
        m_header.SizeChanged([this](auto&&, auto&&) { SetDragRegion(); });
        root.Children().Append(m_header);

        // Site name, username (paired with a login icon badge), optional update summary, and errors.
        StackPanel said;
        said.Spacing(6);
        said.Margin(Thickness{ 0, 2, 4, 12 });
        Grid identity;
        identity.ColumnSpacing(10);
        ColumnDefinition badgeCol;
        badgeCol.Width(GridLengthHelper::Auto());
        identity.ColumnDefinitions().Append(badgeCol);
        identity.ColumnDefinitions().Append(ColumnDefinition{});
        Border badge;
        badge.Width(32);
        badge.Height(32);
        badge.CornerRadius(winrt::Microsoft::UI::Xaml::CornerRadius{ 8, 8, 8, 8 });
        badge.Background(Tile(NW_ITEM_KIND_LOGIN));
        badge.VerticalAlignment(VerticalAlignment::Center);
        FontIcon badgeIcon;
        badgeIcon.Glyph(Glyph(NW_ITEM_KIND_LOGIN));
        badgeIcon.FontSize(15);
        badgeIcon.Foreground(Media::SolidColorBrush{ Windows::UI::Color{ 255, 255, 255, 255 } });
        badge.Child(badgeIcon);
        identity.Children().Append(badge);
        StackPanel names;
        names.Spacing(1);
        names.VerticalAlignment(VerticalAlignment::Center);
        m_site = TextBlock{};
        m_site.Style(Styled(L"BodyStrongTextBlockStyle"));
        m_site.TextWrapping(TextWrapping::NoWrap);
        m_site.TextTrimming(TextTrimming::CharacterEllipsis);
        AutomationProperties::SetAutomationId(m_site, L"SavePanelSite");
        names.Children().Append(m_site);
        m_username = TextBlock{};
        m_username.Style(Styled(L"BodyTextBlockStyle"));
        m_username.TextWrapping(TextWrapping::NoWrap);
        m_username.TextTrimming(TextTrimming::CharacterEllipsis);
        AutomationProperties::SetAutomationId(m_username, L"SavePanelUsername");
        names.Children().Append(m_username);
        Grid::SetColumn(names, 1);
        identity.Children().Append(names);
        said.Children().Append(identity);
        m_what = TextBlock{};
        m_what.Style(Styled(L"FieldLabel"));
        m_what.TextWrapping(TextWrapping::Wrap);
        m_what.MaxLines(2);
        m_what.TextTrimming(TextTrimming::CharacterEllipsis);
        m_what.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_what, L"SavePanelWhat");
        said.Children().Append(m_what);
        // Cap server errors to three lines with the full message available on hover.
        m_problem = TextBlock{};
        m_problem.Style(Styled(L"FieldProblem"));
        m_problem.TextWrapping(TextWrapping::Wrap);
        m_problem.MaxLines(3);
        m_problem.TextTrimming(TextTrimming::CharacterEllipsis);
        m_problem.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_problem, L"SavePanelProblem");
        said.Children().Append(m_problem);
        Grid::SetRow(said, 1);
        root.Children().Append(said);

        // Master password input shown when updating a reprompt-protected login.
        // This is the only case where the panel may take focus (see Show()).
        m_asking = StackPanel{};
        m_asking.Spacing(4);
        m_asking.Margin(Thickness{ 0, 0, 4, 12 });
        m_asking.Visibility(Visibility::Collapsed);
        m_password = PasswordBox{};
        m_password.PlaceholderText(Word(L"SaveMasterPassword"));
        AutomationProperties::SetAutomationId(m_password, L"SavePanelPassword");
        AutomationProperties::SetName(m_password, Word(L"SaveMasterPassword"));
        m_password.PasswordChanged([this](auto&&, auto&&)
        {
            if (!m_isShown)
            {
                return;
            }
            EnableSaving();
            // Notify the core on each keystroke so the offer timeout resets while typing.
            if (m_core && m_asks)
            {
                m_core->AttendSave(m_offer);
            }
        });
        m_password.KeyDown([this](auto&&, Input::KeyRoutedEventArgs const& args)
        {
            if (args.Key() == Windows::System::VirtualKey::Enter)
            {
                args.Handled(true);
                Save();
            }
        });
        m_asking.Children().Append(m_password);
        m_wrong = TextBlock{};
        m_wrong.Style(Styled(L"FieldProblem"));
        m_wrong.Text(Word(L"SaveWrongPassword"));
        m_wrong.TextWrapping(TextWrapping::Wrap);
        m_wrong.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_wrong, L"SavePanelWrong");
        m_asking.Children().Append(m_wrong);
        Grid::SetRow(m_asking, 2);
        root.Children().Append(m_asking);

        Border rule;
        rule.Style(Styled(L"FieldDivider"));
        rule.Margin(Thickness{ 0, 0, 4, 10 });
        Grid::SetRow(rule, 3);
        root.Children().Append(rule);

        // Action bar: optional Never button on the left; busy indicator, optional Edit
        // button, and primary Save/Update button on the right.
        Grid buttons;
        buttons.ColumnSpacing(8);
        buttons.Margin(Thickness{ 0, 0, 4, 0 });
        for (int column = 0; column < 5; ++column)
        {
            ColumnDefinition part;
            part.Width(column == 1 ? GridLengthHelper::FromValueAndType(1, GridUnitType::Star) : GridLengthHelper::Auto());
            buttons.ColumnDefinitions().Append(part);
        }
        auto other = [](wchar_t const* word, wchar_t const* tip, wchar_t const* id)
        {
            Button made;
            made.Content(box_value(Word(word)));
            // Keep buttons out of tab order; only the master password field accepts focus.
            made.IsTabStop(false);
            made.Visibility(Visibility::Collapsed);
            AutomationProperties::SetAutomationId(made, id);
            ToolTipService::SetToolTip(made, box_value(Word(tip)));
            return made;
        };
        m_never = other(L"SaveNever", L"SaveNeverTip", L"SavePanelNever");
        m_never.Click([this](auto&&, auto&&)
        {
            if (m_isShown && m_core && !m_isSaving)
            {
                m_core->NeverSaveTyped(m_offer);
            }
        });
        buttons.Children().Append(m_never);
        m_busy = ProgressRing{};
        m_busy.Width(16);
        m_busy.Height(16);
        m_busy.IsActive(false);
        m_busy.Visibility(Visibility::Collapsed);
        m_busy.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_busy, L"SavePanelBusy");
        Grid::SetColumn(m_busy, 2);
        buttons.Children().Append(m_busy);
        m_edit = other(L"SaveEdit", L"SaveEditTip", L"SavePanelEdit");
        m_edit.Click([this](auto&&, auto&&)
        {
            // Open the offered login in the main window's editor and bring it forward.
            if (m_isShown && m_core && !m_isSaving && m_core->EditTyped(m_offer) && m_showEditor)
            {
                m_showEditor();
            }
        });
        Grid::SetColumn(m_edit, 3);
        buttons.Children().Append(m_edit);
        m_save = Button{};
        m_save.Style(Styled(L"AccentButtonStyle"));
        m_save.MinWidth(76);
        // Keep out of tab order; pressing Enter in the password box invokes Save().
        m_save.IsTabStop(false);
        AutomationProperties::SetAutomationId(m_save, L"SavePanelSave");
        m_save.Click([this](auto&&, auto&&) { Save(); });
        Grid::SetColumn(m_save, 4);
        buttons.Children().Append(m_save);
        Grid::SetRow(buttons, 4);
        root.Children().Append(buttons);

        m_window.Content(root);
        // Refit height whenever dynamic rows change size (wrapped text or button layout).
        for (auto const& part : { m_what.as<FrameworkElement>(), m_problem.as<FrameworkElement>(), m_asking.as<FrameworkElement>(), m_save.as<FrameworkElement>() })
        {
            part.SizeChanged([this](auto&&, auto&&) { Fit(); });
        }

        m_watch = m_window.DispatcherQueue().CreateTimer();
        m_watch.Interval(std::chrono::milliseconds{ 250 });
        m_watch.Tick([this](auto&&, auto&&) { Look(); });
    }

    void SavePanel::SetDragRegion()
    {
        // Make the top header draggable, excluding the close button.
        auto root = m_window.Content().try_as<FrameworkElement>();
        if (!root || !root.XamlRoot())
        {
            return;
        }
        auto scale = root.XamlRoot().RasterizationScale();
        auto width = (m_header.ActualWidth() + 14 - m_close.ActualWidth()) * scale;
        Windows::Graphics::RectInt32 top{ 0, 0, static_cast<int32_t>(width > 0 ? width : 0), static_cast<int32_t>((HeaderHeight + 4) * scale) };
        auto source = Microsoft::UI::Input::InputNonClientPointerSource::GetForWindowId(m_window.AppWindow().Id());
        std::vector<Windows::Graphics::RectInt32> regions{ top };
        source.SetRegionRects(Microsoft::UI::Input::NonClientRegionKind::Caption, regions);
    }

    int SavePanel::Tall()
    {
        // Measure the root content constrained to the panel's width so wrapping matches the
        // rendered panel and respects system text scaling.
        auto wanted = 0;
        if (auto root = m_window.Content().try_as<FrameworkElement>())
        {
            try
            {
                root.Measure(Windows::Foundation::Size{ static_cast<float>(Width), std::numeric_limits<float>::infinity() });
                wanted = static_cast<int>(std::ceil(root.DesiredSize().Height));
            }
            catch (hresult_error const&)
            {
                wanted = 0;
            }
        }
        // Before the first load pass, DesiredSize can under-report; enforce a floor based
        // on the visible rows.
        if (!m_isLoaded || wanted <= 0)
        {
            auto reckoned = Least
                + (m_what.Visibility() == Visibility::Visible ? Line : 0)
                + (m_problem.Visibility() == Visibility::Visible ? Line : 0)
                + (m_asking.Visibility() == Visibility::Visible ? Box : 0)
                + (m_wrong.Visibility() == Visibility::Visible ? Line : 0);
            wanted = (std::max)(wanted, reckoned);
        }
        return std::clamp(wanted, Least, Most);
    }

    void SavePanel::Fit()
    {
        if (!m_window || !m_isShown)
        {
            return;
        }
        // Keep the top-left corner fixed and adjust height downward.
        auto dots = static_cast<int>(GetDpiForWindow(Handle()));
        auto width = MulDiv(Width, dots, 96);
        auto height = MulDiv(Tall(), dots, 96);
        auto client = ClientOf(Handle());
        if (client.right - client.left != width || client.bottom - client.top != height)
        {
            PlaceClient(m_window.AppWindow(), Handle(), RECT{ client.left, client.top, client.left + width, client.top + height });
        }
    }

    void SavePanel::Show(Snapshot const& snapshot, std::optional<RECT> const& taken)
    {
        if (!m_window)
        {
            Build();
        }
        auto offer = snapshot.SaveOffer();
        auto isAnother = offer != m_offer || !m_isShown;
        m_offer = offer;

        auto isUpdate = snapshot.SaveKind() == NW_SAVE_KIND_UPDATE;
        auto site = snapshot.SaveSite();
        m_title.Text(Word(isUpdate ? L"SaveAskUpdate" : L"SaveAskNew"));
        m_site.Text(site);
        // Show the submitted username, or a muted placeholder if none was provided.
        auto username = snapshot.SaveUsername();
        m_username.Style(Styled(username ? L"BodyTextBlockStyle" : L"FieldAbsent"));
        m_username.Text(username ? hstring{ *username } : Word(L"SaveNoUsername"));
        auto login = snapshot.SaveLogin();
        // If updating a reprompt-protected login, show the master password field and allow
        // the panel to activate when the user clicks into it.
        m_asks = isUpdate && snapshot.SaveAsksPassword();
        LetInFront(Handle(), m_asks);
        m_isSaving = snapshot.SaveSaving();
        if (isAnother || !m_asks)
        {
            // Clear any password typed for a previous offer.
            m_password.Password(L"");
        }
        m_what.Text(isUpdate ? Word(m_asks ? L"SaveHasAnotherAsks" : L"SaveHasAnother", login.empty() ? site : login) : hstring{});
        m_what.MaxLines(m_asks ? 3 : 2);
        m_what.Visibility(isUpdate ? Visibility::Visible : Visibility::Collapsed);
        auto problem = snapshot.SaveProblem();
        // Show wrong-password errors directly under the password box and clear it for retry;
        // show all other errors in the main error area.
        auto wasWrong = m_asks && problem == NW_PROBLEM_WRONG_PASSWORD && !m_isSaving;
        if (wasWrong && m_wrong.Visibility() != Visibility::Visible)
        {
            m_password.Password(L"");
        }
        m_wrong.Visibility(wasWrong ? Visibility::Visible : Visibility::Collapsed);
        m_asking.Visibility(m_asks ? Visibility::Visible : Visibility::Collapsed);
        m_password.IsEnabled(!m_isSaving);
        auto wentWrong = problem != NW_PROBLEM_NONE && !wasWrong;
        auto detail = snapshot.SaveProblemDetail();
        m_problem.Text(wentWrong ? Word(L"SaveNotSaved", Summary(problem)) : hstring{});
        ToolTipService::SetToolTip(m_problem, wentWrong && !detail.empty() ? box_value(hstring{ detail }) : nullptr);
        m_problem.Visibility(wentWrong ? Visibility::Visible : Visibility::Collapsed);
        // Edit and Never actions are controlled by the core (enabled for new logins).
        m_edit.Visibility(snapshot.SaveCanEdit() ? Visibility::Visible : Visibility::Collapsed);
        m_never.Visibility(snapshot.SaveCanNever() ? Visibility::Visible : Visibility::Collapsed);
        // Disable Save and show spinner while saving.
        m_save.Content(box_value(Word(isUpdate ? L"SaveUpdate" : L"SaveSave")));
        EnableSaving();
        m_busy.IsActive(m_isSaving);
        m_busy.Visibility(m_isSaving ? Visibility::Visible : Visibility::Collapsed);

        if (isAnother)
        {
            if (auto at = PlaceBeside(snapshot.SaveNear(), taken, Width, Tall(), Handle()))
            {
                PlaceClient(m_window.AppWindow(), Handle(), *at);
            }
        }
        else
        {
            Fit();
        }
        if (!m_isShown)
        {
            m_isShown = true;
            // Show without activating.
            m_window.AppWindow().Show(false);
            m_watch.Start();
        }
        Look();
    }

    void SavePanel::Hide()
    {
        if (!m_isShown)
        {
            return;
        }
        // If this panel took focus for master password entry, restore the previous window.
        auto back = GetForegroundWindow() == Handle() && m_target && IsWindow(m_target) ? m_target : nullptr;
        m_isShown = false;
        m_offer = 0;
        m_asks = false;
        m_isSaving = false;
        m_target = nullptr;
        m_watch.Stop();
        m_busy.IsActive(false);
        // Clear the password input and disallow activation while hidden.
        m_password.Password(L"");
        m_wrong.Visibility(Visibility::Collapsed);
        LetInFront(Handle(), false);
        m_window.AppWindow().Hide();
        if (back)
        {
            PutInFront(back);
        }
    }

    void SavePanel::EnableSaving()
    {
        // Enable Save only when idle and (if required) a master password has been entered.
        m_save.IsEnabled(!m_isSaving && (!m_asks || !m_password.Password().empty()));
    }

    void SavePanel::Save()
    {
        if (!m_isShown || !m_core || m_isSaving)
        {
            return;
        }
        if (!m_asks)
        {
            m_core->SaveTyped(m_offer);
            return;
        }
        // Require a non-empty password; the core verifies whether it matches.
        auto typed = m_password.Password();
        if (typed.empty())
        {
            return;
        }
        m_core->SaveTyped(m_offer, std::wstring_view{ typed });
    }

    void SavePanel::Look()
    {
        if (!m_isShown)
        {
            return;
        }
        // Remember the active external window; ignore our own windows.
        auto front = GetForegroundWindow();
        if (front && front != Handle() && !IsOwn(front))
        {
            m_target = front;
        }
        if (m_target && !IsWindow(m_target))
        {
            m_target = nullptr;
        }
    }
}
