#include "pch.h"
#include "TypingPanel.h"

#include <microsoft.ui.xaml.window.h>
#include <shellscalingapi.h>
#include <winrt/Microsoft.UI.Input.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Windows.Graphics.h>

#include "AutoType.h"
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
        // Panel layout dimensions in DIPs, of the client area that holds the content (see PlaceClient).
        constexpr int Width = 368;
        constexpr int HeaderHeight = 42;
        constexpr int RowHeight = 56;
        // Vertical padding around the field rows (including header divider).
        constexpr int Margins = 28;
        // Extra height reserved when optional footer messages are visible.
        constexpr int HintHeight = 44;
        constexpr int RememberedHeight = 40;
        // Delay (ms) before showing the "switch back to target window" hint.
        constexpr ULONGLONG SaidAfter = 400;

        // Placeholder dots for concealed field values.
        constexpr wchar_t Concealed[] = L"••••••••";
    }

    TypingPanel::TypingPanel(std::shared_ptr<Core> core) : m_core(std::move(core))
    {
    }

    TypingPanel::~TypingPanel()
    {
        // Close the window on teardown so it cannot keep the app process alive.
        m_isGoing = true;
        m_isShown = false;
        ListenForFieldShortcuts({}, nullptr);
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

    HWND TypingPanel::Handle() const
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

    void TypingPanel::Build()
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
        // Prevent clicks from stealing focus from the target window.
        KeepOutOfFront(Handle(), [this]
        {
            // If Windows still activates this panel, restore the target window on the next
            // tick after activation finishes so focus isn't lost altogether.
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
                    m_core->TypingCancel();
                }
            }
        });

        Grid root;
        root.Padding(Thickness{ 16, 6, 12, 14 });
        for (int rows = 0; rows < 5; ++rows)
        {
            RowDefinition row;
            row.Height(GridLengthHelper::Auto());
            root.RowDefinitions().Append(row);
        }
        AutomationProperties::SetAutomationId(root, L"TypingPanel");

        // Draggable header bar with login name and close button.
        m_header = Grid{};
        m_header.Height(HeaderHeight);
        m_header.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        m_header.ColumnDefinitions().Append(narrow);
        m_login = TextBlock{};
        m_login.Style(Styled(L"BodyStrongTextBlockStyle"));
        m_login.TextTrimming(TextTrimming::CharacterEllipsis);
        m_login.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_login, L"TypingPanelLogin");
        m_header.Children().Append(m_login);
        m_close = Button{};
        m_close.Style(Styled(L"PanelCloseButton"));
        FontIcon cross;
        cross.Glyph(L"");
        cross.FontSize(10);
        m_close.Content(cross);
        m_close.IsTabStop(false);
        AutomationProperties::SetAutomationId(m_close, L"TypingPanelClose");
        AutomationProperties::SetName(m_close, Word(L"TypingPanelClose"));
        ToolTipService::SetToolTip(m_close, box_value(Word(L"TypingPanelClose")));
        m_close.Click([this](auto&&, auto&&)
        {
            if (m_core)
            {
                m_core->TypingCancel();
            }
        });
        Grid::SetColumn(m_close, 1);
        m_header.Children().Append(m_close);
        m_header.SizeChanged([this](auto&&, auto&&) { SetDragRegion(); });
        root.Children().Append(m_header);

        Border headerRule;
        headerRule.Style(Styled(L"FieldDivider"));
        headerRule.Margin(Thickness{ 0, 2, 4, 4 });
        Grid::SetRow(headerRule, 1);
        root.Children().Append(headerRule);

        m_rows = StackPanel{};
        m_rows.Spacing(0);
        Grid::SetRow(m_rows, 2);
        root.Children().Append(m_rows);

        // Shown while another window is in the foreground to explain why Type is disabled.
        m_hint = TextBlock{};
        m_hint.Style(Styled(L"FieldLabel"));
        m_hint.TextWrapping(TextWrapping::Wrap);
        m_hint.MaxLines(2);
        m_hint.TextTrimming(TextTrimming::CharacterEllipsis);
        m_hint.Margin(Thickness{ 0, 8, 4, 0 });
        m_hint.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_hint, L"TypingPanelHint");
        Grid::SetRow(m_hint, 3);
        root.Children().Append(m_hint);

        // Status message for "remember this window" when requested.
        m_remembered = TextBlock{};
        m_remembered.Style(Styled(L"FieldLabel"));
        m_remembered.TextWrapping(TextWrapping::Wrap);
        m_remembered.Margin(Thickness{ 0, 8, 4, 0 });
        m_remembered.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_remembered, L"TypingPanelRemembered");
        Grid::SetRow(m_remembered, 4);
        root.Children().Append(m_remembered);

        m_window.Content(root);

        m_watch = m_window.DispatcherQueue().CreateTimer();
        m_watch.Interval(std::chrono::milliseconds{ 250 });
        m_watch.Tick([this](auto&&, auto&&) { LookAtTarget(); });
    }

    void TypingPanel::SetDragRegion()
    {
        // Make the top header draggable, excluding the close button.
        auto root = m_window.Content().try_as<FrameworkElement>();
        if (!root || !root.XamlRoot())
        {
            return;
        }
        auto scale = root.XamlRoot().RasterizationScale();
        auto width = (m_header.ActualWidth() + 14 - m_close.ActualWidth()) * scale;
        Windows::Graphics::RectInt32 top{ 0, 0, static_cast<int32_t>(width > 0 ? width : 0), static_cast<int32_t>((HeaderHeight + 6) * scale) };
        auto source = Microsoft::UI::Input::InputNonClientPointerSource::GetForWindowId(m_window.AppWindow().Id());
        std::vector<Windows::Graphics::RectInt32> regions{ top };
        source.SetRegionRects(Microsoft::UI::Input::NonClientRegionKind::Caption, regions);
    }

    void TypingPanel::Place(bool isBeside)
    {
        // Place to the right or left of the target window (or top-right of the work area),
        // or resize in place when updating content so manual dragging is preserved.
        auto on = isBeside ? (m_target && IsWindow(m_target) ? m_target : GetForegroundWindow()) : Handle();
        auto monitor = MonitorFromWindow(on, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO described{};
        described.cbSize = sizeof(described);
        if (!GetMonitorInfoW(monitor, &described))
        {
            return;
        }
        UINT across = 96;
        UINT down = 96;
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &across, &down);
        auto rows = static_cast<int>(m_listed.size());
        auto width = MulDiv(Width, static_cast<int>(across), 96);
        auto says = m_remembered && m_remembered.Visibility() == Visibility::Visible ? RememberedHeight : 0;
        auto hints = m_hint && m_hint.Visibility() == Visibility::Visible ? HintHeight : 0;
        auto height = MulDiv(HeaderHeight + rows * RowHeight + Margins + says + hints, static_cast<int>(down), 96);
        auto gap = MulDiv(10, static_cast<int>(across), 96);
        auto const& area = described.rcWork;
        height = (std::min)(height, static_cast<int>(area.bottom - area.top));
        if (!isBeside)
        {
            auto at = ClientOf(Handle());
            PlaceClient(m_window.AppWindow(), Handle(), RECT{ at.left, at.top, at.left + width, at.top + height });
            return;
        }
        RECT beside{};
        auto left = area.right - width - gap;
        auto top = area.top + gap;
        if (m_target && GetWindowRect(m_target, &beside))
        {
            top = std::clamp(static_cast<int>(beside.top), static_cast<int>(area.top), static_cast<int>(area.bottom) - height);
            if (beside.right + gap + width <= area.right)
            {
                left = beside.right + gap;
            }
            else if (beside.left - gap - width >= area.left)
            {
                left = beside.left - gap - width;
            }
        }
        PlaceClient(m_window.AppWindow(), Handle(), RECT{ left, top, left + width, top + height });
    }

    void TypingPanel::ShowFields(Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto count = nw_snapshot_typing_field_count(raw);
        // Build row labels, displayed values, and per-field hotkeys.
        std::vector<std::wstring> listed;
        std::vector<std::pair<std::wstring, std::wstring>> rows;
        std::vector<uint32_t> shortcuts;
        for (size_t at = 0; at < count; ++at)
        {
            std::wstring label;
            switch (nw_snapshot_typing_field_kind(raw, at))
            {
            case NW_TYPED_FIELD_USERNAME: label = Word(L"TypingFieldUsername"); break;
            case NW_TYPED_FIELD_PASSWORD: label = Word(L"TypingFieldPassword"); break;
            case NW_TYPED_FIELD_CODE: label = Word(L"TypingFieldCode"); break;
            default: label = Wide(nw_snapshot_typing_field_label(raw, at)); break;
            }
            auto shown = nw_snapshot_typing_field_shown(raw, at);
            auto value = shown ? Wide(shown) : std::wstring{ Concealed };
            // Include the field hotkey in the signature so changes trigger a rebuild.
            auto shortcut = m_core->TypingFieldShortcut(at);
            shortcuts.push_back(shortcut);
            listed.push_back(label + L"\n" + value + L"\n" + std::to_wstring(shortcut));
            rows.emplace_back(std::move(label), std::move(value));
        }
        if (listed == m_listed && m_buttons.size() == count)
        {
            return;
        }
        m_listed = std::move(listed);
        m_rows.Children().Clear();
        m_buttons.clear();
        // Register temporary hotkeys for the listed fields; omit hotkey labels for any
        // that Windows couldn't register.
        auto given = ListenForFieldShortcuts(shortcuts, [this](size_t at) { Type(at); });
        for (size_t at = 0; at < count; ++at)
        {
            auto const& [label, value] = rows[at];
            auto number = std::to_wstring(at);
            if (at > 0)
            {
                Border divider;
                divider.Style(Styled(L"FieldDivider"));
                divider.Margin(Thickness{ 0, 0, 4, 0 });
                m_rows.Children().Append(divider);
            }
            Grid row;
            row.MinHeight(RowHeight - 2);
            row.Padding(Thickness{ 0, 4, 4, 4 });
            row.ColumnSpacing(10);
            row.ColumnDefinitions().Append(ColumnDefinition{});
            for (int more = 0; more < 2; ++more)
            {
                ColumnDefinition narrow;
                narrow.Width(GridLengthHelper::Auto());
                row.ColumnDefinitions().Append(narrow);
            }
            // Display the registered keyboard shortcut beside the row in a subtle keycap badge.
            if (at < given.size() && given[at])
            {
                TextBlock keys;
                keys.Text(ShortcutWords(shortcuts[at]));
                keys.Style(Styled(L"FieldLabel"));
                keys.VerticalAlignment(VerticalAlignment::Center);
                AutomationProperties::SetAutomationId(keys, hstring{ L"TypingFieldKey" + number });
                Border cap;
                cap.Style(Styled(L"KeycapBadge"));
                cap.Child(keys);
                Grid::SetColumn(cap, 1);
                row.Children().Append(cap);
            }
            StackPanel texts;
            texts.VerticalAlignment(VerticalAlignment::Center);
            TextBlock called;
            called.Text(label);
            called.Style(Styled(L"FieldLabel"));
            called.TextTrimming(TextTrimming::CharacterEllipsis);
            AutomationProperties::SetAutomationId(called, hstring{ L"TypingFieldLabel" + number });
            texts.Children().Append(called);
            TextBlock holds;
            holds.Text(value);
            holds.TextTrimming(TextTrimming::CharacterEllipsis);
            AutomationProperties::SetAutomationId(holds, hstring{ L"TypingFieldValue" + number });
            texts.Children().Append(holds);
            row.Children().Append(texts);
            Button type;
            type.Content(box_value(Word(L"TypingType")));
            type.VerticalAlignment(VerticalAlignment::Center);
            // Keep out of tab order since this panel never takes keyboard focus.
            type.IsTabStop(false);
            AutomationProperties::SetAutomationId(type, hstring{ L"TypingType" + number });
            AutomationProperties::SetName(type, Word(L"TypingTypeNamed", label));
            type.Click([this, at](auto&&, auto&&) { Type(at); });
            Grid::SetColumn(type, 2);
            row.Children().Append(type);
            m_rows.Children().Append(row);
            m_buttons.push_back(type);
        }
    }

    void TypingPanel::Show(Snapshot const& snapshot, HWND target)
    {
        if (!m_window)
        {
            Build();
        }
        auto request = snapshot.TypingRequest();
        auto isAnother = request != m_request || !m_isShown;
        auto rowsBefore = m_listed.size();
        m_request = request;
        m_target = target;
        m_targetTitle = snapshot.TypingWindow();
        m_login.Text(Wide(nw_snapshot_typing_login(snapshot.get())));
        ShowFields(snapshot);
        // Show remember-window confirmation or error if requested (typing still works either way).
        auto raw = snapshot.get();
        auto saidBefore = m_remembered.Visibility() == Visibility::Visible;
        auto remembered = Wide(nw_snapshot_typing_remembered(raw));
        auto problem = nw_snapshot_typing_remember_problem(raw);
        if (!remembered.empty())
        {
            m_remembered.Text(Word(L"TypingRemembered", remembered));
        }
        else if (problem != NW_PROBLEM_NONE)
        {
            m_remembered.Text(Word(L"TypingNotRemembered", Summary(problem)));
        }
        auto says = !remembered.empty() || problem != NW_PROBLEM_NONE;
        m_remembered.Visibility(says ? Visibility::Visible : Visibility::Collapsed);
        if (isAnother)
        {
            // Reset the away-window hint for a new request.
            m_hint.Visibility(Visibility::Collapsed);
            m_awaySince = 0;
        }
        if (isAnother || rowsBefore != m_listed.size() || says != saidBefore)
        {
            Place(isAnother);
        }
        if (!m_isShown)
        {
            m_isShown = true;
            // Show without activating.
            m_window.AppWindow().Show(false);
            m_watch.Start();
        }
        LookAtTarget();
    }

    void TypingPanel::Hide()
    {
        if (!m_isShown)
        {
            return;
        }
        m_isShown = false;
        m_request = 0;
        m_target = nullptr;
        m_watch.Stop();
        // Unregister temporary field hotkeys while hidden.
        ListenForFieldShortcuts({}, nullptr);
        m_listed.clear();
        m_window.AppWindow().Hide();
    }

    void TypingPanel::LookAtTarget()
    {
        if (!m_isShown || !m_core)
        {
            return;
        }
        if (!m_target || !IsWindow(m_target))
        {
            // Target window closed; cancel the auto-type session.
            m_core->TypingCancel();
            return;
        }
        // Treat transient focus on this panel or null focus transitions as still targeting
        // the original window.
        auto front = GetForegroundWindow();
        m_isTargetInFront = front == m_target || front == Handle() || front == nullptr;
        for (auto const& type : m_buttons)
        {
            type.IsEnabled(m_isTargetInFront);
        }
        // After a brief grace period (so picker-to-target handoff doesn't flicker),
        // show a hint telling the user to refocus the target window.
        auto now = GetTickCount64();
        if (m_isTargetInFront)
        {
            m_awaySince = 0;
        }
        else if (m_awaySince == 0)
        {
            m_awaySince = now;
        }
        auto hints = !m_isTargetInFront && now - m_awaySince >= SaidAfter;
        if (hints)
        {
            m_hint.Text(Word(L"TypingPanelHint", m_targetTitle));
        }
        if (hints != (m_hint.Visibility() == Visibility::Visible))
        {
            m_hint.Visibility(hints ? Visibility::Visible : Visibility::Collapsed);
            Place(false);
        }
    }

    void TypingPanel::Type(size_t index)
    {
        // Only type when the original target window is active.
        LookAtTarget();
        if (!m_core || !m_target || !m_isTargetInFront)
        {
            return;
        }
        // Ensure the target window is foreground before taking and typing the secret.
        PutBackInFront(m_target, [core = m_core, request = m_request, target = m_target, index](bool isInFront)
        {
            if (!isInFront)
            {
                return;
            }
            if (auto text = core->TakeTyping(request, index))
            {
                TypeInto(target, std::move(*text), [](bool) {});
            }
        });
    }
}
