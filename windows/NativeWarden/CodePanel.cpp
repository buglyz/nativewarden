#include "pch.h"
#include "CodePanel.h"

#include <microsoft.ui.xaml.window.h>
#include <winrt/Microsoft.UI.Input.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Documents.h>
#include <winrt/Windows.Graphics.h>

#include "AutoType.h"
#include "Clipboard.h"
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
        // Panel dimensions in DIPs, of the client area that holds the content (see PlaceClient).
        constexpr int Width = 344;
        constexpr int Height = 176;
        constexpr int HeaderHeight = 38;

        // Returns true if `window` belongs to the current process.
        bool IsOwn(HWND window)
        {
            DWORD process = 0;
            GetWindowThreadProcessId(window, &process);
            return process == GetCurrentProcessId();
        }
    }

    CodePanel::CodePanel(std::shared_ptr<Core> core) : m_core(std::move(core))
    {
    }

    CodePanel::~CodePanel()
    {
        // Close the panel explicitly so it doesn't keep the app alive on exit.
        m_isGoing = true;
        if (m_isShown)
        {
            ListenForFieldShortcuts({}, nullptr);
        }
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

    HWND CodePanel::Handle() const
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

    void CodePanel::Build()
    {
        m_window = Window{};
        m_window.Title(Word(L"CodeTitle"));
        // Always-on-top borderless dialog hidden from taskbar/Alt-Tab with acrylic backdrop.
        auto presenter = Microsoft::UI::Windowing::OverlappedPresenter::CreateForDialog();
        presenter.IsAlwaysOnTop(true);
        presenter.SetBorderAndTitleBar(true, false);
        m_window.AppWindow().SetPresenter(presenter);
        m_window.AppWindow().IsShownInSwitchers(false);
        m_window.SystemBackdrop(Media::DesktopAcrylicBackdrop{});
        // Prevent clicks from stealing focus away from the target app.
        KeepOutOfFront(Handle(), [this]
        {
            // If Windows activates this panel anyway, defer restoring focus to the
            // target window until the current activation completes.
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
                    m_core->DismissCode();
                }
            }
        });

        Grid root;
        root.Padding(Thickness{ 16, 4, 12, 14 });
        for (int rows = 0; rows < 4; ++rows)
        {
            RowDefinition row;
            row.Height(GridLengthHelper::Auto());
            root.RowDefinitions().Append(row);
        }
        AutomationProperties::SetAutomationId(root, L"CodePanel");

        // Header row: login name (also acts as the drag region) and close button.
        m_header = Grid{};
        m_header.Height(HeaderHeight);
        m_header.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        m_header.ColumnDefinitions().Append(narrow);
        m_login = TextBlock{};
        m_login.Style(Styled(L"FieldLabel"));
        m_login.TextTrimming(TextTrimming::CharacterEllipsis);
        m_login.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_login, L"CodePanelLogin");
        m_header.Children().Append(m_login);
        m_close = Button{};
        m_close.Style(Styled(L"PanelCloseButton"));
        FontIcon cross;
        cross.Glyph(L"\xE8BB");
        cross.FontSize(10);
        m_close.Content(cross);
        m_close.IsTabStop(false);
        AutomationProperties::SetAutomationId(m_close, L"CodePanelClose");
        AutomationProperties::SetName(m_close, Word(L"TypingPanelClose"));
        ToolTipService::SetToolTip(m_close, box_value(Word(L"TypingPanelClose")));
        m_close.Click([this](auto&&, auto&&)
        {
            if (m_core)
            {
                m_core->DismissCode();
            }
        });
        Grid::SetColumn(m_close, 1);
        m_header.Children().Append(m_close);
        m_header.SizeChanged([this](auto&&, auto&&) { SetDragRegion(); });
        root.Children().Append(m_header);

        // Code display using tabular numerals to prevent jitter, paired with seconds and countdown ring.
        Grid shown;
        shown.ColumnDefinitions().Append(ColumnDefinition{});
        for (int extra = 0; extra < 2; ++extra)
        {
            ColumnDefinition part;
            part.Width(GridLengthHelper::Auto());
            shown.ColumnDefinitions().Append(part);
        }
        shown.ColumnSpacing(8);
        shown.Margin(Thickness{ 0, 2, 4, 10 });
        m_code = TextBlock{};
        m_code.Style(Styled(L"TitleLargeTextBlockStyle"));
        Documents::Typography::SetNumeralAlignment(m_code, FontNumeralAlignment::Tabular);
        m_code.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_code, L"CodePanelCode");
        shown.Children().Append(m_code);
        m_seconds = TextBlock{};
        m_seconds.Style(Styled(L"FieldLabel"));
        Documents::Typography::SetNumeralAlignment(m_seconds, FontNumeralAlignment::Tabular);
        m_seconds.VerticalAlignment(VerticalAlignment::Center);
        Grid::SetColumn(m_seconds, 1);
        shown.Children().Append(m_seconds);
        m_left = ProgressRing{};
        m_left.IsIndeterminate(false);
        m_left.Width(24);
        m_left.Height(24);
        m_left.Minimum(0);
        m_left.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_left, L"CodePanelLeft");
        Grid::SetColumn(m_left, 2);
        shown.Children().Append(m_left);
        Grid::SetRow(shown, 1);
        root.Children().Append(shown);

        Border rule;
        rule.Style(Styled(L"FieldDivider"));
        rule.Margin(Thickness{ 0, 0, 4, 10 });
        Grid::SetRow(rule, 2);
        root.Children().Append(rule);

        // Action row: Copy on the left and Type on the right, each paired with its
        // global shortcut hint in a subtle keycap badge when registered.
        Grid buttons;
        buttons.ColumnSpacing(8);
        buttons.Margin(Thickness{ 0, 0, 4, 0 });
        for (int column = 0; column < 5; ++column)
        {
            ColumnDefinition part;
            part.Width(column == 2 ? GridLengthHelper::FromValueAndType(1, GridUnitType::Star) : GridLengthHelper::Auto());
            buttons.ColumnDefinitions().Append(part);
        }
        auto button = [this](wchar_t const* word, wchar_t const* id, NwCodeUse use)
        {
            Button made;
            made.Content(box_value(Word(word)));
            made.VerticalAlignment(VerticalAlignment::Center);
            // Non-activating panel; disable tab stops.
            made.IsTabStop(false);
            AutomationProperties::SetAutomationId(made, id);
            made.Click([this, use](auto&&, auto&&) { Use(use); });
            return made;
        };
        auto keycap = [](wchar_t const* id, TextBlock& textOut)
        {
            textOut = TextBlock{};
            textOut.Style(Styled(L"FieldLabel"));
            textOut.VerticalAlignment(VerticalAlignment::Center);
            textOut.Visibility(Visibility::Collapsed);
            AutomationProperties::SetAutomationId(textOut, id);
            Border cap;
            cap.Style(Styled(L"KeycapBadge"));
            cap.Child(textOut);
            cap.Visibility(Visibility::Collapsed);
            return cap;
        };
        m_copy = button(L"CodeCopy", L"CodePanelCopy", NW_CODE_USE_COPY);
        m_copyCap = keycap(L"CodePanelCopyKey", m_copyKeys);
        m_typeCap = keycap(L"CodePanelTypeKey", m_typeKeys);
        m_type = button(L"TypingType", L"CodePanelType", NW_CODE_USE_TYPE);
        Grid::SetColumn(m_copyCap, 1);
        Grid::SetColumn(m_typeCap, 3);
        Grid::SetColumn(m_type, 4);
        for (auto const& part : { m_copy.as<UIElement>(), m_copyCap.as<UIElement>(), m_typeCap.as<UIElement>(), m_type.as<UIElement>() })
        {
            buttons.Children().Append(part);
        }
        Grid::SetRow(buttons, 3);
        root.Children().Append(buttons);

        m_window.Content(root);

        m_watch = m_window.DispatcherQueue().CreateTimer();
        m_watch.Interval(std::chrono::milliseconds{ 250 });
        m_watch.Tick([this](auto&&, auto&&) { Look(); });
    }

    void CodePanel::SetDragRegion()
    {
        // Make the header draggable, excluding the close button.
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

    void CodePanel::Place(std::optional<RECT> const& fields, std::optional<RECT> const& taken)
    {
        // Place beside the filled fields (or the cursor if unknown), avoiding `taken`.
        if (auto at = PlaceBeside(fields, taken, Width, Height, Handle()))
        {
            PlaceClient(m_window.AppWindow(), Handle(), *at);
        }
    }

    std::optional<RECT> CodePanel::Frame() const
    {
        if (!m_isShown)
        {
            return std::nullopt;
        }
        return ClientOf(Handle());
    }

    void CodePanel::ShowCode()
    {
        auto code = m_core ? m_core->OfferedCode(m_offer) : std::nullopt;
        if (!code)
        {
            m_code.Text(L"");
            m_seconds.Text(L"");
            m_runsOut = 0;
            return;
        }
        // Format in two groups per core convention.
        m_code.Text(Core::Grouped(code->text));
        m_period = (std::max)(code->period, 1u);
        m_runsOut = GetTickCount64() + static_cast<uint64_t>(code->secondsLeft) * 1000;
        m_left.Maximum(m_period);
        m_left.Value(code->secondsLeft);
        m_seconds.Text(Word(L"SecondsLeft", std::to_wstring(code->secondsLeft)));
    }

    void CodePanel::Listen()
    {
        // Register global shortcuts while visible; hide any hint whose binding failed.
        std::vector<uint32_t> wanted{
            m_types ? m_core->CodeShortcut(NW_CODE_USE_TYPE) : 0,
            m_core->CodeShortcut(NW_CODE_USE_COPY),
        };
        if (wanted == m_listened)
        {
            return;
        }
        m_listened = wanted;
        auto given = ListenForFieldShortcuts(wanted, [this](size_t at)
        {
            Use(at == 0 ? NW_CODE_USE_TYPE : NW_CODE_USE_COPY);
        });
        auto write = [&](TextBlock const& keys, Border const& cap, size_t at, bool isOffered)
        {
            auto has = isOffered && at < given.size() && given[at] && wanted[at] != 0;
            keys.Text(has ? ShortcutWords(wanted[at]) : std::wstring{});
            keys.Visibility(has ? Visibility::Visible : Visibility::Collapsed);
            cap.Visibility(has ? Visibility::Visible : Visibility::Collapsed);
        };
        write(m_typeKeys, m_typeCap, 0, m_types);
        write(m_copyKeys, m_copyCap, 1, true);
    }

    void CodePanel::Show(Snapshot const& snapshot, std::optional<RECT> const& taken)
    {
        if (!m_window)
        {
            Build();
        }
        auto offer = snapshot.CodeOffer();
        auto isAnother = offer != m_offer || !m_isShown;
        m_offer = offer;
        m_types = snapshot.CodeTypes();
        m_login.Text(snapshot.CodeLogin());
        // Show the Type button only when auto-type is enabled by the core.
        m_type.Visibility(m_types ? Visibility::Visible : Visibility::Collapsed);
        Listen();
        if (isAnother)
        {
            ShowCode();
            Place(snapshot.CodeNear(), taken);
        }
        if (!m_isShown)
        {
            m_isShown = true;
            // Show without stealing focus.
            m_window.AppWindow().Show(false);
            m_watch.Start();
        }
        Look();
    }

    void CodePanel::Hide()
    {
        if (!m_isShown)
        {
            return;
        }
        m_isShown = false;
        m_offer = 0;
        m_target = nullptr;
        m_runsOut = 0;
        m_watch.Stop();
        // Release global shortcuts when hidden.
        ListenForFieldShortcuts({}, nullptr);
        m_listened.clear();
        // Clear the displayed code before hiding.
        m_code.Text(L"");
        m_window.AppWindow().Hide();
    }

    void CodePanel::Look()
    {
        if (!m_isShown || !m_core)
        {
            return;
        }
        // Track the last external foreground window as the auto-type target. Ignore
        // transient focus on this panel or an empty foreground handle.
        auto front = GetForegroundWindow();
        if (front && front != Handle() && !IsOwn(front))
        {
            m_target = front;
        }
        if (m_target && !IsWindow(m_target))
        {
            m_target = nullptr;
        }
        auto isThere = m_target && (front == m_target || front == Handle() || front == nullptr);
        m_type.IsEnabled(isThere);

        // Update the countdown ring and roll over to the next code when expired.
        auto now = GetTickCount64();
        if (m_runsOut == 0 || now >= m_runsOut)
        {
            ShowCode();
        }
        else
        {
            auto remaining = static_cast<double>(m_runsOut - now) / 1000.0;
            auto whole = static_cast<uint32_t>((m_runsOut - now + 999) / 1000);
            m_left.Value(remaining);
            m_seconds.Text(Word(L"SecondsLeft", std::to_wstring(whole)));
        }
    }

    void CodePanel::Use(NwCodeUse use)
    {
        if (!m_isShown || !m_core)
        {
            return;
        }
        if (use == NW_CODE_USE_COPY)
        {
            // Copy as a secret with clipboard auto-clear. Taking the code ends the offer.
            if (auto code = m_core->TakeCodeToCopy(m_offer))
            {
                Copy(*code, true, m_core->ClearClipboardSeconds());
                SecureZeroMemory(code->data(), code->size() * sizeof(wchar_t));
            }
            return;
        }
        // Only type into an external window while it still holds focus.
        Look();
        if (!m_types || !m_target || !m_type.IsEnabled())
        {
            return;
        }
        // Restore target focus and wait for shortcut modifiers to be released before
        // taking and typing the code.
        PutBackInFront(m_target, [core = m_core, offer = m_offer, target = m_target](bool isInFront)
        {
            if (!isInFront)
            {
                return;
            }
            if (auto text = core->TakeCodeToType(offer))
            {
                TypeInto(target, std::move(*text), [](bool) {});
            }
        });
    }
}
