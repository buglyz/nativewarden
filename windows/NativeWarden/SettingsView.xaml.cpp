#include "pch.h"
#include "SettingsView.xaml.h"
#if __has_include("SettingsView.g.cpp")
#include "SettingsView.g.cpp"
#endif

#include <algorithm>

#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>

#include <winrt/Microsoft.UI.Input.h>
#include <winrt/Microsoft.UI.Xaml.Media.Animation.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.ViewManagement.h>

#include "AutoType.h"
#include "Clipboard.h"
#include "Desktop.h"
#include "GeneratorOptions.xaml.h"
#include "Hello.h"
#include "Startup.h"
#include "Updater.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    namespace
    {
        // Left indent aligning text and sub-notes with the content column next to row icons.
        constexpr double TextStart = 56;

        // Wraps a settings row with a leading icon (matching Windows Settings cards).
        // Returns `line` unchanged if `glyph` is empty.
        FrameworkElement WithPicture(Grid const& line, hstring const& glyph)
        {
            if (glyph.empty())
            {
                return line;
            }
            Grid row;
            ColumnDefinition narrow;
            narrow.Width(GridLengthHelper::Auto());
            row.ColumnDefinitions().Append(narrow);
            row.ColumnDefinitions().Append(ColumnDefinition{});
            FontIcon picture;
            picture.Glyph(glyph);
            picture.FontSize(20);
            picture.Margin(Thickness{ 18, 0, 2, 0 });
            picture.VerticalAlignment(VerticalAlignment::Center);
            row.Children().Append(picture);
            Grid::SetColumn(line, 1);
            row.Children().Append(line);
            return row;
        }
    }

    SettingsView::~SettingsView()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
        if (auto updater = nw::Updater::Get())
        {
            updater->Unfollow(m_followingUpdates);
        }
        nw::NoWayBack(m_wayBack);
        nw::NoLongerWhenComeBackTo(m_comeBackTo);
    }

    void SettingsView::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        if (auto updater = nw::Updater::Get())
        {
            m_followingUpdates = updater->Follow([this] { ShowUpdates(); });
        }
        // Re-query Windows Hello and Startup status when the app regains focus or this
        // view becomes visible, since users can change them in Windows Settings.
        m_comeBackTo = nw::WhenComeBackTo([this]
        {
            AskWhetherHelloIsSetUp();
            ShowStartup();
        });
        m_shown = RegisterPropertyChangedCallback(UIElement::VisibilityProperty(), [this](auto&&, auto&&)
        {
            // Reset to the category list whenever Settings is hidden so reopening it
            // always starts on the home page without a visible jump.
            if (Visibility() != Visibility::Visible && m_core && m_hasBuilt && !m_showsGenerator
                && (m_category != Category::None || m_goingTo))
            {
                m_goingTo.reset();
                Arrive(Category::None, std::nullopt);
                m_cameFrom = Category::None;
            }
            OfferBack();
            AskWhetherHelloIsSetUp();
            ShowStartup();
        });
        Update();
        OfferBack();
    }

    void SettingsView::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
        if (auto updater = nw::Updater::Get())
        {
            updater->Unfollow(std::exchange(m_followingUpdates, 0));
        }
        nw::NoLongerWhenComeBackTo(std::exchange(m_comeBackTo, 0));
        UnregisterPropertyChangedCallback(UIElement::VisibilityProperty(), std::exchange(m_shown, 0));
        nw::NoWayBack(std::exchange(m_wayBack, 0));
        m_goingTo.reset();
        StopSliding();
        m_category = Category::None;
        m_cameFrom = Category::None;
        m_hasBuilt = false;
        m_helloSwitch = nullptr;
        m_startupSwitch = nullptr;
        m_shortcutButton = nullptr;
        m_checkButton = nullptr;
        m_updateNote = nullptr;
        m_isTakingShortcut = false;
    }

    void SettingsView::Update()
    {
        // Rebuild whenever the core settings revision changes.
        auto snapshot = m_core->Take();
        auto revision = nw_snapshot_settings_revision(snapshot.get());
        if (!m_hasBuilt)
        {
            m_revision = revision;
            Rebuild();
        }
        else if (revision != m_revision)
        {
            m_revision = revision;
            if (m_showsGenerator)
            {
                // Keep the generator page intact to preserve focus; GeneratorOptions
                // updates itself, so we only regenerate the preview password here.
                ShowAnotherPassword();
            }
            else if (Layout() != m_layout)
            {
                Rebuild();
            }
            else
            {
                Refresh();
            }
        }
        // Core decides whether logging out is currently allowed.
        if (m_logOutButton)
        {
            m_logOutButton.IsEnabled(snapshot.Can(NW_COMMAND_LOG_OUT));
        }
        FollowDeviceUnlock(snapshot);
    }

    void SettingsView::ShowsGenerator(bool shows)
    {
        if (m_showsGenerator != shows)
        {
            m_showsGenerator = shows;
            if (m_hasBuilt && m_core)
            {
                Rebuild();
            }
        }
    }

    void SettingsView::ShowAnotherPassword()
    {
        if (m_example && m_core)
        {
            nw::ShowSecret(m_example, m_core->GeneratePassword().value_or(std::wstring{}));
        }
    }

    void SettingsView::ShowHome()
    {
        if (m_category != Category::None)
        {
            Show(Category::None);
        }
    }

    namespace
    {
        using namespace Microsoft::UI::Xaml::Media::Animation;

        // Horizontal slide transition matching WinUI's SlideNavigationTransitionInfo:
        // 150 ms ease-in exit (-150px) followed by 300 ms ease-out entrance (from +200px),
        // mirrored when navigating back.
        constexpr int64_t LeavesFor = 150;
        constexpr int64_t ArrivesFor = 300;
        constexpr double LeavesBy = 150;
        constexpr double ArrivesFrom = 200;

        Storyboard Sliding(Media::TranslateTransform const& moved, double from, double to, int64_t milliseconds, bool slowsDown)
        {
            DoubleAnimationUsingKeyFrames move;
            DiscreteDoubleKeyFrame first;
            first.KeyTime(KeyTimeHelper::FromTimeSpan(std::chrono::milliseconds{ 0 }));
            first.Value(from);
            move.KeyFrames().Append(first);
            SplineDoubleKeyFrame last;
            last.KeyTime(KeyTimeHelper::FromTimeSpan(std::chrono::milliseconds{ milliseconds }));
            last.Value(to);
            KeySpline curve;
            curve.ControlPoint1(slowsDown ? Windows::Foundation::Point{ 0.1f, 0.9f } : Windows::Foundation::Point{ 0.7f, 0.0f });
            curve.ControlPoint2(slowsDown ? Windows::Foundation::Point{ 0.2f, 1.0f } : Windows::Foundation::Point{ 1.0f, 0.5f });
            last.KeySpline(curve);
            move.KeyFrames().Append(last);
            Storyboard::SetTarget(move, moved);
            Storyboard::SetTargetProperty(move, L"X");
            Storyboard slide;
            slide.Children().Append(move);
            return slide;
        }
    }

    bool SettingsView::Slides()
    {
        if (!m_hasBuilt || !IsLoaded() || Visibility() != Visibility::Visible)
        {
            return false;
        }
        // Respect the OS "Animation effects" accessibility setting.
        try
        {
            return Windows::UI::ViewManagement::UISettings{}.AnimationsEnabled();
        }
        catch (hresult_error const&)
        {
            return true;
        }
    }

    void SettingsView::StopSliding()
    {
        if (auto slide = std::exchange(m_slide, nullptr))
        {
            slide.Stop();
        }
        Slid().X(0);
        Rows().Opacity(1);
    }

    void SettingsView::Show(Category category)
    {
        if (!m_core || m_showsGenerator)
        {
            return;
        }
        if (m_goingTo)
        {
            // An exit animation is already running; redirect its destination.
            m_goingTo = category;
            return;
        }
        if (category == m_category)
        {
            return;
        }
        if (!Slides())
        {
            Arrive(category, std::nullopt);
            return;
        }
        // Slide the current page out (left when drilling down, right when going back).
        StopSliding();
        m_goingTo = category;
        m_slide = Sliding(Slid(), 0, category != Category::None ? -LeavesBy : ArrivesFrom, LeavesFor, false);
        m_slide.Completed([weak = get_weak()](auto&&, auto&&)
        {
            if (auto self = weak.get())
            {
                // Destination may have changed mid-animation.
                if (auto to = std::exchange(self->m_goingTo, std::nullopt))
                {
                    self->Arrive(*to, *to != Category::None);
                }
            }
        });
        m_slide.Begin();
    }

    void SettingsView::Arrive(Category category, std::optional<bool> deeper)
    {
        StopSliding();
        m_cameFrom = category == Category::None ? m_category : Category::None;
        m_category = category;
        m_isTakingShortcut = false;
        Rebuild();
        // Reset scroll position to the top for the new page.
        Scroll().ChangeView(nullptr, 0.0, nullptr, true);
        OfferBack();
        AskWhetherHelloIsSetUp();
        ShowStartup();
        if (deeper)
        {
            // Slide the incoming page in from the direction of travel.
            auto from = *deeper ? ArrivesFrom : -LeavesBy;
            Slid().X(from);
            m_slide = Sliding(Slid(), from, 0, ArrivesFor, true);
            m_slide.Completed([weak = get_weak()](auto&&, auto&&)
            {
                if (auto self = weak.get())
                {
                    self->StopSliding();
                }
            });
            m_slide.Begin();
        }
    }

    void SettingsView::ShowTrail()
    {
        // Populate the BreadcrumbBar trail and update its AutomationId and accessible name.
        auto crumbs = single_threaded_vector<Windows::Foundation::IInspectable>();
        hstring called;
        wchar_t const* id = L"SettingsHomeTitle";
        if (m_showsGenerator)
        {
            called = nw::Word(L"SettingsGenerator");
            id = L"GeneratorTitle";
        }
        else
        {
            called = nw::Word(L"SettingsTitle");
            crumbs.Append(box_value(called));
            if (m_category != Category::None)
            {
                called = nw::Word(Called(m_category));
                id = L"SettingsPageTitle";
            }
        }
        if (m_showsGenerator || m_category != Category::None)
        {
            crumbs.Append(box_value(called));
        }
        Trail().ItemsSource(crumbs);
        AutomationProperties::SetAutomationId(Trail(), id);
        AutomationProperties::SetName(Trail(), called);
    }

    void SettingsView::OnTrailClicked(BreadcrumbBar const&, BreadcrumbBarItemClickedEventArgs const& args)
    {
        // Clicking the root "Settings" crumb returns to the category list.
        if (args.Index() == 0 && m_category != Category::None)
        {
            Show(Category::None);
        }
    }

    void SettingsView::OfferBack()
    {
        // Register the title-bar back button only while viewing a settings subpage.
        auto offers = m_core && !m_showsGenerator && m_category != Category::None
            && Visibility() == Visibility::Visible;
        if (offers && m_wayBack == 0)
        {
            m_wayBack = nw::OfferWayBack([this] { Show(Category::None); });
        }
        else if (!offers && m_wayBack != 0)
        {
            nw::NoWayBack(std::exchange(m_wayBack, 0));
        }
    }

    wchar_t const* SettingsView::Called(Category category)
    {
        switch (category)
        {
        case Category::Account: return L"SettingsAccount";
        case Category::General: return L"SettingsGeneral";
        case Category::Security: return L"SettingsSecurity";
        case Category::Browsers: return L"SettingsBrowsers";
        case Category::AutoType: return L"SettingsAutoType";
        case Category::SshAgent: return L"SettingsSshAgent";
        default: return L"SettingsTitle";
        }
    }

    namespace
    {
        // Metadata for a top-level settings category card.
        struct About
        {
            wchar_t const* title;
            wchar_t const* about;
            wchar_t const* glyph;
            wchar_t const* id;
        };
    }

    void SettingsView::Rebuild()
    {
        m_isBuilding = true;
        Rows().Children().Clear();
        m_refreshes.clear();
        m_layout = Layout();
        m_example = nullptr;
        // Drop references to controls belonging to the previous page.
        m_helloSwitch = nullptr;
        m_startupSwitch = nullptr;
        m_checkButton = nullptr;
        m_updateNote = nullptr;
        m_shortcutButton = nullptr;
        m_logOutButton = nullptr;
        ShowTrail();
        if (m_showsGenerator)
        {
            BuildGenerator();
        }
        else if (m_category == Category::None)
        {
            BuildHome();
        }
        else
        {
            BuildCategory(m_category);
        }
        m_isBuilding = false;
        m_hasBuilt = true;
    }

    void SettingsView::Refresh()
    {
        m_isBuilding = true;
        for (auto const& refresh : m_refreshes)
        {
            refresh();
        }
        m_isBuilding = false;
        ShowShortcutButton();
        // Its note depends on whether NativeWarden keeps a tray icon.
        ShowStartup();
    }

    std::wstring SettingsView::Layout()
    {
        if (!m_core || m_showsGenerator)
        {
            return {};
        }
        std::wstring layout;
        switch (m_category)
        {
        case Category::Browsers:
            // A row for each site never offered for saving.
            if (!nw::IsPackage())
            {
                for (auto const& site : m_core->NeverSavedSites())
                {
                    layout += site;
                    layout += L'\n';
                }
            }
            break;
        case Category::AutoType:
            // The warning that another program holds the shortcut, which names it.
            if (TypingShortcutIsTaken())
            {
                layout = std::to_wstring(m_core->TypingShortcut());
            }
            break;
        case Category::SshAgent:
            // The agent's address and setup, shown while it is on.
            layout = m_core->Setting(NW_SETTING_SSH_AGENT) != 0 ? L"agent" : L"";
            break;
        default:
            break;
        }
        return layout;
    }

    bool SettingsView::TypingShortcutIsTaken()
    {
        // Registering a shortcut NativeWarden already holds does nothing.
        return m_core->UsesTypingShortcut() && !nw::ListenForTypingShortcut(true, m_core->TypingShortcut());
    }

    void SettingsView::BuildHome()
    {
        // Top-level settings categories in display order.
        static constexpr std::pair<Category, About> entries[] = {
            { Category::Account, { L"SettingsAccount", L"SettingsAccountAbout", L"\uE77B", L"SettingsCategoryAccount" } },
            { Category::General, { L"SettingsGeneral", L"SettingsGeneralAbout", L"\uE713", L"SettingsCategoryGeneral" } },
            { Category::Security, { L"SettingsSecurity", L"SettingsSecurityAbout", L"\uE72E", L"SettingsCategorySecurity" } },
            { Category::Browsers, { L"SettingsBrowsers", L"SettingsBrowsersAbout", L"\uE774", L"SettingsCategoryBrowsers" } },
            { Category::AutoType, { L"SettingsAutoType", L"SettingsAutoTypeAbout", L"\uE765", L"SettingsCategoryAutoType" } },
            { Category::SshAgent, { L"SettingsSshAgent", L"SettingsSshAgentAbout", L"\uE756", L"SettingsCategorySshAgent" } },
        };
        Button cameFrom{ nullptr };
        for (auto const& [category, about] : entries)
        {
            // Clickable category card with icon, title, subtitle, and chevron.
            Grid line;
            line.ColumnSpacing(16);
            ColumnDefinition narrow;
            narrow.Width(GridLengthHelper::Auto());
            line.ColumnDefinitions().Append(narrow);
            line.ColumnDefinitions().Append(ColumnDefinition{});
            ColumnDefinition last;
            last.Width(GridLengthHelper::Auto());
            line.ColumnDefinitions().Append(last);

            FontIcon picture;
            picture.Glyph(about.glyph);
            picture.FontSize(20);
            picture.Margin(Thickness{ 2, 0, 0, 0 });
            picture.VerticalAlignment(VerticalAlignment::Center);
            line.Children().Append(picture);

            StackPanel texts;
            texts.VerticalAlignment(VerticalAlignment::Center);
            TextBlock name;
            name.Text(nw::Word(about.title));
            texts.Children().Append(name);
            TextBlock said;
            said.Text(nw::Word(about.about));
            said.Style(nw::Styled(L"FieldLabel"));
            said.TextWrapping(TextWrapping::Wrap);
            texts.Children().Append(said);
            Grid::SetColumn(texts, 1);
            line.Children().Append(texts);

            FontIcon leads;
            leads.Glyph(L"\uE76C");
            leads.FontSize(12);
            leads.VerticalAlignment(VerticalAlignment::Center);
            if (auto subtle = Application::Current().Resources().TryLookup(box_value(L"TextFillColorSecondaryBrush")))
            {
                if (auto solid = subtle.try_as<Media::SolidColorBrush>())
                {
                    leads.Foreground(Media::SolidColorBrush{ solid.Color() });
                }
            }
            Grid::SetColumn(leads, 2);
            line.Children().Append(leads);

            Button entry;
            entry.Style(nw::Styled(L"SettingsEntry"));
            entry.Content(line);
            AutomationProperties::SetAutomationId(entry, about.id);
            AutomationProperties::SetName(entry, nw::Word(about.title));
            AutomationProperties::SetHelpText(entry, nw::Word(about.about));
            entry.Click([this, category = category](auto&&, auto&&) { Show(category); });
            Rows().Children().Append(entry);
            if (category == m_cameFrom)
            {
                cameFrom = entry;
            }
        }
        // Restore keyboard focus to the card we navigated back from.
        m_cameFrom = Category::None;
        if (cameFrom)
        {
            DispatcherQueue().TryEnqueue([cameFrom] { cameFrom.Focus(FocusState::Programmatic); });
        }
    }

    void SettingsView::BuildCategory(Category category)
    {
        switch (category)
        {
        case Category::Account:
        {
            AddAccount(AddGroup(nullptr));
            break;
        }
        case Category::General:
        {
            auto app = AddGroup(L"SettingsApp");
            AddSetting(app, NW_SETTING_STATUS_ICON);
            AddStartup(app);
            auto vault = AddGroup(L"SettingsVault");
            AddSetting(vault, NW_SETTING_SYNC_INTERVAL);
            AddSetting(vault, NW_SETTING_WEBSITE_ICONS);
            // Only copies that update themselves; the Store updates a package.
            if (nw::Updater::Get())
            {
                auto updates = AddGroup(L"SettingsUpdates");
                AddSetting(updates, NW_SETTING_UPDATE_CHECKS);
                AddUpdates(updates);
            }
            break;
        }
        case Category::Security:
        {
            auto security = AddGroup(nullptr);
            AddSetting(security, NW_SETTING_LOCK_TIMEOUT);
            AddSetting(security, NW_SETTING_LOCK_WHEN_AWAY);
            AddSetting(security, NW_SETTING_CLEAR_CLIPBOARD);
            AddDeviceUnlock(security);
            break;
        }
        case Category::Browsers:
        {
            // Browser extension integration settings and native messaging registration
            // (not yet supported for MSIX packaged builds).
            auto browsers = AddGroup(nullptr);
            if (!nw::IsPackage())
            {
                AddSetting(browsers, NW_SETTING_BROWSER);
                AddSetting(browsers, NW_SETTING_BROWSER_FILLS_AT_ONCE);
                AddNeverSaves(browsers);
            }
            TextBlock browsersNote;
            browsersNote.Text(nw::Word(nw::IsPackage() ? L"SettingBrowserPackaged" : L"SettingBrowserNote"));
            browsersNote.Style(nw::Styled(L"FieldLabel"));
            browsersNote.TextWrapping(TextWrapping::Wrap);
            browsersNote.Margin(nw::IsPackage() ? Thickness{ 16, 12, 16, 12 } : Thickness{ TextStart, 0, 16, 12 });
            AutomationProperties::SetAutomationId(browsersNote, L"SettingBrowserNote");
            browsers.Children().Append(browsersNote);
            break;
        }
        case Category::AutoType:
        {
            // Auto-type enable toggle, its shortcut's toggle and recorder, and status notes.
            auto typing = AddGroup(nullptr);
            AddSetting(typing, NW_SETTING_AUTOTYPE);
            // The shortcut is only turned on or off while Auto-Type is on.
            auto byShortcut = AddSetting(typing, NW_SETTING_AUTOTYPE_BY_SHORTCUT);
            auto followAutotype = [this, byShortcut] { byShortcut.IsEnabled(m_core->Setting(NW_SETTING_AUTOTYPE) != 0); };
            followAutotype();
            m_refreshes.push_back(followAutotype);
            AddTypingShortcut(typing);
            AddTypingNotes(typing);
            break;
        }
        case Category::SshAgent:
        {
            // SSH agent toggle, confirmation policy, and copyable setup snippets when enabled.
            auto agent = AddGroup(nullptr);
            AddSetting(agent, NW_SETTING_SSH_AGENT);
            AddSetting(agent, NW_SETTING_SSH_AGENT_ASK);
            if (m_core->Setting(NW_SETTING_SSH_AGENT) != 0)
            {
                AddAgentSetup(agent);
            }
            break;
        }
        default:
            break;
        }
    }

    void SettingsView::AddAgentSetup(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        StackPanel texts;
        texts.Padding(Thickness{ TextStart, 12, 16, 12 });
        texts.Spacing(8);
        TextBlock caption;
        caption.Text(nw::Word(L"SshListensAt"));
        caption.Style(nw::Styled(L"FieldLabel"));
        texts.Children().Append(caption);
        TextBlock address;
        address.Text(m_core->SshSetup(NW_SSH_SETUP_ADDRESS));
        address.Style(nw::Styled(L"FieldValueFixed"));
        AutomationProperties::SetAutomationId(address, L"SshAddress");
        texts.Children().Append(address);

        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(8);
        auto copies = [this, &buttons](wchar_t const* word, wchar_t const* id, NwSshSetup part)
        {
            Button copy;
            copy.Content(box_value(nw::Word(word)));
            AutomationProperties::SetAutomationId(copy, id);
            copy.Click([this, part](auto&&, auto&&)
            {
                if (m_core)
                {
                    nw::Copy(m_core->SshSetup(part), false, 0);
                }
            });
            buttons.Children().Append(copy);
        };
        copies(L"SshCopyShell", L"SshCopyShell", NW_SSH_SETUP_SHELL);
        copies(L"SshCopyConfig", L"SshCopyConfig", NW_SSH_SETUP_CONFIG);
        texts.Children().Append(buttons);
        rows.Children().Append(texts);
    }

    void SettingsView::AddAccount(StackPanel const& rows)
    {
        // Account email, server URL, and Log Out button (confirmation handled by MainWindow).
        auto snapshot = m_core->Take();
        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock who;
        who.Text(snapshot.Email());
        who.TextTrimming(TextTrimming::CharacterEllipsis);
        who.IsTextSelectionEnabled(true);
        AutomationProperties::SetAutomationId(who, L"AccountName");
        texts.Children().Append(who);
        TextBlock where;
        where.Text(snapshot.Server());
        where.Style(nw::Styled(L"FieldLabel"));
        where.TextTrimming(TextTrimming::CharacterEllipsis);
        AutomationProperties::SetAutomationId(where, L"AccountServer");
        texts.Children().Append(where);
        line.Children().Append(texts);

        Button out;
        out.Content(box_value(nw::Word(L"AccountLogOut")));
        out.VerticalAlignment(VerticalAlignment::Center);
        out.IsEnabled(snapshot.Can(NW_COMMAND_LOG_OUT));
        AutomationProperties::SetAutomationId(out, L"AccountLogOut");
        out.Click([this](auto&&, auto&&)
        {
            if (m_core)
            {
                m_core->Logout();
            }
        });
        Grid::SetColumn(out, 1);
        line.Children().Append(out);
        m_logOutButton = out;
        rows.Children().Append(WithPicture(line, L"\uE77B"));
    }

    StackPanel SettingsView::AddGroup(wchar_t const* word)
    {
        // Omit the section heading on single-card pages where the breadcrumb already names it.
        if (word)
        {
            TextBlock heading;
            heading.Text(nw::Word(word));
            heading.Style(nw::Styled(L"BodyStrongTextBlockStyle"));
            heading.Margin(Thickness{ 0, Rows().Children().Size() > 0 ? 16.0 : 0.0, 0, 4 });
            Rows().Children().Append(heading);
        }
        StackPanel rows;
        Border card;
        card.Style(nw::Styled(L"FieldCard"));
        card.Child(rows);
        Rows().Children().Append(card);
        return rows;
    }

    Control SettingsView::AddSetting(StackPanel const& rows, NwSetting setting)
    {
        if (rows.Children().Size() > 0)
        {
            Border divider;
            divider.Style(nw::Styled(L"FieldDivider"));
            rows.Children().Append(divider);
        }
        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Title(setting);
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        texts.Children().Append(name);
        // Optional subtitle explaining the setting.
        if (auto more = nw::Description(setting); !more.empty())
        {
            TextBlock described;
            described.Text(more);
            described.Style(nw::Styled(L"FieldLabel"));
            described.TextWrapping(TextWrapping::Wrap);
            texts.Children().Append(described);
        }
        line.Children().Append(texts);

        auto id = hstring{ L"Setting" + std::to_wstring(static_cast<uint32_t>(setting)) };
        auto value = m_core->Setting(setting);
        Control control{ nullptr };
        // Choose ToggleSwitch or ComboBox based on the core's setting kind.
        if (nw_setting_kind(setting) == NW_SETTING_KIND_YES_OR_NO)
        {
            ToggleSwitch box;
            box.IsOn(value != 0);
            box.MinWidth(0);
            box.VerticalAlignment(VerticalAlignment::Center);
            AutomationProperties::SetAutomationId(box, id);
            AutomationProperties::SetName(box, called);
            box.Toggled([this, setting](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                if (!m_isBuilding && m_core)
                {
                    m_core->SetSetting(setting, sender.as<ToggleSwitch>().IsOn() ? 1 : 0);
                }
            });
            m_refreshes.push_back([this, box, setting]
            {
                auto isOn = m_core->Setting(setting) != 0;
                if (box.IsOn() != isOn)
                {
                    box.IsOn(isOn);
                }
            });
            Grid::SetColumn(box, 1);
            line.Children().Append(box);
            control = box;
        }
        else
        {
            // Dropdown populated from the core's allowed choices.
            ComboBox box;
            box.MinWidth(200);
            box.VerticalAlignment(VerticalAlignment::Center);
            auto values = std::make_shared<std::vector<uint64_t>>(m_core->SettingChoices(setting));
            for (size_t at = 0; at < values->size(); ++at)
            {
                box.Items().Append(box_value(nw::Value(setting, (*values)[at])));
                if ((*values)[at] == value)
                {
                    box.SelectedIndex(static_cast<int32_t>(at));
                }
            }
            AutomationProperties::SetAutomationId(box, id);
            AutomationProperties::SetName(box, called);
            box.SelectionChanged([this, setting, values](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0 && static_cast<size_t>(at) < values->size())
                {
                    m_core->SetSetting(setting, (*values)[at]);
                }
            });
            m_refreshes.push_back([this, box, setting, values]
            {
                auto found = std::find(values->begin(), values->end(), m_core->Setting(setting));
                auto at = found == values->end() ? -1 : static_cast<int32_t>(found - values->begin());
                if (box.SelectedIndex() != at)
                {
                    box.SelectedIndex(at);
                }
            });
            Grid::SetColumn(box, 1);
            line.Children().Append(box);
            control = box;
        }
        rows.Children().Append(WithPicture(line, nw::Glyph(setting)));
        return control;
    }

    void SettingsView::AddNeverSaves(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        // Sites added via "Never for this site" in the save-login prompt. Removing one
        // updates core settings, and the page is rebuilt without it (see Layout).
        StackPanel block;
        block.Padding(Thickness{ TextStart, 12, 16, 12 });
        block.Spacing(8);
        TextBlock title;
        title.Text(nw::Word(L"SettingNeverSaves"));
        title.TextWrapping(TextWrapping::Wrap);
        block.Children().Append(title);

        auto sites = m_core->NeverSavedSites();
        if (sites.empty())
        {
            TextBlock none;
            none.Text(nw::Word(L"SettingNeverNone"));
            none.Style(nw::Styled(L"FieldAbsent"));
            AutomationProperties::SetAutomationId(none, L"SettingNeverNone");
            block.Children().Append(none);
        }
        for (size_t index = 0; index < sites.size(); ++index)
        {
            auto const& site = sites[index];
            Grid line;
            line.ColumnSpacing(16);
            line.ColumnDefinitions().Append(ColumnDefinition{});
            ColumnDefinition narrow;
            narrow.Width(GridLengthHelper::Auto());
            line.ColumnDefinitions().Append(narrow);
            TextBlock name;
            name.Text(site);
            name.TextTrimming(TextTrimming::CharacterEllipsis);
            name.VerticalAlignment(VerticalAlignment::Center);
            AutomationProperties::SetAutomationId(name, hstring{ L"SettingNeverSite" + std::to_wstring(index) });
            line.Children().Append(name);
            Button remove;
            remove.Content(box_value(nw::Word(L"SettingNeverRemove")));
            remove.VerticalAlignment(VerticalAlignment::Center);
            AutomationProperties::SetAutomationId(remove, hstring{ L"SettingNeverRemove" + std::to_wstring(index) });
            AutomationProperties::SetName(remove, nw::Word(L"SettingNeverRemoveNamed", site));
            remove.Click([this, site](auto&&, auto&&)
            {
                if (!m_isBuilding && m_core)
                {
                    m_core->AllowSaving(site);
                }
            });
            Grid::SetColumn(remove, 1);
            line.Children().Append(remove);
            block.Children().Append(line);
        }

        TextBlock note;
        note.Text(nw::Word(L"SettingNeverNote"));
        note.Style(nw::Styled(L"FieldLabel"));
        note.TextWrapping(TextWrapping::Wrap);
        block.Children().Append(note);
        rows.Children().Append(block);
    }

    void SettingsView::AddDeviceUnlock(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Word(L"HelloSetting");
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        texts.Children().Append(name);
        m_helloNote = TextBlock{};
        m_helloNote.Style(nw::Styled(L"FieldLabel"));
        m_helloNote.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(m_helloNote, L"SettingHelloNote");
        texts.Children().Append(m_helloNote);
        // Link to Windows Sign-in options when Windows Hello is not configured.
        m_helloLink = HyperlinkButton{};
        m_helloLink.Content(box_value(nw::Word(L"HelloSettingOpen")));
        m_helloLink.Padding(Thickness{ 0, 4, 0, 0 });
        m_helloLink.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_helloLink, L"SettingHelloOpen");
        m_helloLink.Click([](auto&&, auto&&)
        {
            Windows::System::Launcher::LaunchUriAsync(Windows::Foundation::Uri{ L"ms-settings:signinoptions" });
        });
        texts.Children().Append(m_helloLink);
        line.Children().Append(texts);

        m_helloSwitch = ToggleSwitch{};
        m_helloSwitch.MinWidth(0);
        m_helloSwitch.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_helloSwitch, L"SettingHello");
        AutomationProperties::SetName(m_helloSwitch, called);
        m_helloSwitch.Toggled([this](Windows::Foundation::IInspectable const& sender, auto&&)
        {
            if (m_isShowingHello || !m_core)
            {
                return;
            }
            auto wantsOn = sender.as<ToggleSwitch>().IsOn();
            // Keep the switch synced to actual core state until enabling completes.
            ShowDeviceUnlock();
            if (wantsOn)
            {
                TurnDeviceUnlockOn();
            }
            else
            {
                TurnDeviceUnlockOff();
            }
        });
        Grid::SetColumn(m_helloSwitch, 1);
        line.Children().Append(m_helloSwitch);
        rows.Children().Append(WithPicture(line, L"\uE928"));

        // Inline error banner shown only after a Windows Hello setup failure.
        m_helloProblem = InfoBar{};
        m_helloProblem.Severity(InfoBarSeverity::Error);
        m_helloProblem.IsClosable(false);
        m_helloProblem.Margin(Thickness{ TextStart, 0, 16, 12 });
        m_helloProblem.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_helloProblem, L"SettingHelloProblem");
        rows.Children().Append(m_helloProblem);

        ShowDeviceUnlock();
        AskWhetherHelloIsSetUp();
    }

    void SettingsView::AskWhetherHelloIsSetUp()
    {
        // Skip querying if the Security page isn't currently visible.
        if (!m_core || !m_helloSwitch || Visibility() != Visibility::Visible)
        {
            return;
        }
        // Query Windows Hello availability asynchronously.
        nw::HelloIsSetUp([weak = get_weak()](bool isSetUp)
        {
            if (auto self = weak.get())
            {
                self->m_helloIsSetUp = isSetUp;
                self->ShowDeviceUnlock();
            }
        });
    }

    void SettingsView::ShowDeviceUnlock()
    {
        if (!m_core || !m_helloSwitch)
        {
            return;
        }
        auto isOn = m_core->Take().DeviceUnlock();
        auto isBusy = m_isAskingHello || m_isEnabling;
        // Always allow turning off; only allow turning on when Windows Hello is configured.
        auto canBeSetUp = m_helloIsSetUp.value_or(false);
        m_isShowingHello = true;
        m_helloSwitch.IsOn(isOn);
        m_isShowingHello = false;
        m_helloSwitch.IsEnabled(!isBusy && (isOn || canBeSetUp));
        auto isMissing = !isOn && m_helloIsSetUp.has_value() && !canBeSetUp;
        m_helloNote.Text(nw::Word(isMissing ? L"HelloSettingNotSetUp" : L"HelloSettingNote"));
        m_helloLink.Visibility(isMissing ? Visibility::Visible : Visibility::Collapsed);
        if (m_helloProblem)
        {
            auto hasProblem = !m_helloWhyNot.empty();
            m_helloProblem.Title(nw::Word(L"HelloSettingProblem"));
            m_helloProblem.Message(m_helloWhyNot);
            m_helloProblem.Visibility(hasProblem ? Visibility::Visible : Visibility::Collapsed);
            m_helloProblem.IsOpen(hasProblem);
        }
    }

    void SettingsView::SayDeviceUnlockProblem(hstring const& why)
    {
        m_helloWhyNot = why;
        ShowDeviceUnlock();
    }

    // Tracks completion of core master-password verification while enabling Windows Hello.
    // If verification fails, delete the unused Hello key and display the error.
    void SettingsView::FollowDeviceUnlock(nw::Snapshot const& snapshot)
    {
        if (m_isEnabling && snapshot.Activity() != NW_ACTIVITY_VERIFYING)
        {
            m_isEnabling = false;
            auto key = std::exchange(m_pendingKey, {});
            if (!snapshot.DeviceUnlock())
            {
                nw::HelloForgetKey(std::move(key));
                auto problem = snapshot.Problem();
                m_helloWhyNot = problem == NW_PROBLEM_WRONG_PASSWORD ? nw::Word(L"AskPasswordWrong") : nw::Summary(problem);
            }
        }
        ShowDeviceUnlock();
    }

    winrt::fire_and_forget SettingsView::TurnDeviceUnlockOn()
    {
        auto alive = get_strong();
        SayDeviceUnlockProblem(L"");

        // Require the master password before enabling Windows Hello unlock.
        StackPanel content;
        content.Spacing(12);
        TextBlock says;
        says.Text(nw::Word(L"HelloPasswordBody"));
        says.TextWrapping(TextWrapping::Wrap);
        content.Children().Append(says);
        PasswordBox password;
        AutomationProperties::SetAutomationId(password, L"HelloPassword");
        AutomationProperties::SetName(password, nw::Word(L"AskPasswordTitle"));
        content.Children().Append(password);

        ContentDialog question;
        question.XamlRoot(XamlRoot());
        question.Title(box_value(nw::Word(L"AskPasswordTitle")));
        question.Content(content);
        question.PrimaryButtonText(nw::Word(L"AskPasswordConfirm"));
        question.CloseButtonText(nw::Word(L"Cancel"));
        question.DefaultButton(ContentDialogButton::Primary);
        auto answer = ContentDialogResult::None;
        try
        {
            answer = co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another ContentDialog is already open; abort without changing anything.
            co_return;
        }
        if (answer != ContentDialogResult::Primary || !m_core)
        {
            co_return;
        }

        m_isAskingHello = true;
        ShowDeviceUnlock();
        nw::HelloMakeKey([weak = get_weak(), typed = std::wstring{ password.Password() }](nw::HelloAnswer const& made) mutable
        {
            auto self = weak.get();
            if (self && self->m_core)
            {
                self->m_isAskingHello = false;
                switch (made.answer)
                {
                case NW_DEVICE_ANSWER_PROVED:
                    // Hand the Hello secret, key handle, and master password to the core
                    // for verification and wrapped-key storage.
                    self->m_pendingKey = made.handle;
                    self->m_isEnabling = true;
                    self->m_core->EnableDeviceUnlock(made.secret, made.handle, typed);
                    break;
                case NW_DEVICE_ANSWER_DECLINED:
                    // User canceled the prompt; stay silent.
                    break;
                case NW_DEVICE_ANSWER_UNAVAILABLE:
                    self->m_helloIsSetUp = false;
                    break;
                default:
                    self->m_helloWhyNot = hstring{ made.problem };
                    break;
                }
                self->ShowDeviceUnlock();
            }
            else if (made.answer == NW_DEVICE_ANSWER_PROVED)
            {
                // View was unloaded before Hello finished; clean up the orphaned key.
                nw::HelloForgetKey(made.handle);
            }
            SecureZeroMemory(typed.data(), typed.size() * sizeof(wchar_t));
        });
    }

    void SettingsView::TurnDeviceUnlockOff()
    {
        // Disable immediately without prompting and remove the Windows Hello key.
        m_helloWhyNot.clear();
        auto key = m_core->DeviceUnlockHandle();
        m_core->DisableDeviceUnlock();
        if (key)
        {
            nw::HelloForgetKey(std::move(*key));
        }
        ShowDeviceUnlock();
    }

    void SettingsView::AddTypingShortcut(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        // Indented under the toggle that turns the shortcut on, without an icon of its own.
        Grid line;
        line.Padding(Thickness{ TextStart, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Word(L"SettingAutotypeShortcut");
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        name.VerticalAlignment(VerticalAlignment::Center);
        line.Children().Append(name);

        // Clicking the shortcut button enters capture mode for the next key combination.
        m_shortcutButton = Button{};
        m_shortcutButton.MinWidth(200);
        m_shortcutButton.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_shortcutButton, L"SettingAutotypeShortcut");
        m_isTakingShortcut = false;
        ShowShortcutButton();
        m_shortcutButton.Click([this](auto&&, auto&&)
        {
            m_isTakingShortcut = !m_isTakingShortcut;
            ShowShortcutButton();
        });
        m_shortcutButton.LostFocus([this](auto&&, auto&&)
        {
            if (m_isTakingShortcut)
            {
                m_isTakingShortcut = false;
                ShowShortcutButton();
            }
        });
        m_shortcutButton.PreviewKeyDown([this](auto&&, Input::KeyRoutedEventArgs const& args)
        {
            using Windows::System::VirtualKey;
            if (!m_isTakingShortcut || !m_core)
            {
                return;
            }
            auto key = args.Key();
            auto isHeld = [](VirtualKey which)
            {
                using Windows::UI::Core::CoreVirtualKeyStates;
                return (Microsoft::UI::Input::InputKeyboardSource::GetKeyStateForCurrentThread(which) & CoreVirtualKeyStates::Down)
                    == CoreVirtualKeyStates::Down;
            };
            args.Handled(true);
            if (key == VirtualKey::Escape)
            {
                m_isTakingShortcut = false;
                ShowShortcutButton();
                return;
            }
            // Ignore bare modifier keys and wait for a letter or digit.
            auto number = static_cast<uint32_t>(key);
            auto isLetterOrDigit = (number >= 'A' && number <= 'Z') || (number >= '0' && number <= '9');
            if (!isLetterOrDigit)
            {
                return;
            }
            uint32_t shortcut = number;
            shortcut |= isHeld(VirtualKey::Control) ? NW_SHORTCUT_CONTROL : 0;
            shortcut |= isHeld(VirtualKey::Menu) ? NW_SHORTCUT_ALT : 0;
            shortcut |= isHeld(VirtualKey::Shift) ? NW_SHORTCUT_SHIFT : 0;
            shortcut |= (isHeld(VirtualKey::LeftWindows) || isHeld(VirtualKey::RightWindows)) ? NW_SHORTCUT_META : 0;
            m_isTakingShortcut = false;
            // Core validates the combination and triggers a refresh if accepted.
            m_core->SetTypingShortcut(shortcut);
            ShowShortcutButton();
        });
        Grid::SetColumn(m_shortcutButton, 1);
        line.Children().Append(m_shortcutButton);
        rows.Children().Append(line);
    }

    void SettingsView::ShowShortcutButton()
    {
        if (!m_core || !m_shortcutButton)
        {
            return;
        }
        auto words = nw::ShortcutWords(m_core->TypingShortcut());
        m_shortcutButton.Content(box_value(m_isTakingShortcut ? nw::Word(L"SettingAutotypeShortcutPress") : hstring{ words }));
        // Announce either the active shortcut or capture-mode prompt to screen readers.
        AutomationProperties::SetName(
            m_shortcutButton,
            m_isTakingShortcut ? nw::Word(L"SettingAutotypeShortcutPress") : nw::Word(L"SettingAutotypeShortcutNamed", words));
        // Changed only while it is in use.
        m_shortcutButton.IsEnabled(m_core->Take().Can(NW_COMMAND_CHANGE_SETTINGS) && m_core->UsesTypingShortcut());
    }

    void SettingsView::AddTypingNotes(StackPanel const& rows)
    {
        auto shortcut = m_core->TypingShortcut();
        TextBlock how;
        how.Text(nw::Word(L"SettingAutotypeNote"));
        how.Style(nw::Styled(L"FieldLabel"));
        how.TextWrapping(TextWrapping::Wrap);
        how.Margin(Thickness{ TextStart, 0, 16, 12 });
        AutomationProperties::SetAutomationId(how, L"SettingAutotypeNote");
        rows.Children().Append(how);

        // Warn if another app already registered this global hotkey.
        if (TypingShortcutIsTaken())
        {
            InfoBar taken;
            taken.Severity(InfoBarSeverity::Warning);
            taken.IsClosable(false);
            taken.Title(nw::Word(L"SettingAutotypeTaken", nw::ShortcutWords(shortcut)));
            taken.Message(nw::Word(L"SettingAutotypeTakenNote"));
            taken.Margin(Thickness{ TextStart, 0, 16, 12 });
            taken.IsOpen(true);
            AutomationProperties::SetAutomationId(taken, L"SettingAutotypeTaken");
            rows.Children().Append(taken);
        }
    }

    void SettingsView::AddUpdates(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(nw::Word(L"UpdateVersion", nw::Core::Version()));
        name.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(name, L"UpdateVersion");
        texts.Children().Append(name);
        m_updateNote = TextBlock{};
        m_updateNote.Style(nw::Styled(L"FieldLabel"));
        m_updateNote.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(m_updateNote, L"UpdateNote");
        AutomationProperties::SetLiveSetting(m_updateNote, Microsoft::UI::Xaml::Automation::Peers::AutomationLiveSetting::Polite);
        texts.Children().Append(m_updateNote);
        line.Children().Append(texts);

        m_checkButton = Button{};
        m_checkButton.Content(box_value(nw::Word(L"UpdateCheckNow")));
        m_checkButton.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_checkButton, L"UpdateCheckNow");
        m_checkButton.Click([](auto&&, auto&&)
        {
            if (auto updater = nw::Updater::Get())
            {
                updater->CheckNow();
            }
        });
        Grid::SetColumn(m_checkButton, 1);
        line.Children().Append(m_checkButton);
        rows.Children().Append(line);
        ShowUpdates();
    }

    void SettingsView::ShowUpdates()
    {
        auto updater = nw::Updater::Get();
        if (!updater || !m_updateNote || !m_checkButton)
        {
            return;
        }
        auto const& state = updater->State();
        hstring note;
        switch (state.phase)
        {
        case nw::UpdatePhase::Checking: note = nw::Word(L"UpdateChecking"); break;
        case nw::UpdatePhase::UpToDate: note = nw::Word(L"UpdateUpToDate"); break;
        case nw::UpdatePhase::Available: note = nw::Word(L"UpdateAvailableTitle", state.version); break;
        case nw::UpdatePhase::Downloading: note = nw::Word(L"UpdateDownloading", state.version); break;
        case nw::UpdatePhase::Installing: note = nw::Word(L"UpdateInstalling", state.version); break;
        case nw::UpdatePhase::Failed: note = hstring{ state.problem }; break;
        default: break;
        }
        m_updateNote.Text(note);
        m_updateNote.Visibility(note.empty() ? Visibility::Collapsed : Visibility::Visible);
        auto busy = state.phase == nw::UpdatePhase::Checking || state.phase == nw::UpdatePhase::Downloading
            || state.phase == nw::UpdatePhase::Installing;
        m_checkButton.IsEnabled(!busy);
    }

    void SettingsView::AddStartup(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Word(L"StartupSetting");
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        texts.Children().Append(name);
        m_startupNote = TextBlock{};
        m_startupNote.Style(nw::Styled(L"FieldLabel"));
        m_startupNote.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(m_startupNote, L"SettingStartupNote");
        texts.Children().Append(m_startupNote);
        // Link to Windows Startup Apps settings when disabled by the user there.
        m_startupLink = HyperlinkButton{};
        m_startupLink.Content(box_value(nw::Word(L"StartupSettingOpen")));
        m_startupLink.Padding(Thickness{ 0, 4, 0, 0 });
        m_startupLink.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_startupLink, L"SettingStartupOpen");
        m_startupLink.Click([](auto&&, auto&&) { nw::ShowWindowsStartupSettings(); });
        texts.Children().Append(m_startupLink);
        line.Children().Append(texts);

        m_startupSwitch = ToggleSwitch{};
        m_startupSwitch.MinWidth(0);
        m_startupSwitch.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_startupSwitch, L"SettingStartup");
        AutomationProperties::SetName(m_startupSwitch, called);
        m_startupSwitch.Toggled([this](Windows::Foundation::IInspectable const& sender, auto&&)
        {
            if (m_isShowingStartup || !m_core)
            {
                return;
            }
            // Respect core's settings-editable policy even though Windows stores this toggle.
            m_startupWhyNot.clear();
            if (m_core->Take().Can(NW_COMMAND_CHANGE_SETTINGS))
            {
                if (auto why = nw::StartWithWindows(sender.as<ToggleSwitch>().IsOn()))
                {
                    m_startupWhyNot = hstring{ *why };
                }
            }
            // Sync the switch to the actual state reported by Windows.
            ShowStartup();
        });
        Grid::SetColumn(m_startupSwitch, 1);
        line.Children().Append(m_startupSwitch);
        rows.Children().Append(WithPicture(line, L"\uE7E8"));

        // Inline error banner shown only if updating startup registration fails.
        m_startupProblem = InfoBar{};
        m_startupProblem.Severity(InfoBarSeverity::Error);
        m_startupProblem.IsClosable(false);
        m_startupProblem.Margin(Thickness{ TextStart, 0, 16, 12 });
        m_startupProblem.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_startupProblem, L"SettingStartupProblem");
        rows.Children().Append(m_startupProblem);

        ShowStartup();
    }

    void SettingsView::ShowStartup()
    {
        if (!m_core || !m_startupSwitch)
        {
            return;
        }
        // Query Windows live in case the user changed it in Windows Settings.
        auto stands = nw::HowStartingWithWindowsStands();
        auto isOffInWindows = stands == nw::StartingWithWindows::OffInWindows;
        m_isShowingStartup = true;
        // Keep the switch on when OffInWindows so the note explains why it won't launch
        // and the user can still remove the registration by toggling it off.
        m_startupSwitch.IsOn(stands != nw::StartingWithWindows::Off);
        m_isShowingStartup = false;
        m_startupSwitch.IsEnabled(m_core->Take().Can(NW_COMMAND_CHANGE_SETTINGS));
        hstring note;
        if (isOffInWindows)
        {
            note = nw::Word(L"StartupSettingOffInWindows");
        }
        else if (m_core->StartsQuietly(false))
        {
            note = nw::Word(L"StartupSettingQuiet");
        }
        m_startupNote.Text(note);
        m_startupNote.Visibility(note.empty() ? Visibility::Collapsed : Visibility::Visible);
        m_startupLink.Visibility(isOffInWindows ? Visibility::Visible : Visibility::Collapsed);
        if (m_startupProblem)
        {
            auto hasProblem = !m_startupWhyNot.empty();
            m_startupProblem.Title(nw::Word(L"StartupSettingProblem"));
            m_startupProblem.Message(m_startupWhyNot);
            m_startupProblem.Visibility(hasProblem ? Visibility::Visible : Visibility::Collapsed);
            m_startupProblem.IsOpen(hasProblem);
        }
    }

    void SettingsView::BuildGenerator()
    {
        // Large monospace password preview with Copy and Regenerate buttons.
        Border card;
        card.Style(nw::Styled(L"FieldCard"));
        StackPanel shown;
        shown.Padding(Thickness{ 24, 24, 24, 22 });
        shown.Spacing(18);
        Border previewWell;
        previewWell.CornerRadius(winrt::Microsoft::UI::Xaml::CornerRadius{ 6, 6, 6, 6 });
        previewWell.Padding(Thickness{ 20, 16, 20, 16 });
        if (auto found = Application::Current().Resources().TryLookup(box_value(L"SubtleFillColorSecondaryBrush")))
        {
            if (auto solid = found.try_as<Media::SolidColorBrush>())
            {
                previewWell.Background(Media::SolidColorBrush{ solid.Color() });
            }
        }
        TextBlock example;
        example.Style(nw::Styled(L"FieldValueFixed"));
        example.FontSize(22);
        example.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        example.HorizontalAlignment(HorizontalAlignment::Center);
        example.TextAlignment(TextAlignment::Center);
        AutomationProperties::SetAutomationId(example, L"GeneratorExample");
        previewWell.Child(example);
        shown.Children().Append(previewWell);
        m_example = example;
        ShowAnotherPassword();

        auto withIcon = [](wchar_t const* glyph, hstring const& words)
        {
            StackPanel content;
            content.Orientation(Orientation::Horizontal);
            content.Spacing(8);
            FontIcon icon;
            icon.Glyph(glyph);
            icon.FontSize(14);
            content.Children().Append(icon);
            TextBlock text;
            text.Text(words);
            content.Children().Append(text);
            return content;
        };
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(8);
        buttons.HorizontalAlignment(HorizontalAlignment::Center);
        Button copy;
        copy.Style(nw::Styled(L"AccentButtonStyle"));
        copy.Content(withIcon(L"\uE8C8", nw::Word(L"ActionCopy")));
        copy.MinWidth(120);
        AutomationProperties::SetAutomationId(copy, L"GeneratorCopy");
        AutomationProperties::SetName(copy, nw::Word(L"ActionCopy"));
        copy.Click([this, example](auto&&, auto&&)
        {
            if (m_core)
            {
                nw::Copy(example.Text(), true, m_core->ClearClipboardSeconds());
            }
        });
        buttons.Children().Append(copy);
        Button another;
        another.Content(withIcon(L"\uE72C", nw::Word(L"SettingsAnother")));
        another.MinWidth(120);
        AutomationProperties::SetAutomationId(another, L"GeneratorAnother");
        AutomationProperties::SetName(another, nw::Word(L"SettingsAnother"));
        another.Click([this](auto&&, auto&&) { ShowAnotherPassword(); });
        buttons.Children().Append(another);
        shown.Children().Append(buttons);
        card.Child(shown);
        Rows().Children().Append(card);

        // Shared GeneratorOptions control (also used by ItemEditor's Generate flyout).
        auto made = AddGroup(L"GeneratorMadeOf");
        auto options = make<GeneratorOptions>();
        options.Margin(Thickness{ 16, 14, 16, 14 });
        made.Children().Append(options);
    }
}
