#pragma once

#include "SettingsView.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Settings and password generator view. The core defines all settings, types,
    // current values, allowed choices, and persistence; this view renders the categories
    // and rows and forwards user changes.
    struct SettingsView : SettingsViewT<SettingsView>
    {
        SettingsView()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~SettingsView();

        bool ShowsGenerator() const noexcept { return m_showsGenerator; }
        void ShowsGenerator(bool shows);
        void ShowHome();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTrailClicked(Microsoft::UI::Xaml::Controls::BreadcrumbBar const&, Microsoft::UI::Xaml::Controls::BreadcrumbBarItemClickedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        // Settings categories matching Windows Settings drill-down navigation.
        // Category::None displays the top-level category list.
        enum class Category { None, Account, General, Security, Browsers, AutoType, SshAgent };

        void Update();
        // Replaces every control on the page. Used when the page changes, or when its layout
        // depends on a setting that changed (see Layout); otherwise Refresh suffices.
        void Rebuild();
        // Brings the page's controls up to date with the core's settings without replacing
        // them, so the others do not flicker and the one being changed keeps the focus.
        void Refresh();
        // What a page's layout depends on beyond its category, such as whether the SSH agent's
        // setup is shown; the page is rebuilt only when this changes.
        std::wstring Layout();
        // Whether another program holds the Auto-Type shortcut while Auto-Type is on.
        bool TypingShortcutIsTaken();
        std::wstring m_layout;
        // How each control built from a setting shows the core's current value; see Refresh.
        std::vector<std::function<void()>> m_refreshes;
        // Navigates between the category list and a category page with a slide transition.
        void Show(Category category);
        // Completes navigation by rebuilding for `category` and optionally sliding in
        // (`deeper == true` slides from the right, `false` from the left, `nullopt` instant).
        void Arrive(Category category, std::optional<bool> deeper);
        // Returns true if slide animations should run (visible and OS animations enabled).
        bool Slides();
        void StopSliding();
        // Updates the top BreadcrumbBar to reflect the current page.
        void ShowTrail();
        // Resource key for a category's display title.
        static wchar_t const* Called(Category category);
        Microsoft::UI::Xaml::Media::Animation::Storyboard m_slide{ nullptr };
        // Pending navigation target while an exit animation is running.
        std::optional<Category> m_goingTo;
        // Builds the top-level category list.
        void BuildHome();
        // Builds the settings rows for a single category.
        void BuildCategory(Category category);
        // Registers or removes the title-bar back button handler for subpages.
        void OfferBack();
        Category m_category{ Category::None };
        // Renders the Account card (email, server, and Log Out button).
        void AddAccount(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        Microsoft::UI::Xaml::Controls::Button m_logOutButton{ nullptr };
        // Last category navigated back from, so focus returns to its card on the home list.
        Category m_cameFrom{ Category::None };
        uint32_t m_wayBack{ 0 };
        // Adds a settings card group with an optional section heading.
        Microsoft::UI::Xaml::Controls::StackPanel AddGroup(wchar_t const* word);
        // Adds a single core-backed setting row (ToggleSwitch or ComboBox) and returns its
        // control.
        Microsoft::UI::Xaml::Controls::Control AddSetting(Microsoft::UI::Xaml::Controls::StackPanel const& rows, NwSetting setting);
        // Renders SSH agent address and copyable shell/config setup buttons.
        void AddAgentSetup(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        // Builds the standalone password generator page.
        void BuildGenerator();
        // Generates a fresh password using current settings and updates the preview.
        void ShowAnotherPassword();
        Microsoft::UI::Xaml::Controls::TextBlock m_example{ nullptr };

        // Windows Hello unlock setup. Core stores the wrapped vault key and verifies the
        // master password when enabling; this view orchestrates the Windows Hello prompt.
        void AddDeviceUnlock(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void ShowDeviceUnlock();
        // Queries Windows Hello availability asynchronously and refreshes the row
        // (called whenever the view becomes visible or the window regains focus).
        void AskWhetherHelloIsSetUp();
        uint32_t m_comeBackTo{ 0 };
        int64_t m_shown{ 0 };
        void FollowDeviceUnlock(nw::Snapshot const& snapshot);
        winrt::fire_and_forget TurnDeviceUnlockOn();
        void TurnDeviceUnlockOff();
        void SayDeviceUnlockProblem(hstring const& why);
        Microsoft::UI::Xaml::Controls::ToggleSwitch m_helloSwitch{ nullptr };
        Microsoft::UI::Xaml::Controls::TextBlock m_helloNote{ nullptr };
        Microsoft::UI::Xaml::Controls::HyperlinkButton m_helloLink{ nullptr };
        Microsoft::UI::Xaml::Controls::InfoBar m_helloProblem{ nullptr };
        // Cached Windows Hello availability once queried.
        std::optional<bool> m_helloIsSetUp;
        // Guards for programmatic toggle updates, active Hello prompt, and pending core verification.
        bool m_isShowingHello{ false };
        bool m_isAskingHello{ false };
        bool m_isEnabling{ false };
        // Last Windows Hello setup error, cleared on the next attempt.
        hstring m_helloWhyNot;
        // Newly created Hello key handle awaiting core confirmation (deleted if setup fails).
        std::vector<uint8_t> m_pendingKey;

        // Auto-type shortcut recorder, usage notes, and registration conflict warnings.
        void AddTypingShortcut(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void AddTypingNotes(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        // Lists sites excluded from browser save-login prompts, with Remove buttons.
        void AddNeverSaves(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void ShowShortcutButton();
        Microsoft::UI::Xaml::Controls::Button m_shortcutButton{ nullptr };
        // True while capturing the next key combination for the auto-type shortcut.
        bool m_isTakingShortcut{ false };

        // Start-at-sign-in toggle backed by Windows Startup settings (Registry or StartupTask).
        void AddStartup(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void ShowStartup();
        // The version, Check for updates, and what the last check found; see Updater.h.
        void AddUpdates(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void ShowUpdates();
        Microsoft::UI::Xaml::Controls::Button m_checkButton{ nullptr };
        Microsoft::UI::Xaml::Controls::TextBlock m_updateNote{ nullptr };
        uint32_t m_followingUpdates{ 0 };
        Microsoft::UI::Xaml::Controls::ToggleSwitch m_startupSwitch{ nullptr };
        Microsoft::UI::Xaml::Controls::TextBlock m_startupNote{ nullptr };
        Microsoft::UI::Xaml::Controls::HyperlinkButton m_startupLink{ nullptr };
        Microsoft::UI::Xaml::Controls::InfoBar m_startupProblem{ nullptr };
        bool m_isShowingStartup{ false };
        hstring m_startupWhyNot;

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        bool m_showsGenerator{ false };
        // True while building or refreshing, so controls set from the core's values do not
        // send them back.
        bool m_isBuilding{ false };
        bool m_hasBuilt{ false };
        uint64_t m_revision{ 0 };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct SettingsView : SettingsViewT<SettingsView, implementation::SettingsView>
    {
    };
}
