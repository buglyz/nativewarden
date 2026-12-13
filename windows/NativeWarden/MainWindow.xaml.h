#pragma once

#include "MainWindow.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow()
        {
            // Xaml objects should not call InitializeComponent during construction.
            // See https://github.com/microsoft/cppwinrt/tree/master/nuget#initializecomponent
        }
        ~MainWindow();

        void InitializeComponent();

        // Subscribes to the core and displays whichever screen the current snapshot specifies.
        void Follow(std::shared_ptr<nw::Core> core);
        // Displays an error when the core fails to open.
        void ShowCoreProblem(std::wstring const& problem);
        // Shows the updater's notice of a newer version, as it changes; see Updater.h.
        void FollowUpdates();

        void OnSearchChanged(Microsoft::UI::Xaml::Controls::AutoSuggestBox const&, Microsoft::UI::Xaml::Controls::AutoSuggestBoxTextChangedEventArgs const&);
        void OnFind(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);
        void OnBack(Microsoft::UI::Xaml::Controls::TitleBar const&, Windows::Foundation::IInspectable const&);
        void OnBackKey(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);
        void OnSync(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLock(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTitleBarLaidOut(Windows::Foundation::IInspectable const&, Windows::Foundation::IInspectable const&);
        void OnKeyDown(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const&);
        void OnUpdateClosed(Microsoft::UI::Xaml::Controls::InfoBar const&, Windows::Foundation::IInspectable const&);

    private:
        // Aligns the title-bar search box directly above the VaultPage item list.
        void PlaceSearch();
        // Works around WinUI's TitleBar reserving the caption buttons' width in physical pixels
        // rather than DIPs, which pushes the Sync and Lock buttons away from the caption buttons
        // at display scales above 100% (microsoft/microsoft-ui-xaml#10344): sizes its padding
        // columns for the current scale.
        void FitTitleBar();
        // Shows or hides the search box depending on whether the vault list is visible.
        void ShowSearch(bool isOpen);
        void Update();
        // Shows a ContentDialog for pending core confirmation prompts (e.g., logout or
        // destructive actions) and forwards the user's answer. Dismisses automatically if
        // the core clears or replaces the prompt.
        void FollowConfirm(nw::Snapshot const& snapshot);
        winrt::fire_and_forget Ask(NwConfirm what, std::wstring subject);

        // Displays one-time notices from the core (such as settings being reset) in a
        // ContentDialog and marks them dismissed once acknowledged.
        void FollowNotice(nw::Snapshot const& snapshot);
        winrt::fire_and_forget Tell(NwNotice notice);
        Microsoft::UI::Xaml::Controls::ContentDialog m_notice{ nullptr };
        // Schedules a brief retry when another ContentDialog is currently open.
        void LookAgainShortly();

        // Handles pending SSH agent signing requests via Windows Hello or a ContentDialog,
        // as directed by the core, and forwards the decision back.
        void FollowSshRequest(nw::Snapshot const& snapshot);
        winrt::fire_and_forget AskAboutKey(uint64_t request, hstring title, hstring body);
        // Request IDs tracked for window activation, active dialog, and Windows Hello prompt.
        uint64_t m_noticedRequest{ 0 };
        uint64_t m_askedRequest{ 0 };
        uint64_t m_helloRequest{ 0 };
        Microsoft::UI::Xaml::Controls::ContentDialog m_keyQuestion{ nullptr };

        // Active confirmation dialog and the prompt it represents.
        Microsoft::UI::Xaml::Controls::ContentDialog m_question{ nullptr };
        NwConfirm m_asked{ NW_CONFIRM_NONE };
        std::wstring m_askedOf;
        // Timer for retrying dialogs when another ContentDialog is already displayed.
        Microsoft::UI::Dispatching::DispatcherQueueTimer m_askAgain{ nullptr };

        void ShowUpdate();
        uint32_t m_followingUpdates{ 0 };
        // What the update notice shows now, and its progress bar while downloading.
        std::optional<int> m_updateShows;
        Microsoft::UI::Xaml::Controls::ProgressBar m_updateProgress{ nullptr };

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Currently displayed screen once initialized.
        bool m_isShowing{ false };
        NwScreen m_shown{ NW_SCREEN_LOGGED_OUT };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
