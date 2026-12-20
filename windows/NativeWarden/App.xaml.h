#pragma once

#include "App.xaml.g.h"
#include "Core.h"
#include "CodePanel.h"
#include "SavePanel.h"
#include "TypingPanel.h"
#include "TypingPicker.h"

namespace winrt::NativeWarden::implementation
{
    struct App : AppT<App>
    {
        App();

        void OnLaunched(Microsoft::UI::Xaml::LaunchActivatedEventArgs const&);

    private:
        // Syncs the notification area icon with the core setting. When enabled, closing
        // the window hides the app to the tray instead of exiting, and relaunching or
        // clicking the icon restores it.
        void ApplyStatusIcon();
        void ShowWindow();
        void Quit();

        // Global auto-type into another application's window. The core owns the enabled
        // setting, shortcut binding, matching logic, and field sequence. When triggered,
        // we report the foreground window to the core and display whichever UI it directs:
        // the unlock screen, the login picker, or the field typing panel.
        void ApplyTypingShortcut();
        void TypingShortcutPressed();
        void FollowTyping();
        void GoBackToTypingWindow();
        // A login chosen in the main window ("Type into another app") waits for its window:
        // go back to the app window that was in front before NativeWarden, or else wait for
        // the next one the person goes to, and report it to the core.
        void StepAside();
        void TakeAim();
        void ForegroundChanged(HWND window);
        // The app window most recently in the foreground other than NativeWarden's, known
        // while Auto-Type is on, and whether a request waits for its window.
        HWND m_lastOther{ nullptr };
        bool m_isAiming{ false };
        std::unique_ptr<nw::TypingPicker> m_picker;
        std::unique_ptr<nw::TypingPanel> m_panel;
        // Floating panel offering a login's TOTP code after filling a page without a
        // code field. The core decides when to show it.
        std::unique_ptr<nw::CodePanel> m_code;
        std::unique_ptr<nw::SavePanel> m_save;
        // Active auto-type request state: the target foreground window and whether the
        // main window was hidden when the shortcut was pressed.
        uint64_t m_typingRequest{ 0 };
        HWND m_typingWindow{ nullptr };
        bool m_wasPutAway{ false };
        // Tracks which request already opened the unlock screen or restored focus to the
        // target window so each transition only runs once.
        uint64_t m_unlockShownFor{ 0 };
        uint64_t m_wentBackFor{ 0 };

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        bool m_staysWithoutWindow{ false };
        bool m_isQuitting{ false };
    };
}
