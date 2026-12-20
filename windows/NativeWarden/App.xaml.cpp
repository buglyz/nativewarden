#include "pch.h"
#include "App.xaml.h"
#include "MainWindow.xaml.h"
#include "AutoType.h"
#include "Clipboard.h"
#include "Desktop.h"
#include "Startup.h"
#include "Tray.h"
#include "Updater.h"
#include "Words.h"

#include <winrt/Microsoft.UI.Windowing.h>

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace winrt::NativeWarden::implementation
{
    App::App()
    {
        // Xaml objects should not call InitializeComponent during construction.
        // See https://github.com/microsoft/cppwinrt/tree/master/nuget#initializecomponent
    }

    void App::OnLaunched([[maybe_unused]] LaunchActivatedEventArgs const& e)
    {
        // Single instance per profile: a second launch brings the running instance to
        // the foreground (or tells it to quit) and exits immediately.
        if (!nw::BecomeTheOnlyOne())
        {
            Exit();
            return;
        }
        if (nw::WasStartedToQuit())
        {
            // Launched with --quit, but no running instance was found.
            nw::StopListening();
            Exit();
            return;
        }

        // In Windows high-contrast themes, let the app use the system theme colors
        // directly instead of WinUI's automatic white-on-black backplate override. All
        // colors come from the theme or the high-contrast overrides in App.xaml.
        HighContrastAdjustment(ApplicationHighContrastAdjustment::None);

        std::wstring problem;
        m_core = nw::Core::Open(problem);
        nw::Share(m_core);

        auto window = make<MainWindow>();
        auto shown = get_self<MainWindow>(window);
        if (m_core)
        {
            shown->Follow(m_core);
        }
        else
        {
            shown->ShowCoreProblem(problem);
        }
        m_window = window;
        nw::MainWindowIs(m_window);
        if (m_core)
        {
            nw::TellOfLeavingAndComing(m_core);
        }

        // Handlers for tray menu commands and second-instance launch requests.
        nw::Requests requests;
        requests.open = [this] { ShowWindow(); };
        requests.lock = [this]
        {
            if (m_core)
            {
                m_core->Lock();
            }
        };
        requests.canLock = [this] { return m_core && m_core->Take().Can(NW_COMMAND_LOCK); };
        requests.quit = [this] { Quit(); };
        nw::ListenForRequests(std::move(requests));
        if (m_core)
        {
            m_picker = std::make_unique<nw::TypingPicker>(m_core);
            m_panel = std::make_unique<nw::TypingPanel>(m_core);
            m_code = std::make_unique<nw::CodePanel>(m_core);
            // Reviewing a browser save offer opens the item editor in the main window,
            // so bring the main window forward when requested.
            m_save = std::make_unique<nw::SavePanel>(m_core, [this] { ShowWindow(); });
            // A copy from GitHub Releases finds and installs new versions; the installer it
            // runs waits for this copy to quit.
            if (nw::Updater::Start(m_core, [this] { Quit(); }))
            {
                shown->FollowUpdates();
            }
            nw::WhenTypingShortcutPressed([this] { TypingShortcutPressed(); });
            m_following = m_core->Follow([this]
            {
                ApplyStatusIcon();
                ApplyTypingShortcut();
                // The core ensures CodePanel and TypingPanel are never active at the
                // same time. Since they share global field hotkey IDs, hide the code
                // panel before updating the typing panel so hotkeys are unregistered
                // before the other panel claims them.
                auto offered = m_core->Take().CodeOffer() != 0;
                if (!offered && m_code)
                {
                    m_code->Hide();
                }
                FollowTyping();
                // Pass each panel the other's frame so they avoid overlapping if both
                // are visible at once.
                if (offered && m_code)
                {
                    m_code->Show(m_core->Take(), m_save ? m_save->Frame() : std::nullopt);
                }
                // Floating prompt for saving a login submitted in the browser (pointer-
                // only; no global shortcuts).
                if (m_save)
                {
                    auto snapshot = m_core->Take();
                    if (snapshot.SaveOffer() != 0)
                    {
                        m_save->Show(snapshot, m_code ? m_code->Frame() : std::nullopt);
                    }
                    else
                    {
                        m_save->Hide();
                    }
                }
            });
        }
        ApplyStatusIcon();
        ApplyTypingShortcut();

        // Closing the window exits the app unless the tray icon is enabled, in which
        // case we hide the window and keep running in the background for `nw` and `ssh`.
        m_window.AppWindow().Closing([this](auto&&, Microsoft::UI::Windowing::AppWindowClosingEventArgs const& args)
        {
            if (m_staysWithoutWindow && !m_isQuitting)
            {
                args.Cancel(true);
                m_window.AppWindow().Hide();
            }
        });
        // Clear any copied secret from the clipboard on exit.
        m_window.Closed([this](auto&&, auto&&)
        {
            nw::TakeSecretOff();
            nw::StopListening();
            nw::ListenForTypingShortcut(false, 0);
            nw::WatchForeground(false, nullptr);
            // Close auxiliary floating panels so the app exits cleanly once the main
            // window closes.
            m_picker.reset();
            m_panel.reset();
            m_code.reset();
            m_save.reset();
        });
        // When launched automatically at Windows sign-in with the tray icon enabled,
        // stay hidden until opened (if the core says to start quietly). Always show the
        // window if the core failed to initialize so the user sees the error.
        if (m_core && m_core->StartsQuietly(!nw::WasStartedAtSignIn()))
        {
            return;
        }
        m_window.Activate();
    }

    void App::ApplyStatusIcon()
    {
        auto wants = m_core && m_core->Setting(NW_SETTING_STATUS_ICON) != 0;
        nw::TrayWords words{ std::wstring{ nw::Word(L"TrayTip") }, std::wstring{ nw::Word(L"TrayOpen") },
                             std::wstring{ nw::Word(L"TrayLock") }, std::wstring{ nw::Word(L"TrayQuit") } };
        nw::ShowTrayIcon(wants, words);
        m_staysWithoutWindow = wants;
    }

    void App::ApplyTypingShortcut()
    {
        auto listens = m_core && m_core->UsesTypingShortcut();
        nw::ListenForTypingShortcut(listens, m_core ? m_core->TypingShortcut() : 0);
        // While Auto-Type is on, keep track of the app window in front, to type a login
        // chosen in the main window into.
        auto watches = m_core && m_core->Setting(NW_SETTING_AUTOTYPE) != 0;
        nw::WatchForeground(watches, [this](HWND window) { ForegroundChanged(window); });
        if (!watches)
        {
            m_lastOther = nullptr;
        }
    }

    void App::TypingShortcutPressed()
    {
        auto target = nw::FindTypingTarget();
        if (!target || !m_core || m_isQuitting)
        {
            return;
        }
        auto wasPutAway = !IsWindowVisible(nw::MainWindowHandle());
        auto request = m_core->TypeInto(target->title, target->program, target->reachable);
        if (request == 0)
        {
            return;
        }
        m_typingRequest = request;
        m_typingWindow = target->window;
        m_wasPutAway = wasPutAway;
        FollowTyping();
    }

    void App::FollowTyping()
    {
        if (!m_core || !m_picker || !m_panel)
        {
            return;
        }
        auto snapshot = m_core->Take();
        auto request = snapshot.TypingRequest();
        // "Type into another app" in the main window starts a request of this app's own,
        // waiting for the window to type into.
        if (snapshot.TypingStage() == NW_TYPING_STAGE_TARGET && request != m_typingRequest)
        {
            m_typingRequest = request;
            m_typingWindow = nullptr;
            m_wasPutAway = false;
            StepAside();
        }
        // Only respond to the auto-type request initiated by this app instance.
        auto stage = request == m_typingRequest ? snapshot.TypingStage() : NW_TYPING_STAGE_NONE;
        m_isAiming = stage == NW_TYPING_STAGE_TARGET;
        switch (stage)
        {
        case NW_TYPING_STAGE_TARGET:
            // Nothing to show until the window is known; see TakeAim.
            m_picker->Hide();
            m_panel->Hide();
            break;
        case NW_TYPING_STAGE_UNLOCK:
            // Vault is locked; bring up the unlock screen so the user can proceed.
            m_picker->Hide();
            m_panel->Hide();
            if (m_unlockShownFor != request)
            {
                m_unlockShownFor = request;
                ShowWindow();
            }
            break;
        case NW_TYPING_STAGE_CHOOSE:
        case NW_TYPING_STAGE_PASSWORD:
        case NW_TYPING_STAGE_UNREACHABLE:
            m_panel->Hide();
            m_picker->Show(snapshot, m_typingWindow);
            break;
        case NW_TYPING_STAGE_FIELDS:
            m_picker->Hide();
            // Return focus to the target window after unlocking or choosing a login so
            // typed fields land in the right place.
            if (m_wentBackFor != request)
            {
                m_wentBackFor = request;
                GoBackToTypingWindow();
            }
            m_panel->Show(snapshot, m_typingWindow);
            break;
        default:
            m_picker->Hide();
            m_panel->Hide();
            break;
        }
    }

    void App::StepAside()
    {
        auto back = m_lastOther;
        if (!back || !IsWindow(back) || !IsWindowVisible(back))
        {
            // Nothing to go back to: the next window the person goes to is typed into.
            return;
        }
        if (IsIconic(back))
        {
            ::ShowWindow(back, SW_RESTORE);
        }
        nw::PutBackInFront(back, [this](bool) { TakeAim(); });
    }

    void App::TakeAim()
    {
        if (!m_core || m_isQuitting)
        {
            return;
        }
        auto snapshot = m_core->Take();
        if (snapshot.TypingStage() != NW_TYPING_STAGE_TARGET || snapshot.TypingRequest() != m_typingRequest)
        {
            return;
        }
        auto target = nw::FindTypingTarget();
        if (!target || !nw::IsAppWindow(target->window))
        {
            return;
        }
        m_typingWindow = target->window;
        m_core->TypingTarget(m_typingRequest, target->title, target->program, target->reachable);
        FollowTyping();
    }

    void App::ForegroundChanged(HWND window)
    {
        if (!nw::IsAppWindow(window))
        {
            return;
        }
        m_lastOther = window;
        if (m_isAiming)
        {
            TakeAim();
        }
    }

    void App::GoBackToTypingWindow()
    {
        if (GetForegroundWindow() == m_typingWindow)
        {
            return;
        }
        // Re-hide the main window if it was hidden before auto-type opened it to unlock.
        if (m_wasPutAway && m_staysWithoutWindow && m_window && IsWindowVisible(nw::MainWindowHandle()))
        {
            m_window.AppWindow().Hide();
        }
        nw::PutBackInFront(m_typingWindow, [](bool) {});
    }

    void App::ShowWindow()
    {
        if (m_window)
        {
            m_window.AppWindow().Show();
            nw::ComeForward();
        }
    }

    void App::Quit()
    {
        m_isQuitting = true;
        if (m_window)
        {
            m_window.Close();
        }
    }
}
