#pragma once

#include "Core.h"

// Finds and installs new versions of the app, for copies from GitHub Releases.
//
// Each release publishes a signed update list, `update.json`. The core reads it and checks its
// signature (`nw_update_list_read`); everything else is here: when to check, what to show, and
// installing. A check runs shortly after the app starts and then once a day, while the core's
// `update_checks` setting is on, and whenever the user asks. Nothing is downloaded until the
// user chooses to update. Then the installer the list names is downloaded, its size and SHA-256
// are checked against the list, the very file that was checked is run, silently and with
// `/RELAUNCH=1` so that it starts the app again, and the app quits so that it can be replaced.
//
// A copy unpacked from the zip is only told of a new version, with the release page to download
// it from. A package from the Microsoft Store has no updater: the Store updates it.
namespace nw
{
    enum class UpdatePhase
    {
        // Nothing to say: no check has finished, or the last found nothing worth saying.
        Idle,
        Checking,
        // A check the user asked for found nothing newer.
        UpToDate,
        // A newer version is out (see `UpdateState::version`).
        Available,
        Downloading,
        // The installer is running, and the app is about to quit.
        Installing,
        // Checking (`UpdateState::whileChecking`) or installing failed (`UpdateState::problem`).
        Failed,
    };

    struct UpdateState
    {
        UpdatePhase phase{ UpdatePhase::Idle };
        // The version on offer, and the page of its release.
        std::wstring version;
        std::wstring page;
        // What went wrong, for `UpdatePhase::Failed`.
        std::wstring problem;
        bool whileChecking{ false };
        // How much of the installer has arrived, from 0 to 1, while downloading.
        double progress{ 0 };
        // Whether the main window shows the notice: off once it is put off or the version skipped.
        bool noticed{ false };
    };

    class Updater
    {
    public:
        // Starts the updater for a copy that updates itself, and returns it; a package gets none.
        // `quit` ends the app, which the installer is waiting for.
        static Updater* Start(std::shared_ptr<Core> core, std::function<void()> quit);
        // The updater, or null where there is none.
        static Updater* Get();

        // Whether this copy installs an update itself (an installed copy) or only points at the
        // release page (a copy from the zip).
        bool InstallsItself() const { return m_installed; }
        UpdateState const& State() const { return m_state; }
        std::wstring Version() const;

        // Calls `changed` on the UI thread whenever the state changes.
        uint32_t Follow(std::function<void()> changed);
        void Unfollow(uint32_t following);

        // Checks now, saying what is found even when it is nothing.
        void CheckNow();
        // Downloads, checks and runs the installer; the user has agreed.
        void Install();
        // Opens the release page, for its notes or for a copy from the zip to download.
        void OpenPage() const;
        // Hides the notice until the next check.
        void Later();
        // Hides the notice for this version, until a newer one is out.
        void Skip();

    private:
        Updater(std::shared_ptr<Core> core, std::function<void()> quit);
        winrt::fire_and_forget Check(bool asked);
        winrt::fire_and_forget Download();
        void Fail(std::wstring problem, bool whileChecking);
        void Changed();
        void Schedule(std::chrono::milliseconds after);

        std::shared_ptr<Core> m_core;
        std::function<void()> m_quit;
        winrt::Microsoft::UI::Dispatching::DispatcherQueue m_queue{ nullptr };
        winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer m_timer{ nullptr };
        bool m_installed{ false };
        UpdateState m_state;
        // The installer the current offer names.
        std::wstring m_url;
        uint64_t m_size{ 0 };
        std::string m_sha256;
        std::map<uint32_t, std::function<void()>> m_followers;
        uint32_t m_nextFollower{ 1 };
    };
}
