#pragma once

#include "Core.h"

namespace nw
{
    // Floating panel that offers a login's TOTP code after the browser extension fills a
    // page without a 2FA field (many sites ask for the code on a second step after the
    // extension popup has closed).
    //
    // Displays the current code, a countdown ring, and Copy / Type buttons with optional
    // global shortcuts. Because the panel never steals keyboard focus, global shortcuts
    // allow using it from the keyboard while typing into the browser.
    //
    // The core controls offer lifetime, whether auto-type is enabled, and shortcut
    // bindings; this class renders the panel and refreshes the code as each period ends.
    class CodePanel
    {
    public:
        explicit CodePanel(std::shared_ptr<Core> core);
        ~CodePanel();
        CodePanel(CodePanel const&) = delete;
        CodePanel& operator=(CodePanel const&) = delete;

        // Displays or updates the active code offer. New offers are positioned near the
        // filled form fields (or near the cursor if unknown) while avoiding `taken`.
        void Show(Snapshot const& snapshot, std::optional<RECT> const& taken = std::nullopt);
        void Hide();
        bool IsShown() const noexcept { return m_isShown; }
        // Current screen bounds while visible, so other floating panels can avoid overlap.
        std::optional<RECT> Frame() const;

    private:
        void Build();
        // Positions the panel near `fields` (or the cursor), kept inside the monitor and
        // clear of `taken`.
        void Place(std::optional<RECT> const& fields, std::optional<RECT> const& taken);
        // Fetches and displays the current TOTP code from the core.
        void ShowCode();
        // Polls the foreground target window and updates the countdown ring.
        void Look();
        void Listen();
        void Use(NwCodeUse use);
        void SetDragRegion();
        HWND Handle() const;

        std::shared_ptr<Core> m_core;
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Grid m_header{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_login{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_close{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_code{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_seconds{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::ProgressRing m_left{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_copy{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_type{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_copyKeys{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_typeKeys{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Border m_copyCap{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Border m_typeCap{ nullptr };
        winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer m_watch{ nullptr };

        uint64_t m_offer{ 0 };
        bool m_types{ false };
        // Currently registered global shortcuts (cached to avoid redundant re-registration).
        std::vector<uint32_t> m_listened;
        // Most recent foreground window belonging to another process (auto-type target).
        HWND m_target{ nullptr };
        // Expiration tick (GetTickCount64) and total TOTP period in seconds.
        uint64_t m_runsOut{ 0 };
        uint32_t m_period{ 30 };
        bool m_isShown{ false };
        bool m_isGoing{ false };
    };
}
