#pragma once

#include "nativewarden.h"

// Windows-side mechanics for global auto-type: registering global hotkeys, identifying
// the foreground target window, and synthesizing Unicode keystrokes.
//
// Login matching, field selection, and prompting policy all live in the Rust core.
namespace nw
{
    // Formats a core shortcut bitmask for display (for example, "Ctrl+Alt+B").
    std::wstring ShortcutWords(uint32_t shortcut);

    // Sets the callback invoked on the listener thread when the global auto-type hotkey
    // is pressed.
    void WhenTypingShortcutPressed(std::function<void()> pressed);
    // Registers or unregisters the global auto-type hotkey on the calling thread.
    // Returns whether the hotkey is active (registration can fail if another app already
    // holds it). Calling with the current state is a no-op.
    bool ListenForTypingShortcut(bool listens, uint32_t shortcut);

    // Registers global hotkeys for the active floating panel's actions, replacing any
    // previous registrations. Pass 0 for entries without a shortcut, or an empty vector
    // to clear all bindings. Calls `pressed` with the entry index on the calling thread
    // and returns which bindings succeeded.
    std::vector<bool> ListenForFieldShortcuts(std::vector<uint32_t> const& shortcuts, std::function<void(size_t)> pressed);

    // Metadata about the foreground window captured when the auto-type hotkey fired.
    struct TypingTarget
    {
        HWND window{ nullptr };
        std::wstring title;
        // Executable path of the owning process, if accessible.
        std::wstring program;
        // False if UIPI blocks synthesized input (for example, an elevated process).
        bool reachable{ true };
    };

    // Returns info for the current foreground window, or std::nullopt if none is active
    // or the foreground window belongs to NativeWarden.
    std::optional<TypingTarget> FindTypingTarget();

    // While `watches`, calls `changed` on the calling thread with each window another app
    // brings to the foreground. Pass false to stop; calling with the current state only
    // replaces `changed`.
    void WatchForeground(bool watches, std::function<void(HWND)> changed);
    // Whether `window` is an app's own top-level window that a login could be typed into,
    // rather than part of the Windows shell: the desktop, taskbar, Start, or task switcher.
    bool IsAppWindow(HWND window);

    // UTF-16 text buffer to auto-type; non-copyable and zeroed on destruction.
    struct TypedText
    {
        std::vector<wchar_t> text;

        TypedText() = default;
        TypedText(TypedText&&) noexcept = default;
        TypedText& operator=(TypedText&&) noexcept = default;
        TypedText(TypedText const&) = delete;
        TypedText& operator=(TypedText const&) = delete;
        ~TypedText()
        {
            SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
        }
    };
    // Converts UTF-8 text from the core into a zero-on-drop UTF-16 buffer for typing.
    TypedText Typed(char const* text);

    // Restores focus to `window`, waits for modifier keys to be released, and invokes
    // `then` on the calling thread with whether `window` is in the foreground.
    void PutBackInFront(HWND window, std::function<void(bool)> then);

    // Synthesizes `text` into `window`, stopping immediately if focus moves to another
    // window. Invokes `then` on the calling thread with whether all characters were sent.
    void TypeInto(HWND window, TypedText text, std::function<void(bool)> then);

    // Configures `window` as a topmost, non-activating tool window so clicking it does
    // not steal keyboard focus from the target app. Uses WS_EX_NOACTIVATE, intercepts
    // WM_MOUSEACTIVATE with MA_NOACTIVATE, and invokes `inFrontAnyway` if Windows
    // activates the window despite those hints.
    void KeepOutOfFront(HWND window, std::function<void()> inFrontAnyway);
    // Temporarily allows or disallows click-activation on a window configured with
    // KeepOutOfFront (for example, when it shows an input box). Keeps the window
    // topmost and hidden from the taskbar. No-op for unmanaged windows.
    void LetInFront(HWND window, bool allowed);
}
