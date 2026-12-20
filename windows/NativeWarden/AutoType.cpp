#include "pch.h"
#include "AutoType.h"

#include <UIAutomation.h>
#include <commctrl.h>

#include <atomic>
#include <thread>

#include "Desktop.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;

namespace nw
{
    namespace
    {
        constexpr wchar_t ListenerClass[] = L"NativeWarden.TypingShortcut";
        constexpr int ShortcutId = 1;

        HWND s_listener{ nullptr };
        bool s_listens{ false };
        // Active global auto-type shortcut bitmask from the core.
        uint32_t s_shortcut{ 0 };
        std::function<void()> s_pressed;
        // Per-field hotkeys use IDs starting at FirstFieldId.
        constexpr int FirstFieldId = 100;
        std::vector<bool> s_fieldListens;
        std::function<void(size_t)> s_fieldPressed;
        // Foreground changes in other apps, while watched (see WatchForeground).
        HWINEVENTHOOK s_foregroundHook{ nullptr };
        std::function<void(HWND)> s_foreground;

        void CALLBACK ForegroundChanged(HWINEVENTHOOK, DWORD, HWND window, LONG object, LONG, DWORD, DWORD)
        {
            if (object != OBJID_WINDOW || !window || !s_foreground)
            {
                return;
            }
            // Keep a copy in case the callback stops the watch.
            auto changed = s_foreground;
            changed(window);
        }

        LRESULT CALLBACK Hear(HWND window, UINT message, WPARAM wparam, LPARAM lparam);

        // Creates a hidden message-only window to receive WM_HOTKEY messages.
        void MakeListener()
        {
            if (s_listener)
            {
                return;
            }
            WNDCLASSEXW described{};
            described.cbSize = sizeof(described);
            described.lpfnWndProc = Hear;
            described.hInstance = GetModuleHandleW(nullptr);
            described.lpszClassName = ListenerClass;
            RegisterClassExW(&described);
            s_listener = CreateWindowExW(0, ListenerClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, described.hInstance, nullptr);
        }

        UINT ModifiersOf(uint32_t shortcut)
        {
            UINT modifiers = 0;
            modifiers |= (shortcut & NW_SHORTCUT_CONTROL) ? MOD_CONTROL : 0;
            modifiers |= (shortcut & NW_SHORTCUT_ALT) ? MOD_ALT : 0;
            modifiers |= (shortcut & NW_SHORTCUT_SHIFT) ? MOD_SHIFT : 0;
            modifiers |= (shortcut & NW_SHORTCUT_META) ? MOD_WIN : 0;
            return modifiers;
        }

        bool IsHeld(int key)
        {
            return (GetAsyncKeyState(key) & 0x8000) != 0;
        }

        INPUT KeyEvent(WORD key, bool isLetGo, bool isOnTheRight = false)
        {
            INPUT input{};
            input.type = INPUT_KEYBOARD;
            input.ki.wVk = key;
            input.ki.dwFlags = (isLetGo ? KEYEVENTF_KEYUP : 0) | (isOnTheRight ? KEYEVENTF_EXTENDEDKEY : 0);
            return input;
        }

        // Unassigned virtual key code used to suppress menu-bar/Start-menu activation
        // when releasing Alt or Win after a global hotkey.
        constexpr WORD NoKey = 0xE8;

        // Prevents the foreground app's menu bar (or the Start menu) from taking focus
        // when the user releases the hotkey modifiers.
        //
        // Because Windows consumes the final key of a WM_HOTKEY before it reaches the
        // foreground window, that app only sees Alt (or Win) go down and back up with no
        // intervening key. Releasing Alt alone activates the menu bar (Windows 11 Notepad
        // even does this if Alt is released while Ctrl is still held), which turns the
        // subsequent auto-typed characters into menu accelerators.
        //
        // Injecting an unassigned key press/release while Alt or Win is still down
        // cancels the lone-modifier trigger. Because some apps ignore keys pressed while
        // Ctrl is also held, we briefly lift and re-press Ctrl around the dummy key in a
        // single atomic SendInput batch.
        void KeepMenuFromTheKeyboard()
        {
            auto altIsHeld = IsHeld(VK_MENU);
            if (!altIsHeld && !IsHeld(VK_LWIN) && !IsHeld(VK_RWIN))
            {
                return;
            }
            std::vector<INPUT> keys;
            auto leftCtrl = altIsHeld && IsHeld(VK_LCONTROL);
            auto rightCtrl = altIsHeld && IsHeld(VK_RCONTROL);
            if (leftCtrl)
            {
                keys.push_back(KeyEvent(VK_LCONTROL, true));
            }
            if (rightCtrl)
            {
                keys.push_back(KeyEvent(VK_RCONTROL, true, true));
            }
            keys.push_back(KeyEvent(NoKey, false));
            keys.push_back(KeyEvent(NoKey, true));
            if (leftCtrl)
            {
                keys.push_back(KeyEvent(VK_LCONTROL, false));
            }
            if (rightCtrl)
            {
                keys.push_back(KeyEvent(VK_RCONTROL, false, true));
            }
            SendInput(static_cast<UINT>(keys.size()), keys.data(), sizeof(INPUT));
        }

        LRESULT CALLBACK Hear(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
        {
            if (message == WM_HOTKEY)
            {
                // Run immediately while the hotkey modifiers are still held.
                KeepMenuFromTheKeyboard();
            }
            if (message == WM_HOTKEY && wparam == ShortcutId)
            {
                if (s_pressed)
                {
                    // Copy the callback in case invoking it changes registrations.
                    auto pressed = s_pressed;
                    pressed();
                }
                return 0;
            }
            if (message == WM_HOTKEY && wparam >= FirstFieldId && s_fieldPressed)
            {
                auto pressed = s_fieldPressed;
                pressed(static_cast<size_t>(wparam) - FirstFieldId);
                return 0;
            }
            return DefWindowProcW(window, message, wparam, lparam);
        }

        // Queries a process's mandatory integrity level (UIPI blocks SendInput to higher-
        // integrity processes). Sets `isKeptFrom` to true if access was denied.
        std::optional<DWORD> RightsOf(HANDLE process, bool& isKeptFrom)
        {
            isKeptFrom = false;
            HANDLE token = nullptr;
            if (!OpenProcessToken(process, TOKEN_QUERY, &token))
            {
                isKeptFrom = GetLastError() == ERROR_ACCESS_DENIED;
                return std::nullopt;
            }
            std::optional<DWORD> rights;
            DWORD size = 0;
            GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &size);
            std::vector<uint8_t> held(size);
            if (size > 0 && GetTokenInformation(token, TokenIntegrityLevel, held.data(), size, &size))
            {
                auto label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(held.data());
                auto count = *GetSidSubAuthorityCount(label->Label.Sid);
                if (count > 0)
                {
                    rights = *GetSidSubAuthority(label->Label.Sid, count - 1);
                }
            }
            CloseHandle(token);
            return rights;
        }

        // Populates the executable path and UIPI reachability for the target process.
        void LookAtProgram(DWORD id, TypingTarget& target)
        {
            auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
            if (!process)
            {
                // Access denied indicates a higher-privilege process we cannot inject into.
                target.reachable = GetLastError() != ERROR_ACCESS_DENIED;
                return;
            }
            wchar_t path[1024]{};
            DWORD length = ARRAYSIZE(path);
            if (QueryFullProcessImageNameW(process, 0, path, &length))
            {
                target.program.assign(path, length);
            }
            auto isKeptFrom = false;
            auto ours = RightsOf(GetCurrentProcess(), isKeptFrom);
            auto theirs = RightsOf(process, isKeptFrom);
            if (ours && theirs)
            {
                target.reachable = *theirs <= *ours;
            }
            else if (!theirs)
            {
                // Access denied querying the token means the process has higher integrity.
                target.reachable = !isKeptFrom;
            }
            CloseHandle(process);
        }

        constexpr int Modifiers[] = { VK_CONTROL, VK_MENU, VK_SHIFT, VK_LWIN, VK_RWIN };

        // Waits until all modifier keys are released so synthesized characters are not
        // interpreted as keyboard shortcuts. If modifiers stay held past the timeout,
        // synthesizes key-up events to clear them.
        void WaitForModifiersUp()
        {
            for (int waited = 0; waited < 2000; waited += 20)
            {
                auto anyDown = false;
                for (auto key : Modifiers)
                {
                    anyDown = anyDown || IsHeld(key);
                }
                if (!anyDown)
                {
                    return;
                }
                Sleep(20);
            }
            // Release Alt last with a dummy key tap first so releasing Alt does not
            // activate the target window's menu bar (see KeepMenuFromTheKeyboard).
            std::vector<INPUT> released;
            for (auto key : Modifiers)
            {
                if (key != VK_MENU && IsHeld(key))
                {
                    released.push_back(KeyEvent(static_cast<WORD>(key), true));
                }
            }
            if (IsHeld(VK_MENU))
            {
                released.push_back(KeyEvent(NoKey, false));
                released.push_back(KeyEvent(NoKey, true));
                released.push_back(KeyEvent(VK_MENU, true));
            }
            if (!released.empty())
            {
                SendInput(static_cast<UINT>(released.size()), released.data(), sizeof(INPUT));
            }
        }

        // Characters are sent with KEYEVENTF_UNICODE rather than virtual key codes so
        // typing works regardless of keyboard layout or active IME. However, Windows
        // delivers Unicode characters out-of-band alongside key messages, so an app that
        // has not finished processing one character when the next arrives can drop or
        // duplicate characters (Windows 11 Notepad mangles rapid bursts into strings
        // like "test@example.cmm" even with fixed delays during occasional UI stalls).
        //
        // To pace typing reliably, we subscribe to UIA_Text_TextChangedEventId on the
        // focused element and wait for the event count to catch up after each character.
        // We only count change notifications (never reading the field text), which keeps
        // late events from being misattributed to subsequent characters.
        //
        // Controls that suppress text-change events (such as many password boxes) fall
        // back to a fixed inter-character delay after `SilencesBeforeTheClock` timeouts.
        // Empirically, 20 ms still caused ~33% errors in Notepad, while 36 ms had none;
        // 45 ms leaves a small safety margin.
        constexpr DWORD ToldWithin = 250;
        constexpr int SilencesBeforeTheClock = 2;
        constexpr DWORD BetweenCharacters = 45;

        // UI Automation handler that counts text-changed notifications.
        struct Told : winrt::implements<Told, IUIAutomationEventHandler>
        {
            HANDLE heard{ CreateEventW(nullptr, FALSE, FALSE, nullptr) };
            std::atomic<long> times{ 0 };

            ~Told()
            {
                if (heard)
                {
                    CloseHandle(heard);
                }
            }

            HRESULT STDMETHODCALLTYPE HandleAutomationEvent(IUIAutomationElement*, EVENTID) noexcept override
            {
                ++times;
                SetEvent(heard);
                return S_OK;
            }
        };

        // Subscribes to UI Automation text-change events on the focused control of the
        // target window. Must live on a non-UI MTA thread per UI Automation requirements.
        class Listening
        {
        public:
            explicit Listening(HWND window)
            {
                m_isSetUp = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
                DWORD program = 0;
                GetWindowThreadProcessId(window, &program);
                winrt::com_ptr<IUIAutomation2> automation;
                if (!m_isSetUp || FAILED(CoCreateInstance(__uuidof(CUIAutomation8), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(automation.put()))))
                {
                    return;
                }
                // Don't hang on unresponsive target apps.
                automation->put_ConnectionTimeout(700);
                automation->put_TransactionTimeout(700);
                winrt::com_ptr<IUIAutomationElement> field;
                int owner = 0;
                if (FAILED(automation->GetFocusedElement(field.put())) || !field
                    || FAILED(field->get_CurrentProcessId(&owner)) || static_cast<DWORD>(owner) != program)
                {
                    return;
                }
                CONTROLTYPEID kind = 0;
                if (SUCCEEDED(field->get_CurrentControlType(&kind)))
                {
                    m_isInMenu = kind == UIA_MenuBarControlTypeId || kind == UIA_MenuControlTypeId || kind == UIA_MenuItemControlTypeId;
                }
                if (m_isInMenu)
                {
                    return;
                }
                auto told = winrt::make_self<Told>();
                if (!told->heard)
                {
                    return;
                }
                if (SUCCEEDED(automation->AddAutomationEventHandler(UIA_Text_TextChangedEventId, field.get(), TreeScope_Element, nullptr, told.get())))
                {
                    m_automation = automation;
                    m_field = field;
                    m_told = told;
                }
            }

            ~Listening()
            {
                if (m_automation && m_field && m_told)
                {
                    m_automation->RemoveAutomationEventHandler(UIA_Text_TextChangedEventId, m_field.get(), m_told.get());
                }
                m_told = nullptr;
                m_field = nullptr;
                m_automation = nullptr;
                if (m_isSetUp)
                {
                    CoUninitialize();
                }
            }

            Listening(Listening const&) = delete;
            Listening& operator=(Listening const&) = delete;

            bool IsListening() const noexcept { return m_told != nullptr; }
            // True if keyboard focus is currently inside a menu (where typed letters
            // would invoke menu commands instead of entering text).
            bool IsInMenu() const noexcept { return m_isInMenu; }
            // Waits up to `within` ms for the text-changed count to reach `times`.
            bool WasTold(long times, DWORD within) noexcept
            {
                auto until = GetTickCount64() + within;
                while (m_told->times.load() < times)
                {
                    auto now = GetTickCount64();
                    if (now >= until || WaitForSingleObject(m_told->heard, static_cast<DWORD>(until - now)) != WAIT_OBJECT_0)
                    {
                        return m_told->times.load() >= times;
                    }
                }
                return true;
            }

        private:
            bool m_isSetUp{ false };
            bool m_isInMenu{ false };
            winrt::com_ptr<IUIAutomation2> m_automation;
            winrt::com_ptr<IUIAutomationElement> m_field;
            winrt::com_ptr<Told> m_told;
        };

        // Sends a single Unicode character key-down and key-up pair.
        bool SendOne(wchar_t character)
        {
            INPUT inputs[2]{};
            for (auto& input : inputs)
            {
                input.type = INPUT_KEYBOARD;
                input.ki.wScan = static_cast<WORD>(character);
                input.ki.dwFlags = KEYEVENTF_UNICODE;
            }
            inputs[1].ki.dwFlags |= KEYEVENTF_KEYUP;
            auto sent = SendInput(2, inputs, sizeof(INPUT));
            SecureZeroMemory(inputs, sizeof(inputs));
            return sent == 2;
        }
    }

    std::wstring ShortcutWords(uint32_t shortcut)
    {
        std::wstring words;
        for (auto const& [bit, word] : { std::pair{ NW_SHORTCUT_CONTROL, L"Ctrl+" }, std::pair{ NW_SHORTCUT_ALT, L"Alt+" },
                                         std::pair{ NW_SHORTCUT_SHIFT, L"Shift+" }, std::pair{ NW_SHORTCUT_META, L"Win+" } })
        {
            if (shortcut & static_cast<uint32_t>(bit))
            {
                words += word;
            }
        }
        words += static_cast<wchar_t>(shortcut & 0xFF);
        return words;
    }

    TypedText Typed(char const* text)
    {
        TypedText typed;
        auto bytes = text ? static_cast<int>(strlen(text)) : 0;
        if (bytes > 0)
        {
            auto units = MultiByteToWideChar(CP_UTF8, 0, text, bytes, nullptr, 0);
            typed.text.resize(static_cast<size_t>(units > 0 ? units : 0));
            if (units > 0)
            {
                MultiByteToWideChar(CP_UTF8, 0, text, bytes, typed.text.data(), units);
            }
        }
        return typed;
    }

    void WhenTypingShortcutPressed(std::function<void()> pressed)
    {
        s_pressed = std::move(pressed);
    }

    bool ListenForTypingShortcut(bool listens, uint32_t shortcut)
    {
        if (listens == s_listens && (!listens || shortcut == s_shortcut))
        {
            return s_listens;
        }
        if (s_listens)
        {
            UnregisterHotKey(s_listener, ShortcutId);
            s_listens = false;
        }
        if (!listens)
        {
            return false;
        }
        MakeListener();
        s_shortcut = shortcut;
        // Use MOD_NOREPEAT so holding the shortcut only fires once. The low byte is an
        // ASCII letter or digit, which matches Windows virtual-key codes.
        s_listens = s_listener && RegisterHotKey(s_listener, ShortcutId, ModifiersOf(shortcut) | MOD_NOREPEAT, shortcut & 0xFF);
        return s_listens;
    }

    std::vector<bool> ListenForFieldShortcuts(std::vector<uint32_t> const& shortcuts, std::function<void(size_t)> pressed)
    {
        for (size_t at = 0; at < s_fieldListens.size(); ++at)
        {
            if (s_fieldListens[at])
            {
                UnregisterHotKey(s_listener, FirstFieldId + static_cast<int>(at));
            }
        }
        s_fieldListens.assign(shortcuts.size(), false);
        s_fieldPressed = std::move(pressed);
        if (shortcuts.empty())
        {
            return {};
        }
        MakeListener();
        for (size_t at = 0; at < shortcuts.size(); ++at)
        {
            auto shortcut = shortcuts[at];
            s_fieldListens[at] = shortcut != 0 && s_listener
                && RegisterHotKey(s_listener, FirstFieldId + static_cast<int>(at), ModifiersOf(shortcut) | MOD_NOREPEAT, shortcut & 0xFF);
        }
        return s_fieldListens;
    }

    std::optional<TypingTarget> FindTypingTarget()
    {
        auto front = GetForegroundWindow();
        DWORD program = 0;
        if (front)
        {
            GetWindowThreadProcessId(front, &program);
        }
        if (!front || program == 0 || program == GetCurrentProcessId())
        {
            return std::nullopt;
        }
        TypingTarget target;
        target.window = front;
        std::wstring title(static_cast<size_t>(GetWindowTextLengthW(front)) + 1, L'\0');
        title.resize(static_cast<size_t>(GetWindowTextW(front, title.data(), static_cast<int>(title.size()))));
        target.title = std::move(title);
        LookAtProgram(program, target);
        return target;
    }

    void WatchForeground(bool watches, std::function<void(HWND)> changed)
    {
        s_foreground = watches ? std::move(changed) : nullptr;
        if (watches == (s_foregroundHook != nullptr))
        {
            return;
        }
        if (watches)
        {
            // Out of context, so Windows delivers each event through this thread's message
            // loop; NativeWarden's own windows are left out.
            s_foregroundHook = SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, nullptr, ForegroundChanged, 0, 0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
        }
        else
        {
            UnhookWinEvent(s_foregroundHook);
            s_foregroundHook = nullptr;
        }
    }

    bool IsAppWindow(HWND window)
    {
        if (!window || !IsWindow(window) || !IsWindowVisible(window) || GetAncestor(window, GA_ROOT) != window)
        {
            return false;
        }
        wchar_t named[64]{};
        GetClassNameW(window, named, static_cast<int>(std::size(named)));
        static constexpr std::wstring_view shell[] = {
            // The desktop.
            L"Progman", L"WorkerW",
            // The taskbar and its hidden notification icons.
            L"Shell_TrayWnd", L"Shell_SecondaryTrayWnd", L"NotifyIconOverflowWindow", L"TopLevelWindowForOverflowXamlIsland",
            // Start, search, and the shell's other flyouts.
            L"Windows.UI.Core.CoreWindow",
            // The task switcher.
            L"XamlExplorerHostIslandWindow", L"MultitaskingViewFrame", L"ForegroundStaging",
        };
        return std::find(std::begin(shell), std::end(shell), std::wstring_view{ named }) == std::end(shell);
    }

    void PutBackInFront(HWND window, std::function<void(bool)> then)
    {
        auto queue = DispatcherQueue::GetForCurrentThread();
        std::thread([queue, window, then = std::move(then)]() mutable
        {
            auto isInFront = false;
            for (int waited = 0; waited < 1500 && IsWindow(window); waited += 50)
            {
                if (PutInFront(window))
                {
                    isInFront = true;
                    break;
                }
                Sleep(50);
            }
            if (isInFront)
            {
                WaitForModifiersUp();
                // Give the restored window a brief moment to settle keyboard focus.
                Sleep(120);
                isInFront = GetForegroundWindow() == window;
            }
            queue.TryEnqueue([then = std::move(then), isInFront] { then(isInFront); });
        }).detach();
    }

    void TypeInto(HWND window, TypedText text, std::function<void(bool)> then)
    {
        auto queue = DispatcherQueue::GetForCurrentThread();
        std::thread([queue, window, text = std::move(text), then = std::move(then)]() mutable
        {
            // Ensure no modifier keys are still held before synthesizing text.
            WaitForModifiersUp();
            auto typedAll = true;
            {
                Listening field{ window };
                auto tells = field.IsListening();
                auto silences = 0;
                long typed = 0;
                if (field.IsInMenu())
                {
                    // Abort if focus is in a menu bar so characters don't trigger commands.
                    typedAll = false;
                }
                for (auto character : text.text)
                {
                    if (!typedAll)
                    {
                        break;
                    }
                    // Recheck before every character and abort if focus moved elsewhere.
                    if (GetForegroundWindow() != window)
                    {
                        typedAll = false;
                        break;
                    }
                    if (!SendOne(character))
                    {
                        typedAll = false;
                        break;
                    }
                    ++typed;
                    if (!tells)
                    {
                        Sleep(BetweenCharacters);
                    }
                    else if (field.WasTold(typed, ToldWithin))
                    {
                        silences = 0;
                    }
                    else if (++silences >= SilencesBeforeTheClock)
                    {
                        // Field isn't firing UIA text-change events; switch to timed pacing.
                        tells = false;
                    }
                }
            }
            queue.TryEnqueue([then = std::move(then), typedAll] { then(typedAll); });
        }).detach();
    }

    namespace
    {
        // Per-window state for non-activating floating panels (UI thread only).
        struct KeptOut
        {
            std::function<void()> inFrontAnyway;
            bool mayComeInFront{ false };
        };
        std::map<HWND, KeptOut> s_keptOut;

        LRESULT CALLBACK StayOut(HWND window, UINT message, WPARAM wparam, LPARAM lparam, UINT_PTR, DWORD_PTR)
        {
            auto found = s_keptOut.find(window);
            auto staysOut = found == s_keptOut.end() || !found->second.mayComeInFront;
            if (message == WM_MOUSEACTIVATE && staysOut)
            {
                // Process the click without activating the window.
                return MA_NOACTIVATE;
            }
            if (message == WM_ACTIVATE && LOWORD(wparam) != WA_INACTIVE && staysOut && found != s_keptOut.end() && found->second.inFrontAnyway)
            {
                auto putRight = found->second.inFrontAnyway;
                putRight();
            }
            if (message == WM_NCDESTROY)
            {
                s_keptOut.erase(window);
            }
            return DefSubclassProc(window, message, wparam, lparam);
        }
    }

    void KeepOutOfFront(HWND window, std::function<void()> inFrontAnyway)
    {
        if (!window)
        {
            return;
        }
        s_keptOut[window] = KeptOut{ std::move(inFrontAnyway), false };
        SetWindowSubclass(window, StayOut, 1, 0);
        auto style = GetWindowLongPtrW(window, GWL_EXSTYLE);
        SetWindowLongPtrW(window, GWL_EXSTYLE, style | WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_TOOLWINDOW);
        SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }

    void LetInFront(HWND window, bool allowed)
    {
        auto found = s_keptOut.find(window);
        if (found == s_keptOut.end() || found->second.mayComeInFront == allowed)
        {
            return;
        }
        found->second.mayComeInFront = allowed;
        // Mirror the state in WS_EX_NOACTIVATE as well.
        auto style = GetWindowLongPtrW(window, GWL_EXSTYLE);
        SetWindowLongPtrW(window, GWL_EXSTYLE, allowed ? (style & ~static_cast<LONG_PTR>(WS_EX_NOACTIVATE)) : (style | WS_EX_NOACTIVATE));
        SetWindowPos(window, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }

}
