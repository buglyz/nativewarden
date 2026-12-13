#include "pch.h"
#include "Desktop.h"
#include "Layout.h"

#include <commctrl.h>
#include <microsoft.ui.xaml.window.h>
#include <shcore.h>
#include <shellscalingapi.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>
#include <winrt/Windows.Storage.Streams.h>
#include <wtsapi32.h>

#include "Core.h"
#include "Resource.h"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shcore.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace nw
{
    namespace
    {
        HWND s_window{ nullptr };
        std::weak_ptr<Core> s_told;
        // Subscribers notified when the app returns to the foreground.
        std::map<uint32_t, std::function<void()>> s_comeBackTo;
        uint32_t s_lastComeBackTo{ 0 };

        void WasComeBackTo()
        {
            // Iterate a copy in case a handler unsubscribes itself.
            auto told = s_comeBackTo;
            for (auto const& [_, then] : told)
            {
                then();
            }
        }

        // Subscribers notified when the app loses focus to another app.
        std::map<uint32_t, std::function<void()>> s_left;
        // Back-navigation stack ordered by registration ID.
        std::map<uint32_t, std::function<void()>> s_waysBack;
        std::function<void()> s_wayBackChanged;
        // Tracks whether the vault item list is currently visible.
        bool s_listInSight = true;
        std::function<void()> s_listInSightChanged;

        void WasLeft()
        {
            auto told = s_left;
            for (auto const& [_, then] : told)
            {
                then();
            }
        }

        // Window subclass procedure watching session lock, power suspend, and app focus.
        LRESULT CALLBACK Watch(HWND window, UINT message, WPARAM wparam, LPARAM lparam, UINT_PTR, DWORD_PTR)
        {
            if (message == WM_ACTIVATEAPP && wparam)
            {
                if (auto core = s_told.lock())
                {
                    core->NotePresent();
                }
                WasComeBackTo();
            }
            if (message == WM_ACTIVATEAPP && !wparam)
            {
                WasLeft();
            }
            auto isLeft = false;
            if (message == WM_WTSSESSION_CHANGE)
            {
                isLeft = wparam == WTS_SESSION_LOCK || wparam == WTS_CONSOLE_DISCONNECT || wparam == WTS_REMOTE_DISCONNECT;
            }
            else if (message == WM_POWERBROADCAST)
            {
                isLeft = wparam == PBT_APMSUSPEND;
            }
            if (isLeft)
            {
                if (auto core = s_told.lock())
                {
                    core->NoteAway();
                }
            }
            return DefSubclassProc(window, message, wparam, lparam);
        }

        // Displays a modal file dialog over the main window and returns the chosen path.
        std::optional<std::wstring> Chosen(IFileDialog* dialog)
        {
            if (FAILED(dialog->Show(s_window)))
            {
                // User canceled the dialog.
                return std::nullopt;
            }
            winrt::com_ptr<IShellItem> item;
            PWSTR path = nullptr;
            if (FAILED(dialog->GetResult(item.put())) || FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) || !path)
            {
                return std::nullopt;
            }
            std::wstring chosen{ path };
            CoTaskMemFree(path);
            return chosen;
        }
    }

    void MainWindowIs(winrt::Microsoft::UI::Xaml::Window const& window)
    {
        if (auto native = window.try_as<::IWindowNative>())
        {
            native->get_WindowHandle(&s_window);
        }
        GiveAppIcon(s_window);
        // Set a sensible initial window size clamped to the monitor work area rather than
        // accepting Windows' default fraction of the screen (which stretches too wide on
        // ultrawide monitors).
        if (s_window)
        {
            auto dots = static_cast<int>(GetDpiForWindow(s_window));
            auto width = MulDiv(FirstWidth, dots, 96);
            auto height = MulDiv(FirstHeight, dots, 96);
            MONITORINFO screen{ sizeof(screen) };
            if (GetMonitorInfoW(MonitorFromWindow(s_window, MONITOR_DEFAULTTONEAREST), &screen))
            {
                width = (std::min)(width, static_cast<int>(screen.rcWork.right - screen.rcWork.left));
                height = (std::min)(height, static_cast<int>(screen.rcWork.bottom - screen.rcWork.top));
            }
            SetWindowPos(s_window, nullptr, 0, 0, width, height, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }

    HWND MainWindowHandle()
    {
        return s_window;
    }

    namespace
    {
        // Loads the embedded app icon at the requested pixel size. Shared icons are owned
        // by Windows; unshared icons must be destroyed by the caller.
        HICON AppIcon(int across, int down, bool isShared)
        {
            return static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(NW_APP_ICON), IMAGE_ICON,
                                                 across, down, LR_DEFAULTCOLOR | (isShared ? LR_SHARED : 0)));
        }
    }

    void GiveAppIcon(HWND window)
    {
        if (!window)
        {
            return;
        }
        // Set both large (taskbar/Alt-Tab) and small (caption/tray) window icons.
        if (auto larger = AppIcon(GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), true))
        {
            SendMessageW(window, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(larger));
        }
        if (auto smaller = AppIcon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), true))
        {
            SendMessageW(window, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(smaller));
        }
    }

    HICON SmallAppIcon()
    {
        return AppIcon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), false);
    }

    winrt::Microsoft::UI::Xaml::Media::ImageSource AppIconPicture(int side)
    {
        // Locate the 256px PNG entry in the embedded icon group and decode it directly.
        auto module = GetModuleHandleW(nullptr);
        auto listed = FindResourceW(module, MAKEINTRESOURCEW(NW_APP_ICON), RT_GROUP_ICON);
        auto list = listed ? LoadResource(module, listed) : nullptr;
        auto pictures = list ? static_cast<PBYTE>(LockResource(list)) : nullptr;
        if (!pictures)
        {
            return nullptr;
        }
        auto largest = LookupIconIdFromDirectoryEx(pictures, TRUE, 256, 256, LR_DEFAULTCOLOR);
        auto found = largest ? FindResourceW(module, MAKEINTRESOURCEW(largest), RT_ICON) : nullptr;
        auto loaded = found ? LoadResource(module, found) : nullptr;
        auto bytes = loaded ? static_cast<uint8_t const*>(LockResource(loaded)) : nullptr;
        auto size = found ? SizeofResource(module, found) : 0;
        if (!bytes || size == 0)
        {
            return nullptr;
        }
        winrt::com_ptr<IStream> memory;
        memory.attach(SHCreateMemStream(bytes, size));
        winrt::Windows::Storage::Streams::IRandomAccessStream stream{ nullptr };
        if (!memory || FAILED(CreateRandomAccessStreamOverStream(memory.get(), BSOS_DEFAULT, winrt::guid_of<winrt::Windows::Storage::Streams::IRandomAccessStream>(), winrt::put_abi(stream))))
        {
            return nullptr;
        }
        try
        {
            winrt::Microsoft::UI::Xaml::Media::Imaging::BitmapImage picture;
            picture.DecodePixelType(winrt::Microsoft::UI::Xaml::Media::Imaging::DecodePixelType::Logical);
            picture.DecodePixelWidth(side);
            picture.DecodePixelHeight(side);
            picture.SetSource(stream);
            return picture;
        }
        catch (winrt::hresult_error const&)
        {
            return nullptr;
        }
    }

    uint32_t WhenComeBackTo(std::function<void()> then)
    {
        s_comeBackTo.emplace(++s_lastComeBackTo, std::move(then));
        return s_lastComeBackTo;
    }

    void NoLongerWhenComeBackTo(uint32_t told)
    {
        s_comeBackTo.erase(told);
    }

    uint32_t WhenLeft(std::function<void()> then)
    {
        s_left.emplace(++s_lastComeBackTo, std::move(then));
        return s_lastComeBackTo;
    }

    void NoLongerWhenLeft(uint32_t told)
    {
        s_left.erase(told);
    }

    uint32_t OfferWayBack(std::function<void()> back)
    {
        auto had = !s_waysBack.empty();
        s_waysBack.emplace(++s_lastComeBackTo, std::move(back));
        if (!had && s_wayBackChanged)
        {
            s_wayBackChanged();
        }
        return s_lastComeBackTo;
    }

    void NoWayBack(uint32_t offered)
    {
        if (s_waysBack.erase(offered) > 0 && s_waysBack.empty() && s_wayBackChanged)
        {
            s_wayBackChanged();
        }
    }

    bool HasWayBack()
    {
        return !s_waysBack.empty();
    }

    void GoBack()
    {
        if (!s_waysBack.empty())
        {
            // Copy before invoking because the handler typically pops itself.
            auto back = s_waysBack.rbegin()->second;
            back();
        }
    }

    void WhenWayBackChanges(std::function<void()> changed)
    {
        s_wayBackChanged = std::move(changed);
    }

    void ListIsInSight(bool inSight)
    {
        if (s_listInSight != inSight)
        {
            s_listInSight = inSight;
            if (s_listInSightChanged)
            {
                s_listInSightChanged();
            }
        }
    }

    bool IsListInSight()
    {
        return s_listInSight;
    }

    void WhenListInSightChanges(std::function<void()> changed)
    {
        s_listInSightChanged = std::move(changed);
    }

    bool PutInFront(HWND window)
    {
        if (!window)
        {
            return false;
        }
        if (GetForegroundWindow() == window)
        {
            return true;
        }
        // Try directly first (works when our app already holds foreground).
        SetForegroundWindow(window);
        if (GetForegroundWindow() == window)
        {
            return true;
        }
        // Send a zero-delta mouse input and retry (see header comment).
        INPUT nothing{};
        nothing.type = INPUT_MOUSE;
        SendInput(1, &nothing, sizeof(nothing));
        SetForegroundWindow(window);
        return GetForegroundWindow() == window;
    }

    void ComeForward()
    {
        if (!s_window)
        {
            return;
        }
        // Unhide first if the window was minimized to the tray.
        if (!IsWindowVisible(s_window))
        {
            ShowWindow(s_window, SW_SHOW);
        }
        if (IsIconic(s_window))
        {
            ShowWindow(s_window, SW_RESTORE);
        }
        if (!PutInFront(s_window))
        {
            FLASHWINFO flash{ sizeof(flash), s_window, FLASHW_ALL | FLASHW_TIMERNOFG, 3, 0 };
            FlashWindowEx(&flash);
        }
    }

    std::optional<RECT> PlaceBeside(std::optional<RECT> const& fields, std::optional<RECT> const& taken, int width, int height, HWND own)
    {
        // Offsets in DIPs from the cursor or anchor rect.
        constexpr int Away = 16;
        constexpr int Beside = 12;

        auto front = GetForegroundWindow();
        auto on = MonitorFromWindow(front ? front : own, MONITOR_DEFAULTTONEAREST);
        MONITORINFO there{};
        there.cbSize = sizeof(there);
        UINT wide = 96;
        UINT tall = 96;
        if (GetMonitorInfoW(on, &there) && SUCCEEDED(GetDpiForMonitor(on, MDT_EFFECTIVE_DPI, &wide, &tall)))
        {
            // Build the exclusion rect from the form fields (if on this monitor) and any
            // existing floating panel (`taken`).
            std::optional<RECT> at;
            if (fields)
            {
                RECT measured{
                    MulDiv(fields->left, static_cast<int>(wide), 96), MulDiv(fields->top, static_cast<int>(tall), 96),
                    MulDiv(fields->right, static_cast<int>(wide), 96), MulDiv(fields->bottom, static_cast<int>(tall), 96)
                };
                POINT middle{ (measured.left + measured.right) / 2, (measured.top + measured.bottom) / 2 };
                if (PtInRect(&there.rcMonitor, middle))
                {
                    at = measured;
                }
            }
            if (taken)
            {
                POINT middle{ (taken->left + taken->right) / 2, (taken->top + taken->bottom) / 2 };
                if (PtInRect(&there.rcMonitor, middle))
                {
                    if (at)
                    {
                        RECT both{};
                        UnionRect(&both, &*at, &*taken);
                        at = both;
                    }
                    else
                    {
                        at = *taken;
                    }
                }
            }
            if (at)
            {
                auto across = MulDiv(width, static_cast<int>(wide), 96);
                auto down = MulDiv(height, static_cast<int>(tall), 96);
                auto gap = MulDiv(Beside, static_cast<int>(wide), 96);
                auto const& room = there.rcWork;
                auto level = (std::max)(static_cast<int>(room.top), (std::min)(static_cast<int>(at->top), static_cast<int>(room.bottom) - down));
                auto along = (std::max)(static_cast<int>(room.left), (std::min)(static_cast<int>(at->left), static_cast<int>(room.right) - across));
                std::optional<POINT> corner;
                if (at->right + gap + across <= room.right)
                {
                    corner = POINT{ at->right + gap, level };
                }
                else if (at->left - gap - across >= room.left)
                {
                    corner = POINT{ at->left - gap - across, level };
                }
                else if (at->bottom + gap + down <= room.bottom)
                {
                    corner = POINT{ along, at->bottom + gap };
                }
                else if (at->top - gap - down >= room.top)
                {
                    corner = POINT{ along, at->top - gap - down };
                }
                if (corner)
                {
                    return RECT{ corner->x, corner->y, corner->x + across, corner->y + down };
                }
            }
        }
        // Fall back to placing the panel near the cursor.
        POINT pointer{};
        if (!GetCursorPos(&pointer))
        {
            return std::nullopt;
        }
        auto monitor = MonitorFromPoint(pointer, MONITOR_DEFAULTTONEAREST);
        MONITORINFO described{};
        described.cbSize = sizeof(described);
        if (!GetMonitorInfoW(monitor, &described))
        {
            return std::nullopt;
        }
        UINT across = 96;
        UINT down = 96;
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &across, &down);
        auto wideHere = MulDiv(width, static_cast<int>(across), 96);
        auto tallHere = MulDiv(height, static_cast<int>(down), 96);
        auto away = MulDiv(Away, static_cast<int>(across), 96);
        auto const& area = described.rcWork;
        auto left = static_cast<int>(pointer.x) + away;
        if (left + wideHere > area.right)
        {
            left = static_cast<int>(pointer.x) - away - wideHere;
        }
        auto top = static_cast<int>(pointer.y) + away;
        if (top + tallHere > area.bottom)
        {
            top = static_cast<int>(pointer.y) - away - tallHere;
        }
        left = (std::max)(static_cast<int>(area.left), (std::min)(left, static_cast<int>(area.right) - wideHere));
        top = (std::max)(static_cast<int>(area.top), (std::min)(top, static_cast<int>(area.bottom) - tallHere));
        return RECT{ left, top, left + wideHere, top + tallHere };
    }

    RECT ClientOf(HWND window)
    {
        RECT client{};
        GetClientRect(window, &client);
        POINT origin{ 0, 0 };
        ClientToScreen(window, &origin);
        return RECT{ origin.x, origin.y, origin.x + client.right, origin.y + client.bottom };
    }

    void PlaceClient(winrt::Microsoft::UI::Windowing::AppWindow const& window, HWND handle, RECT const& client)
    {
        // The frame is what lies between the window's bounds and its client area.
        RECT outer{};
        GetWindowRect(handle, &outer);
        auto inner = ClientOf(handle);
        auto left = client.left - (inner.left - outer.left);
        auto top = client.top - (inner.top - outer.top);
        auto right = client.right + (outer.right - inner.right);
        auto bottom = client.bottom + (outer.bottom - inner.bottom);
        window.MoveAndResize(winrt::Windows::Graphics::RectInt32{ left, top, right - left, bottom - top });
    }

    std::optional<std::wstring> ChooseFileToOpen()
    {
        winrt::com_ptr<IFileOpenDialog> dialog;
        if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(dialog.put()))))
        {
            return std::nullopt;
        }
        FILEOPENDIALOGOPTIONS options{};
        dialog->GetOptions(&options);
        dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST);
        return Chosen(dialog.get());
    }

    std::optional<std::wstring> ChooseWhereToSave(std::wstring_view suggestedName, std::wstring const& startingFolder)
    {
        winrt::com_ptr<IFileSaveDialog> dialog;
        if (FAILED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(dialog.put()))))
        {
            return std::nullopt;
        }
        FILEOPENDIALOGOPTIONS options{};
        dialog->GetOptions(&options);
        // Prompt before overwriting an existing file.
        dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT);
        dialog->SetFileName(std::wstring{ suggestedName }.c_str());
        if (!startingFolder.empty())
        {
            // Ignore nonexistent starting folders and let the dialog pick its default.
            winrt::com_ptr<IShellItem> folder;
            if (SUCCEEDED(SHCreateItemFromParsingName(startingFolder.c_str(), nullptr, IID_PPV_ARGS(folder.put()))))
            {
                dialog->SetFolder(folder.get());
            }
        }
        return Chosen(dialog.get());
    }

    std::optional<std::wstring> WriteText(std::wstring const& path, std::wstring_view text)
    {
        auto why = [] { return std::wstring{ winrt::hresult_error{ HRESULT_FROM_WIN32(GetLastError()) }.message() }; };
        auto bytes = winrt::to_string(text);
        auto file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE)
        {
            return why();
        }
        DWORD written = 0;
        std::optional<std::wstring> problem;
        if (!WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) || written != bytes.size())
        {
            problem = why();
        }
        CloseHandle(file);
        return problem;
    }

    winrt::Microsoft::UI::Xaml::Media::ImageSource Picture(std::vector<uint8_t> const& bytes)
    {
        if (bytes.empty())
        {
            return nullptr;
        }
        // Wrap the image bytes in a synchronous in-memory stream (called during list rendering).
        winrt::com_ptr<IStream> memory;
        memory.attach(SHCreateMemStream(bytes.data(), static_cast<UINT>(bytes.size())));
        winrt::Windows::Storage::Streams::IRandomAccessStream stream{ nullptr };
        if (!memory || FAILED(CreateRandomAccessStreamOverStream(memory.get(), BSOS_DEFAULT, winrt::guid_of<winrt::Windows::Storage::Streams::IRandomAccessStream>(), winrt::put_abi(stream))))
        {
            return nullptr;
        }
        try
        {
            winrt::Microsoft::UI::Xaml::Media::Imaging::BitmapImage picture;
            picture.SetSource(stream);
            return picture;
        }
        catch (winrt::hresult_error const&)
        {
            // Unsupported or corrupt image data; caller falls back to the item-type icon.
            return nullptr;
        }
    }

    void TellOfLeavingAndComing(std::shared_ptr<Core> const& core)
    {
        s_told = core;
        if (s_window && SetWindowSubclass(s_window, Watch, 1, 0))
        {
            // Subscribe to Windows session lock/disconnect notifications.
            WTSRegisterSessionNotification(s_window, NOTIFY_FOR_THIS_SESSION);
        }
    }
}
