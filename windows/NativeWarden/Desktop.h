#pragma once

#include <winrt/Microsoft.UI.Windowing.h>

// Windows desktop integration helpers: main window handle, app icons, floating panel
// positioning, file dialogs, and session/focus notifications.
namespace nw
{
    class Core;

    // Registers the main window handle and applies its initial size and icon.
    void MainWindowIs(winrt::Microsoft::UI::Xaml::Window const& window);
    HWND MainWindowHandle();

    // Assigns the embedded app icon (generated from icons/) to `window` via WM_SETICON
    // so it appears in the taskbar and Alt-Tab switcher.
    void GiveAppIcon(HWND window);
    // Loads a small unshared app icon for the notification area. Caller owns the HICON.
    HICON SmallAppIcon();
    // Decodes the embedded app icon's 256px PNG frame scaled to `side` DIPs.
    winrt::Microsoft::UI::Xaml::Media::ImageSource AppIconPicture(int side);
    // Restores and activates the main window, flashing the taskbar button if Windows
    // denies foreground focus.
    void ComeForward();
    // Brings `window` to the foreground, returning whether it succeeded.
    //
    // Windows only allows SetForegroundWindow() when our process is active or received
    // the most recent input. When responding to an external request (such as an SSH
    // prompt triggered from a terminal), sending a zero-delta mouse INPUT event satisfies
    // that requirement without moving the cursor or synthesizing any clicks.
    bool PutInFront(HWND window);

    // Computes physical screen bounds (in pixels) for a floating panel of size `width` x
    // `height` DIPs anchored near `fields` (or the cursor if `fields` is unavailable),
    // keeping it within the monitor work area and clear of `taken` (another panel).
    //
    // Placement order relative to `fields`: right, left, below, above — never covering
    // the form fields themselves. `fields` is in logical/CSS coordinates reported by the
    // browser and scaled by the foreground monitor's DPI; if it falls outside that
    // monitor (e.g., mixed-DPI mismatch), placement falls back to near the cursor.
    // `own` is used to choose a monitor if there is no foreground window.
    std::optional<RECT> PlaceBeside(std::optional<RECT> const& fields, std::optional<RECT> const& taken, int width, int height, HWND own);

    // The client area of `window`, where a panel's content is drawn, in screen pixels.
    RECT ClientOf(HWND window);
    // Moves and sizes `window` so that its client area is `client` (in screen pixels). A
    // window's bounds include the frame Windows puts around its client area, which can be
    // invisible: a floating panel without a title bar still has an 8-pixel frame on the
    // left, right, and bottom at 100% scale, so a panel sized as a whole to its content
    // would cut the content off. Panels are therefore sized and placed by their client area.
    void PlaceClient(winrt::Microsoft::UI::Windowing::AppWindow const& window, HWND handle, RECT const& client);

    // Displays the system Open or Save file dialog, returning std::nullopt if canceled.
    // ChooseWhereToSave() starts in `startingFolder` if provided and existing.
    std::optional<std::wstring> ChooseFileToOpen();
    std::optional<std::wstring> ChooseWhereToSave(std::wstring_view suggestedName, std::wstring const& startingFolder = {});

    // Writes UTF-8 `text` to `path`, overwriting any existing file. Returns std::nullopt
    // on success or a system error message on failure.
    std::optional<std::wstring> WriteText(std::wstring const& path, std::wstring_view text);

    // Decodes image bytes into a WinUI ImageSource, or returns nullptr if empty/invalid.
    winrt::Microsoft::UI::Xaml::Media::ImageSource Picture(std::vector<uint8_t> const& bytes);

    // Subclasses the main window to notify `core` of sleep, session lock/disconnect, and
    // app-level foreground activation (ignoring internal popups and menus).
    void TellOfLeavingAndComing(std::shared_ptr<Core> const& core);

    // Subscribes to app-level activation (switching back from another application), e.g.,
    // to refresh system settings that may have changed while away.
    uint32_t WhenComeBackTo(std::function<void()> then);
    void NoLongerWhenComeBackTo(uint32_t told);
    // Subscribes to app-level deactivation (switching away to another application).
    uint32_t WhenLeft(std::function<void()> then);
    void NoLongerWhenLeft(uint32_t told);

    // Back-navigation stack backing the title bar Back button and Alt+Left. Views push
    // a handler while active and remove it on exit; GoBack() invokes the most recent one.
    uint32_t OfferWayBack(std::function<void()> back);
    void NoWayBack(uint32_t offered);
    bool HasWayBack();
    void GoBack();
    // Registers the single listener (the main window) notified when HasWayBack() flips.
    void WhenWayBackChanges(std::function<void()> changed);

    // Tracks whether the vault item list is currently visible (as opposed to settings or
    // the password generator) so the main window can show or hide the title-bar search box.
    void ListIsInSight(bool inSight);
    bool IsListInSight();
    // Registers the single listener notified when list visibility changes.
    void WhenListInSightChanges(std::function<void()> changed);
}
