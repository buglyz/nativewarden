#pragma once

// Selecting an area of the screen and taking a picture of it, to scan a QR code from.
namespace nw
{
    struct ScreenPicture;

    // Lets the user drag out an area of the screen and takes a picture of it, the way
    // Snipping Tool does: every monitor is dimmed, the pointer is a crosshair, and the area
    // being dragged out shows through undimmed. Escape or a right click cancels, as does
    // switching to another program. Only the selected area is ever captured.
    //
    // This app's own windows are out of sight until the picture is taken, because the page
    // that shows a QR code is usually right underneath them. They are cloaked rather than
    // hidden, which takes them off the screen and out of the picture without closing
    // anything or disturbing the taskbar.
    //
    // `hint` is shown on every monitor until a drag begins. `taken` is called once the user
    // has selected an area, with the picture of it, or with std::nullopt if it could not be
    // captured; it is not called if the user cancels. Call on the UI thread, which is also
    // where `taken` is called. A call while a selection is under way does nothing.
    void ScanAreaOfScreen(winrt::hstring const& hint, std::function<void(std::optional<ScreenPicture>)> taken);

    // Ends a selection that is under way, as if the user had cancelled it.
    void StopScanningScreen();
}
