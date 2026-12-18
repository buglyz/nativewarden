#include "pch.h"
#include "ScreenArea.h"

#include <dwmapi.h>

#include "Core.h"
#include "Desktop.h"

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "gdi32.lib")

namespace nw
{
    namespace
    {
        // Named so that tests can find the windows.
        constexpr wchar_t WindowClass[] = L"NativeWardenScreenArea";
        // A color that nothing else in the windows is painted with. Wherever it is painted,
        // the window is not there at all: the screen shows through undimmed.
        constexpr COLORREF Through = RGB(1, 0, 1);
        // How opaque the black that dims a monitor is, out of 255.
        constexpr BYTE Dimming = 120;
        // The width of the line around the selected area, and the smallest side an area can
        // have, at 96 DPI. A press that is let go where it began selects nothing, and the
        // user goes on selecting.
        constexpr int EdgeWidth = 2;
        constexpr int SmallestSide = 8;

        struct Selecting
        {
            // One window over each monitor.
            std::vector<HWND> overlays;
            // The windows of this app that were taken out of sight.
            std::vector<HWND> cloaked;
            // The window that was in front before, which is put back there.
            HWND front{ nullptr };
            std::wstring hint;
            std::function<void(std::optional<ScreenPicture>)> taken;
            // The overlay a drag is on, and where on it the drag began and has got to.
            HWND dragged{ nullptr };
            POINT anchor{};
            POINT corner{};
        };
        std::unique_ptr<Selecting> s_selecting;

        int Scaled(HWND window, int size)
        {
            return MulDiv(size, GetDpiForWindow(window), USER_DEFAULT_SCREEN_DPI);
        }

        // The area dragged out on `window` so far, in its own coordinates, if a drag is on it.
        std::optional<RECT> AreaOn(HWND window)
        {
            if (!s_selecting || s_selecting->dragged != window)
            {
                return std::nullopt;
            }
            auto const& from = s_selecting->anchor;
            auto const& to = s_selecting->corner;
            return RECT{ (std::min)(from.x, to.x), (std::min)(from.y, to.y), (std::max)(from.x, to.x), (std::max)(from.y, to.y) };
        }

        // Where the hint is written on a monitor: across it, an eighth of the way down.
        RECT HintPlace(HWND window)
        {
            RECT all{};
            GetClientRect(window, &all);
            auto top = all.bottom / 8;
            return RECT{ all.left, top, all.right, top + Scaled(window, 96) };
        }

        void Paint(HWND window)
        {
            PAINTSTRUCT painting{};
            auto surface = BeginPaint(window, &painting);
            auto area = AreaOn(window);
            if (area)
            {
                // The selected area shows through, with a white line around it. Both are
                // kept out of the dimming painted next, so that neither flickers through it.
                auto line = *area;
                auto width = Scaled(window, EdgeWidth);
                InflateRect(&line, width, width);
                FillRect(surface, &line, static_cast<HBRUSH>(GetStockObject(WHITE_BRUSH)));
                auto through = CreateSolidBrush(Through);
                FillRect(surface, &*area, through);
                DeleteObject(through);
                ExcludeClipRect(surface, line.left, line.top, line.right, line.bottom);
            }
            FillRect(surface, &painting.rcPaint, static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
            if (s_selecting && !s_selecting->dragged)
            {
                // The message font, half as large again, in white. Windows blends the whole
                // window with the screen, so the words are as see-through as the dimming and
                // stand out from it on any page.
                NONCLIENTMETRICSW metrics{};
                metrics.cbSize = sizeof(metrics);
                auto dpi = GetDpiForWindow(window);
                if (SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0, dpi))
                {
                    auto look = metrics.lfMessageFont;
                    look.lfHeight = look.lfHeight * 3 / 2;
                    look.lfWeight = FW_SEMIBOLD;
                    // Shades of gray at the edges of the letters: colored ones, as ClearType
                    // makes, would not blend with what shows through.
                    look.lfQuality = ANTIALIASED_QUALITY;
                    auto font = CreateFontIndirectW(&look);
                    auto held = SelectObject(surface, font);
                    SetBkMode(surface, TRANSPARENT);
                    SetTextColor(surface, RGB(255, 255, 255));
                    auto place = HintPlace(window);
                    DrawTextW(surface, s_selecting->hint.c_str(), -1, &place, DT_CENTER | DT_TOP | DT_WORDBREAK | DT_NOPREFIX);
                    SelectObject(surface, held);
                    DeleteObject(font);
                }
            }
            EndPaint(window, &painting);
        }

        // Has `window` paint the area dragged out on it again, with the line around it.
        void Repaint(HWND window, std::optional<RECT> const& area)
        {
            if (area)
            {
                auto changed = *area;
                auto width = Scaled(window, EdgeWidth) + 1;
                InflateRect(&changed, width, width);
                InvalidateRect(window, &changed, FALSE);
            }
        }

        // Takes a picture of `area` of the screen, given in the coordinates of the whole
        // desktop: 32 bits a pixel with the top row first, which is the layout the core
        // takes (blue, green, red, and a byte it ignores).
        std::optional<ScreenPicture> PictureOf(RECT const& area)
        {
            auto width = area.right - area.left;
            auto height = area.bottom - area.top;
            auto screen = GetDC(nullptr);
            if (!screen || width <= 0 || height <= 0)
            {
                return std::nullopt;
            }
            std::optional<ScreenPicture> picture;
            BITMAPINFO layout{};
            layout.bmiHeader.biSize = sizeof(layout.bmiHeader);
            layout.bmiHeader.biWidth = width;
            layout.bmiHeader.biHeight = -height;
            layout.bmiHeader.biPlanes = 1;
            layout.bmiHeader.biBitCount = 32;
            layout.bmiHeader.biCompression = BI_RGB;
            void* pixels{};
            auto bitmap = CreateDIBSection(screen, &layout, DIB_RGB_COLORS, &pixels, nullptr, 0);
            auto drawing = bitmap ? CreateCompatibleDC(screen) : nullptr;
            if (drawing)
            {
                auto held = SelectObject(drawing, bitmap);
                // CAPTUREBLT takes in layered windows too.
                if (BitBlt(drawing, 0, 0, width, height, screen, area.left, area.top, SRCCOPY | CAPTUREBLT))
                {
                    GdiFlush();
                    auto stride = static_cast<size_t>(width) * 4;
                    auto first = static_cast<uint8_t const*>(pixels);
                    picture = ScreenPicture{
                        std::vector<uint8_t>(first, first + stride * height),
                        static_cast<size_t>(width), static_cast<size_t>(height), stride };
                }
                SelectObject(drawing, held);
                DeleteDC(drawing);
            }
            if (bitmap)
            {
                DeleteObject(bitmap);
            }
            ReleaseDC(nullptr, screen);
            return picture;
        }

        // Ends the selection: with `area` of the screen, which is then captured, or with
        // nothing if the user cancelled.
        void Finish(std::optional<RECT> const& area)
        {
            // Taken first, so that what destroying the windows sets off finds no selection.
            auto selecting = std::move(s_selecting);
            if (!selecting)
            {
                return;
            }
            if (GetCapture())
            {
                ReleaseCapture();
            }
            for (auto overlay : selecting->overlays)
            {
                DestroyWindow(overlay);
            }
            std::optional<ScreenPicture> picture;
            if (area)
            {
                // The desktop is put together afresh without the dimming at its next frames.
                // Without waiting for those, the picture can still be dimmed.
                DwmFlush();
                DwmFlush();
                picture = PictureOf(*area);
            }
            for (auto window : selecting->cloaked)
            {
                BOOL cloaks = FALSE;
                DwmSetWindowAttribute(window, DWMWA_CLOAK, &cloaks, sizeof(cloaks));
            }
            if (selecting->front)
            {
                PutInFront(selecting->front);
            }
            if (area && selecting->taken)
            {
                selecting->taken(std::move(picture));
            }
        }

        POINT PointOf(LPARAM lparam)
        {
            return POINT{ static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam)) };
        }

        LRESULT CALLBACK Select(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
        {
            if (!s_selecting)
            {
                return DefWindowProcW(window, message, wparam, lparam);
            }
            auto& selecting = *s_selecting;
            switch (message)
            {
            case WM_ERASEBKGND:
                // Everything is painted in WM_PAINT.
                return 1;
            case WM_PAINT:
                Paint(window);
                return 0;
            case WM_LBUTTONDOWN:
                selecting.dragged = window;
                selecting.anchor = selecting.corner = PointOf(lparam);
                SetCapture(window);
                // The hint is out of the way of what is being selected, on every monitor.
                for (auto overlay : selecting.overlays)
                {
                    auto place = HintPlace(overlay);
                    InvalidateRect(overlay, &place, FALSE);
                }
                return 0;
            case WM_MOUSEMOVE:
                if (selecting.dragged == window)
                {
                    // While the button is down the pointer is followed off the monitor too;
                    // the area stays on it.
                    RECT all{};
                    GetClientRect(window, &all);
                    auto to = PointOf(lparam);
                    auto was = AreaOn(window);
                    selecting.corner = POINT{ std::clamp(to.x, all.left, all.right), std::clamp(to.y, all.top, all.bottom) };
                    Repaint(window, was);
                    Repaint(window, AreaOn(window));
                    UpdateWindow(window);
                }
                return 0;
            case WM_LBUTTONUP:
                if (selecting.dragged == window)
                {
                    auto area = *AreaOn(window);
                    auto smallest = Scaled(window, SmallestSide);
                    if (area.right - area.left >= smallest && area.bottom - area.top >= smallest)
                    {
                        // From this window's coordinates to those of the whole desktop.
                        MapWindowPoints(window, nullptr, reinterpret_cast<POINT*>(&area), 2);
                        Finish(area);
                        return 0;
                    }
                    // A slip. Go on selecting, with the hint back.
                    ReleaseCapture();
                }
                return 0;
            case WM_CAPTURECHANGED:
                if (selecting.dragged == window)
                {
                    selecting.dragged = nullptr;
                    for (auto overlay : selecting.overlays)
                    {
                        InvalidateRect(overlay, nullptr, FALSE);
                    }
                }
                return 0;
            case WM_RBUTTONDOWN:
                Finish(std::nullopt);
                return 0;
            case WM_KEYDOWN:
                if (wparam == VK_ESCAPE)
                {
                    Finish(std::nullopt);
                    return 0;
                }
                break;
            case WM_ACTIVATE:
                // Another program has come in front. Going from one monitor's overlay to
                // another's is not that.
                if (LOWORD(wparam) == WA_INACTIVE)
                {
                    auto next = reinterpret_cast<HWND>(lparam);
                    if (std::find(selecting.overlays.begin(), selecting.overlays.end(), next) == selecting.overlays.end())
                    {
                        Finish(std::nullopt);
                        return 0;
                    }
                }
                break;
            }
            return DefWindowProcW(window, message, wparam, lparam);
        }
    }

    void ScanAreaOfScreen(winrt::hstring const& hint, std::function<void(std::optional<ScreenPicture>)> taken)
    {
        if (s_selecting)
        {
            return;
        }
        static auto const isRegistered = []
        {
            WNDCLASSEXW described{};
            described.cbSize = sizeof(described);
            described.lpfnWndProc = Select;
            described.hInstance = GetModuleHandleW(nullptr);
            described.hCursor = LoadCursorW(nullptr, IDC_CROSS);
            described.lpszClassName = WindowClass;
            return RegisterClassExW(&described) != 0;
        }();
        if (!isRegistered)
        {
            return;
        }
        auto selecting = std::make_unique<Selecting>();
        selecting->hint = hint;
        selecting->taken = std::move(taken);
        // Back in front afterwards: the window the user was in, if it is one of this app's.
        auto front = GetForegroundWindow();
        selecting->front = front && GetWindowThreadProcessId(front, nullptr) == GetCurrentThreadId() ? front : MainWindowHandle();

        // Every window of this thread, which is the UI thread and so has all of the app's
        // (its main window, panels, flyouts, and tooltips), goes out of sight.
        EnumThreadWindows(GetCurrentThreadId(), [](HWND window, LPARAM cloaked) -> BOOL
        {
            BOOL cloaks = TRUE;
            if (IsWindowVisible(window) && SUCCEEDED(DwmSetWindowAttribute(window, DWMWA_CLOAK, &cloaks, sizeof(cloaks))))
            {
                reinterpret_cast<std::vector<HWND>*>(cloaked)->push_back(window);
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&selecting->cloaked));

        EnumDisplayMonitors(nullptr, nullptr, [](HMONITOR, HDC, LPRECT place, LPARAM overlays) -> BOOL
        {
            // Not in the taskbar or Alt+Tab, above everything, and blended with the screen.
            auto overlay = CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW, WindowClass, L"", WS_POPUP,
                place->left, place->top, place->right - place->left, place->bottom - place->top,
                nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
            if (overlay)
            {
                SetLayeredWindowAttributes(overlay, Through, Dimming, LWA_COLORKEY | LWA_ALPHA);
                reinterpret_cast<std::vector<HWND>*>(overlays)->push_back(overlay);
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&selecting->overlays));

        s_selecting = std::move(selecting);
        if (s_selecting->overlays.empty())
        {
            Finish(std::nullopt);
            return;
        }
        for (auto overlay : s_selecting->overlays)
        {
            ShowWindow(overlay, SW_SHOWNOACTIVATE);
        }
        // The monitor the pointer is on takes the keyboard, for Escape.
        POINT pointer{};
        GetCursorPos(&pointer);
        auto under = s_selecting->overlays.front();
        for (auto overlay : s_selecting->overlays)
        {
            RECT place{};
            if (GetWindowRect(overlay, &place) && PtInRect(&place, pointer))
            {
                under = overlay;
            }
        }
        PutInFront(under);
    }

    void StopScanningScreen()
    {
        Finish(std::nullopt);
    }
}
