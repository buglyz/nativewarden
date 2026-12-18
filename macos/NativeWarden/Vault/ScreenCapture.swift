import AppKit
import ScreenCaptureKit

/// What an area of the screen shows, as the pixels the core looks for a QR code in.
struct ScreenPicture: Equatable, Sendable {
    /// Four bytes for each pixel: blue, green, red, and alpha. Rows run from the top of the
    /// area down, `stride` bytes apart.
    let pixels: Data
    let width: Int
    let height: Int
    let stride: Int
}

extension ScreenPicture {
    /// Reads the pixels of `image`. A capture already has them in the layout the core takes, so
    /// they are used as they are; any other image is drawn into that layout first.
    init?(_ image: CGImage) {
        let alpha = image.alphaInfo
        let isBlueFirst =
            image.bitsPerComponent == 8 && image.bitsPerPixel == 32
            && image.byteOrderInfo == .order32Little
            && (alpha == .premultipliedFirst || alpha == .first || alpha == .noneSkipFirst)
        if isBlueFirst, let data = image.dataProvider?.data as Data?,
            data.count >= image.bytesPerRow * (image.height - 1) + image.width * 4
        {
            self.init(
                pixels: data, width: image.width, height: image.height, stride: image.bytesPerRow)
            return
        }
        let stride = image.width * 4
        var pixels = Data(count: stride * image.height)
        let isDrawn = pixels.withUnsafeMutableBytes { bytes -> Bool in
            // Blue first is what Core Graphics calls 32-bit little-endian with alpha first.
            let layout = CGBitmapInfo.byteOrder32Little.rawValue
                | CGImageAlphaInfo.premultipliedFirst.rawValue
            guard
                let context = CGContext(
                    data: bytes.baseAddress, width: image.width, height: image.height,
                    bitsPerComponent: 8, bytesPerRow: stride,
                    // The image's own colors, so that drawing it converts nothing.
                    space: image.colorSpace.flatMap { $0.model == .rgb ? $0 : nil }
                        ?? CGColorSpaceCreateDeviceRGB(),
                    bitmapInfo: layout)
            else { return false }
            // Onto white, as a page would show an image that has see-through parts.
            context.setFillColor(.white)
            let whole = CGRect(x: 0, y: 0, width: image.width, height: image.height)
            context.fill(whole)
            context.draw(image, in: whole)
            return true
        }
        guard isDrawn, image.width > 0, image.height > 0 else { return nil }
        self.init(pixels: pixels, width: image.width, height: image.height, stride: stride)
    }
}

/// An area of one display, as the user selected it.
struct ScreenArea: Equatable, Sendable {
    /// The display it is on.
    let display: CGDirectDisplayID
    /// Where it is on that display, in points from the display's top left corner.
    let rect: CGRect
}

/// Lets the user select the area of the screen that shows a QR code and takes a picture of it,
/// for the core to read.
///
/// Selecting and capturing are the platform's part of scanning; what is in the picture is for
/// the core to say. Only the selected area is ever captured. macOS lets an app see other apps'
/// windows only once the user has allowed it to record the screen in System Settings, so a scan
/// can also end with that still to be done.
@MainActor
enum ScreenCapture {
    /// How an attempt to scan the screen ended.
    enum Outcome: Equatable, Sendable {
        /// The area the user selected, or `nil` if it could not be captured.
        case picture(ScreenPicture?)
        /// The user selected nothing: the selection was cancelled.
        case cancelled
        /// macOS has not been told to let NativeWarden record the screen.
        case notAllowed
    }

    /// Whether the user has been sent to System Settings to allow recording since NativeWarden
    /// started. macOS can go on reporting that recording is not allowed until the app is
    /// reopened, so from then on a capture is tried anyway and its failure is the answer.
    private static var hasAsked = false

    /// The selection the user is making, if one is under way.
    private static var selecting: ScreenAreaPicker?

    /// Has the user drag out an area of the screen and captures it. NativeWarden's own windows
    /// are out of sight meanwhile, as they are likely to be covering the page that shows the
    /// code. Answers on the main thread.
    static func scan(_ answer: @escaping @MainActor (Outcome) -> Void) {
        // Tests never look at the real screen, nor make macOS ask anyone to allow it.
        guard !isHostingTests else { return answer(.picture(nil)) }
        guard CGPreflightScreenCaptureAccess() || hasAsked else { return answer(.notAllowed) }
        guard selecting == nil else { return answer(.cancelled) }
        let picker = ScreenAreaPicker()
        selecting = picker
        picker.begin { area in
            guard let area else {
                finish(picker)
                return answer(.cancelled)
            }
            Task.detached(priority: .userInitiated) {
                let outcome = await picture(of: area)
                await MainActor.run {
                    finish(picker)
                    answer(outcome)
                }
            }
        }
    }

    /// Stops a selection that is under way, as if the user had cancelled it.
    static func cancel() {
        selecting?.cancel()
    }

    /// Brings NativeWarden's windows back once a selection is over.
    private static func finish(_ picker: ScreenAreaPicker) {
        picker.end()
        if selecting === picker {
            selecting = nil
        }
    }

    /// Has macOS add NativeWarden to the apps that may be allowed to record the screen, which
    /// makes it show its own request the first time, and opens that list in System Settings.
    static func askToBeAllowed() {
        guard !isHostingTests else { return }
        hasAsked = true
        CGRequestScreenCaptureAccess()
        let list = "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
        if let place = URL(string: list) {
            NSWorkspace.shared.open(place)
        }
    }

    /// Captures `area` and nothing else of the screen.
    nonisolated static func picture(of area: ScreenArea) async -> Outcome {
        if #available(macOS 14.0, *) {
            await capture(area)
        } else {
            (Before14() as any EarlierCapture).capture(area)
        }
    }

    /// Captures an area of a display with ScreenCaptureKit, leaving out every window of this
    /// app.
    @available(macOS 14.0, *)
    private nonisolated static func capture(_ area: ScreenArea) async -> Outcome {
        do {
            let shown = try await SCShareableContent.excludingDesktopWindows(
                false, onScreenWindowsOnly: true)
            guard let display = shown.displays.first(where: { $0.displayID == area.display })
            else { return .picture(nil) }
            let own = shown.applications.filter { $0.processID == getpid() }
            let filter = SCContentFilter(
                display: display, excludingApplications: own, exceptingWindows: [])
            // Every pixel of the area: a code may be drawn with squares only a few pixels
            // wide, which a picture in points would blur together on a Retina display.
            let scale = CGFloat(filter.pointPixelScale)
            let settings = SCStreamConfiguration()
            settings.sourceRect = area.rect
            settings.width = Int((area.rect.width * scale).rounded())
            settings.height = Int((area.rect.height * scale).rounded())
            settings.showsCursor = false
            let image = try await SCScreenshotManager.captureImage(
                contentFilter: filter, configuration: settings)
            return .picture(ScreenPicture(image))
        } catch let error as SCStreamError where error.code == .userDeclined {
            return .notAllowed
        } catch {
            return .picture(nil)
        }
    }
}

/// Screen capture as it was before macOS 14, which is where `SCScreenshotManager` begins. Reached
/// through a protocol so that the one place that still needs the older call can make it without
/// a deprecation warning.
private protocol EarlierCapture {
    func capture(_ area: ScreenArea) -> ScreenCapture.Outcome
}

private struct Before14: EarlierCapture {
    /// Captures an area of a display as it is on screen, which is without NativeWarden's own
    /// windows while a selection has them out of sight. Without permission to record, macOS
    /// gives a picture of the desktop alone here instead of failing, so permission is checked
    /// first.
    @available(macOS, deprecated: 14.0)
    func capture(_ area: ScreenArea) -> ScreenCapture.Outcome {
        guard CGPreflightScreenCaptureAccess() else { return .notAllowed }
        // Displays share one space of coordinates, measured from the top left of the main one.
        let display = CGDisplayBounds(area.display)
        let image = CGWindowListCreateImage(
            area.rect.offsetBy(dx: display.minX, dy: display.minY), .optionOnScreenOnly,
            kCGNullWindowID, [.bestResolution])
        return .picture(image.flatMap(ScreenPicture.init))
    }
}

/// Describes where screen recording is allowed in System Settings or System Preferences for a
/// given macOS version. The list was renamed when it came to cover system audio too, in
/// macOS 15.
enum ScreenRecordingPlace {
    /// Phrase describing the location, following "Turn NativeWarden on".
    static func words(
        on system: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion
    ) -> String {
        switch system.majorVersion {
        case ..<13:
            String(
                localized:
                    "under Security & Privacy, Privacy, and Screen Recording in System Preferences")
        case 13, 14:
            String(localized: "under Privacy & Security and Screen Recording in System Settings")
        default:
            String(
                localized:
                    "under Privacy & Security and Screen & System Audio Recording in System Settings"
            )
        }
    }
}
