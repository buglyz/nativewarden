import AppKit
import CoreImage
import XCTest

@testable import NativeWarden

/// Offline tests for scanning an authenticator key from a QR code on the screen. The editor is
/// given pictures of an area drawn here, never of the real screen, and the core reads them as
/// it would a capture.
@MainActor
final class ScanTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }

    private let key = "otpauth://totp/Example:octocat?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    private func open() throws {
        stage = Stage(core: try makeUnlockedCore(in: self))
    }

    override func tearDown() async throws {
        stage?.close()
        stage = nil
    }

    /// Draws an area of the screen that shows a QR code saying `text`, or nothing, as an image
    /// in the pixel layout Core Graphics makes by default: red first, which is not the layout a
    /// capture has.
    private func area(showing text: String?) throws -> CGImage {
        let side = 360
        let context = try XCTUnwrap(
            CGContext(
                data: nil, width: side, height: side, bitsPerComponent: 8, bytesPerRow: 0,
                space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        context.setFillColor(.white)
        context.fill(CGRect(x: 0, y: 0, width: side, height: side))
        if let text {
            let generator = try XCTUnwrap(CIFilter(name: "CIQRCodeGenerator"))
            generator.setValue(Data(text.utf8), forKey: "inputMessage")
            let squares = try XCTUnwrap(generator.outputImage)
            let code = try XCTUnwrap(CIContext().createCGImage(squares, from: squares.extent))
            // Four and a half pixels to a square, as a page that has been zoomed draws one.
            context.interpolationQuality = .none
            let size = CGFloat(code.width) * 4.5
            context.draw(code, in: CGRect(x: 60, y: 40, width: size, height: size))
        }
        return try XCTUnwrap(context.makeImage())
    }

    private func picture(showing text: String?) throws -> ScreenPicture {
        try XCTUnwrap(ScreenPicture(try area(showing: text)))
    }

    func testAnAuthenticatorKeyIsScannedFromAQRCodeOnTheScreen() throws {
        try open()
        stage.selectItem(named: "Keyed Login")
        stage.click("detail.edit")
        let editor = try XCTUnwrap(stage.controller.root.vault?.editor)
        XCTAssertEqual(core.draft()?.fields.map(\.scans), [false, false, true, false, false])
        XCTAssertEqual(stage.find("editor.scan")?.accessibilityLabel(), "Scan QR Code on Screen")
        XCTAssertEqual(stage.find("editor.scan", as: NSButton.self)?.toolTip, "Scan QR Code on Screen")
        let opened = core.snapshot.draftRevision

        // Under test the real screen is never shown to select from, nor captured: the core is
        // given no picture, and says what it says of an area with no code in it. The draft is
        // left alone.
        stage.click("editor.scan")
        wait(for: core, toShow: "that no code was found") { $0.problem != nil }
        settle()
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertEqual(
            stage.text("editor.problemDetail"),
            "no QR code was found in the selected area; the whole code must be inside it")
        XCTAssertEqual(core.snapshot.draftRevision, opened)
        XCTAssertFalse(core.snapshot.draftChanged)
        XCTAssertNotNil(stage.find("editor.field.2", as: NSSecureTextField.self))

        // The user selects the area that shows the code: the key replaces what the field held
        // and is shown in the open, so that it can be seen which account it is for.
        var selected = ScreenCapture.Outcome.picture(try picture(showing: key))
        var scans = 0
        editor.scanScreen = { answer in
            scans += 1
            answer(selected)
        }
        stage.click("editor.scan")
        wait(for: core, toShow: "the scanned key") { $0.draftRevision > opened }
        settle()
        XCTAssertEqual(scans, 1)
        XCTAssertEqual(core.draft()?.fields[2].value, key)
        XCTAssertNil(core.snapshot.problem)
        XCTAssertNil(stage.find("editor.problem", as: NSTextField.self))
        XCTAssertNil(stage.find("editor.field.2", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.2"), key)
        XCTAssertEqual(stage.find("editor.save", as: NSButton.self)?.isEnabled, true)
        // Nothing else in the draft was touched.
        XCTAssertEqual(stage.text("editor.field.0"), "keyed@example.com")
        XCTAssertEqual(core.draft()?.fields[1].value, "keyed-password")
        stage.render(as: "editor-scanned")

        // An area whose code is not a key leaves the field as it is.
        selected = .picture(try picture(showing: "https://example.com/help"))
        stage.click("editor.scan")
        wait(for: core, toShow: "that the code holds no key") { $0.problem != nil }
        settle()
        XCTAssertEqual(
            stage.text("editor.problemDetail"),
            "no QR code in the selected area holds an authenticator key")
        XCTAssertEqual(core.draft()?.fields[2].value, key)
        stage.render(as: "editor-scan-failed")

        // Giving up on selecting an area asks nothing of the core: what it last said stands,
        // and the scan button can be pressed again.
        let revision = core.snapshot.revision
        selected = .cancelled
        stage.click("editor.scan")
        settle()
        XCTAssertEqual(scans, 3)
        XCTAssertEqual(core.snapshot.revision, revision)
        XCTAssertEqual(core.draft()?.fields[2].value, key)
        stage.click("editor.scan")
        XCTAssertEqual(scans, 4)
    }

    func testASelectionThatIsStillUnderWayEndsWithTheEditor() throws {
        try open()
        stage.delegate.newLogin(nil)
        let editor = try XCTUnwrap(stage.controller.root.vault?.editor)
        var answer: (@MainActor (ScreenCapture.Outcome) -> Void)?
        var (scans, stops) = (0, 0)
        editor.scanScreen = {
            scans += 1
            answer = $0
        }
        editor.stopScanning = { stops += 1 }

        // While the user is selecting, pressing the button again begins nothing more.
        stage.click("editor.scan")
        stage.click("editor.scan")
        XCTAssertEqual([scans, stops], [1, 0])

        // The editor closes under the selection, which is then stopped. What it would have
        // captured afterwards is for no draft.
        core.cancelEdit()
        wait(for: core, toShow: "the editor closed") { $0.editing == nil }
        settle()
        XCTAssertEqual(stops, 1)
        answer?(.picture(try picture(showing: key)))
        settle()
        XCTAssertNil(core.snapshot.problem)
        XCTAssertNil(core.draft())
    }

    func testScanningSaysWhenTheScreenMayNotBeRecorded() throws {
        try open()
        stage.delegate.newLogin(nil)
        let editor = try XCTUnwrap(stage.controller.root.vault?.editor)
        var (asked, opened, wantsTo) = (0, 0, false)
        editor.scanScreen = { answer in answer(.notAllowed) }
        editor.askToAllowRecording = { _, answer in
            asked += 1
            answer(wantsTo)
        }
        editor.showRecordingSettings = { opened += 1 }

        // macOS has not allowed recording: the user is told, and nothing is opened unasked.
        stage.click("editor.scan")
        XCTAssertEqual([asked, opened], [1, 0])
        // Choosing to allow it opens the list in System Settings.
        wantsTo = true
        stage.click("editor.scan")
        XCTAssertEqual([asked, opened], [2, 1])
        // The core was never asked to read anything.
        settle()
        XCTAssertNil(core.snapshot.problem)
        XCTAssertEqual(core.draft()?.fields[2].value, "")

        // The sheet says where recording is allowed on this version of macOS.
        let sheet = NSAlert.screenRecordingPrompt()
        XCTAssertTrue(sheet.informativeText.contains(ScreenRecordingPlace.words()))
        XCTAssertEqual(sheet.buttons.map(\.title), ["Open System Settings…", "Cancel"])
        func place(_ major: Int) -> String {
            ScreenRecordingPlace.words(
                on: OperatingSystemVersion(majorVersion: major, minorVersion: 0, patchVersion: 0))
        }
        XCTAssertEqual(
            place(12), "under Security & Privacy, Privacy, and Screen Recording in System Preferences")
        XCTAssertEqual(place(13), "under Privacy & Security and Screen Recording in System Settings")
        XCTAssertEqual(place(14), place(13))
        XCTAssertEqual(
            place(15),
            "under Privacy & Security and Screen & System Audio Recording in System Settings")
        XCTAssertEqual(place(27), place(15))
    }

    func testOnlyAnAuthenticatorKeyIsOfferedAScan() throws {
        try open()
        stage.delegate.newCard(nil)
        XCTAssertEqual(core.draft()?.fields.contains { $0.scans }, false)
        XCTAssertNil(stage.find("editor.scan"))
    }

    func testAnAreaIsDraggedOutOnADisplayAndASlipSelectsNothing() throws {
        // A display 800 by 600 points. The view's coordinates are the display's, from its top
        // left corner, which is what a capture is told.
        let view = ScreenAreaView(frame: NSRect(x: 0, y: 0, width: 800, height: 600))
        var chosen: [CGRect?] = []
        view.chosen = { chosen.append($0) }
        let hint = try XCTUnwrap(view.subviews.first { $0.identifier?.rawValue == "scan.hint" })
        XCTAssertTrue(view.isFlipped)
        XCTAssertFalse(hint.isHidden)

        // Dragged from the bottom right to the top left, past the edge of the display: the area
        // has its corners in order, stays on the display, and is in whole points.
        view.press(at: CGPoint(x: 400.5, y: 300.5))
        XCTAssertTrue(hint.isHidden, "the hint is out of the way of what is being selected")
        view.drag(to: CGPoint(x: 120.25, y: 80.5))
        XCTAssertEqual(view.selection, CGRect(x: 120.25, y: 80.5, width: 280.25, height: 220))
        view.drag(to: CGPoint(x: -50, y: 700))
        XCTAssertEqual(view.selection, CGRect(x: 0, y: 300.5, width: 400.5, height: 299.5))
        view.release()
        XCTAssertEqual(chosen, [CGRect(x: 0, y: 300, width: 401, height: 300)])

        // A press let go where it began, or nearly, selects nothing, and the user goes on.
        chosen = []
        view.press(at: CGPoint(x: 10, y: 10))
        view.release()
        view.press(at: CGPoint(x: 10, y: 10))
        view.drag(to: CGPoint(x: 14, y: 300))
        view.release()
        XCTAssertEqual(chosen, [])
        XCTAssertNil(view.selection)
        XCTAssertFalse(hint.isHidden)
        // Dragging without having pressed does nothing either.
        view.drag(to: CGPoint(x: 500, y: 500))
        XCTAssertNil(view.selection)

        // Escape gives up.
        view.cancelOperation(nil)
        XCTAssertEqual(chosen, [nil])
    }

    func testAPictureKeepsThePixelsOfACaptureAndDrawsAnyOtherImageIntoItsLayout() throws {
        // A capture: blue first, with rows that are longer than their pixels.
        let (width, height, stride) = (3, 2, 16)
        var captured = Data(count: stride * height)
        captured.replaceSubrange(0..<4, with: [10, 20, 30, 255])
        captured.replaceSubrange(stride + 8..<stride + 12, with: [40, 50, 60, 255])
        let layout = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.noneSkipFirst.rawValue
        let image = try XCTUnwrap(
            CGImage(
                width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32,
                bytesPerRow: stride, space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGBitmapInfo(rawValue: layout),
                provider: try XCTUnwrap(CGDataProvider(data: captured as CFData)), decode: nil,
                shouldInterpolate: false, intent: .defaultIntent))
        let kept = try XCTUnwrap(ScreenPicture(image))
        XCTAssertEqual(kept, ScreenPicture(pixels: captured, width: 3, height: 2, stride: 16))

        // Any other image: red first here, one red pixel and one see-through pixel, which comes
        // out as the white of a page.
        let other = Data([255, 0, 0, 255, 0, 0, 0, 0])
        let redFirst = try XCTUnwrap(
            CGImage(
                width: 2, height: 1, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: 8,
                space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
                provider: try XCTUnwrap(CGDataProvider(data: other as CFData)), decode: nil,
                shouldInterpolate: false, intent: .defaultIntent))
        let drawn = try XCTUnwrap(ScreenPicture(redFirst))
        XCTAssertEqual([drawn.width, drawn.height, drawn.stride], [2, 1, 8])
        XCTAssertEqual([UInt8](drawn.pixels), [0, 0, 255, 255, 255, 255, 255, 255])
    }
}
