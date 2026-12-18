# Shared UI Automation test helpers for launching NativeWarden on an isolated profile and
# interacting with its controls via Windows UI Automation.
#
# Requires an interactive desktop session (available on developer machines and GitHub
# Windows runners). Most helpers use UIA patterns rather than real mouse/keyboard input.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NwWindow {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hwnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hwnd, ref POINT point);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hwnd, int x, int y, int width, int height, bool repaint);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wparam, IntPtr lparam);
  [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd, int how);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int which);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
  [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr hwnd);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hwnd, System.Text.StringBuilder name, int size);
  [DllImport("user32.dll", EntryPoint = "SendMessageW")] public static extern IntPtr SendMessage(IntPtr hwnd, uint message, IntPtr wparam, IntPtr lparam);
  [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageText(IntPtr hwnd, uint message, IntPtr wparam, System.Text.StringBuilder text);
  [DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern uint ExtractIconEx(string file, int index, IntPtr large, IntPtr small, uint count);
}
"@
[NwWindow]::SetProcessDPIAware() | Out-Null

$script:Element = [Windows.Automation.AutomationElement]
$script:Tree = [Windows.Automation.TreeScope]

# Moves the mouse cursor to the bottom-right corner away from the app window so hover
# tooltips and list hover states don't interfere with UI Automation or screenshots.
# -Seen moves it with mouse input, so WinUI also sees the pointer leave (see Move-Mouse).
function Move-PointerAway([switch]$Seen) {
    $width = [NwWindow]::GetSystemMetrics(0)
    $height = [NwWindow]::GetSystemMetrics(1)
    if ($Seen) { Move-Mouse ($width - 24) ($height - 140) } else { [NwWindow]::SetCursorPos($width - 24, $height - 140) | Out-Null }
}

# Moves the pointer to screen point ($X, $Y) with synthesized mouse input. Unlike SetCursorPos,
# WinUI sees this as the pointer entering and leaving elements, which opens hover tooltips.
function Move-Mouse([int]$X, [int]$Y) {
    $width = [NwWindow]::GetSystemMetrics(0)
    $height = [NwWindow]::GetSystemMetrics(1)
    $moved = 0x0001
    $absolute = 0x8000
    $across = [uint32][math]::Round($X * 65535 / ($width - 1))
    $down = [uint32][math]::Round($Y * 65535 / ($height - 1))
    [NwWindow]::mouse_event($moved -bor $absolute, $across, $down, 0, [UIntPtr]::Zero)
}

# Returns the text of every tooltip the app has open.
function Get-ToolTips {
    $tip = New-Object Windows.Automation.PropertyCondition ($script:Element::ControlTypeProperty), ([Windows.Automation.ControlType]::ToolTip)
    $ours = New-Object Windows.Automation.PropertyCondition ($script:Element::ProcessIdProperty), $script:App.Id
    @(foreach ($window in $script:Element::RootElement.FindAll($script:Tree::Children, $ours)) {
        foreach ($found in $window.FindAll($script:Tree::Subtree, $tip)) { $found.Current.Name }
    })
}

# Launches NativeWarden for $Platform/$Configuration on a temporary profile cleaned up by Stop-App.
#
# $Settings is written as an unsigned settings.json before launch (used by offline tests to
# configure status_icon before login). Tests that log in should pass $null so the core does
# not flag an unsigned settings file as tampered on unlock.
#
# $Arguments are forwarded to the executable (e.g., '--at-sign-in'). Pass -WithoutWindow
# when expecting a silent tray launch; call Wait-Window once a window should appear.
function Start-App([string]$Platform, [string]$Configuration = 'Release', [hashtable]$Settings = @{ status_icon = $false }, [string[]]$Arguments = @(), [switch]$WithoutWindow) {
    # Use the built output unless NW_TEST_APP points to an installed or packaged copy.
    if ($env:NW_TEST_APP) {
        $app = $env:NW_TEST_APP
        if (-not (Get-Command $app -ErrorAction SilentlyContinue)) { throw "Program not found: $app" }
    } else {
        $app = Join-Path $PSScriptRoot "..\$Platform\$Configuration\NativeWarden\NativeWarden.exe"
        if (-not (Test-Path $app)) { throw "App executable not found at $app. Build it first." }
    }
    $script:AppPath = $app
    # Create an isolated profile directory. Packaged tests set NW_TEST_PROFILES outside
    # %LOCALAPPDATA% because MSIX virtualizes writes under the user's AppData folder.
    $profiles = if ($env:NW_TEST_PROFILES) { $env:NW_TEST_PROFILES } else { [IO.Path]::GetTempPath() }
    $script:Profile = Join-Path $profiles ("nw-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force $script:Profile | Out-Null
    if ($null -ne $Settings) {
        [IO.File]::WriteAllText((Join-Path $script:Profile 'settings.json'), ($Settings | ConvertTo-Json))
    }
    $env:NW_DATA_DIR = $script:Profile
    Move-PointerAway
    if ($Arguments.Count -gt 0) {
        $script:App = Start-Process -FilePath $app -ArgumentList $Arguments -PassThru
    } else {
        $script:App = Start-Process -FilePath $app -PassThru
    }
    if (-not $WithoutWindow) { Wait-Window }
}

# Waits for the main window to appear, records its initial size, normalizes geometry for
# screenshots, and attaches the UI Automation root element.
function Wait-Window {
    $deadline = (Get-Date).AddSeconds(60)
    while ($script:App.MainWindowHandle -eq 0) {
        if ($script:App.HasExited) { throw "App exited during startup with code $($script:App.ExitCode)." }
        if ((Get-Date) -gt $deadline) { throw 'App did not open a window within 60 seconds.' }
        Start-Sleep -Milliseconds 200
        $script:App.Refresh()
    }
    # Record initial window dimensions before normalizing (see Get-FirstSize).
    $rect = New-Object NwWindow+RECT
    [NwWindow]::GetWindowRect($script:App.MainWindowHandle, [ref]$rect) | Out-Null
    $script:FirstSize = @{
        Width = $rect.Right - $rect.Left
        Height = $rect.Bottom - $rect.Top
        Dots = [int][NwWindow]::GetDpiForWindow($script:App.MainWindowHandle)
    }
    # Normalize size and position for consistent screenshots across runs.
    [NwWindow]::MoveWindow($script:App.MainWindowHandle, 60, 40, 980, 720, $true) | Out-Null
    $script:Window = $script:Element::FromHandle($script:App.MainWindowHandle)
}

# Returns the initial window dimensions (px) and DPI captured right after launch.
function Get-FirstSize {
    $script:FirstSize
}

# Closes the app cleanly (falling back to --quit if it stays in the tray, then force kill)
# and removes the temporary profile directory. Returns the exit code if it exited cleanly.
function Stop-App {
    $ended = $null
    if ($script:App -and -not $script:App.HasExited) {
        $script:App.CloseMainWindow() | Out-Null
        if (-not $script:App.WaitForExit(4000)) {
            Start-Process -FilePath $script:AppPath -ArgumentList '--quit' | Out-Null
        }
        if ($script:App.WaitForExit(15000)) { $ended = $script:App.ExitCode } else { Stop-Process -Id $script:App.Id -Force }
    }
    Stop-OtherProgram
    if ($script:Profile) { Remove-Item -LiteralPath $script:Profile -Recurse -Force -ErrorAction SilentlyContinue }
    $ended
}

# Finds a UIA element by AutomationId in the main window or any popup/owned window of the app.
function Find([string]$Id, $In = $null) {
    $named = New-Object Windows.Automation.PropertyCondition ($script:Element::AutomationIdProperty), $Id
    if ($In) { return $In.FindFirst($script:Tree::Descendants, $named) }
    $found = $script:Window.FindFirst($script:Tree::Descendants, $named)
    if ($found) { return $found }
    $ours = New-Object Windows.Automation.PropertyCondition ($script:Element::ProcessIdProperty), $script:App.Id
    foreach ($window in $script:Element::RootElement.FindAll($script:Tree::Children, $ours)) {
        $found = $window.FindFirst($script:Tree::Descendants, $named)
        if ($found) { return $found }
    }
}

function Need([string]$Id) {
    $control = Find $Id
    if (-not $control) { throw "Control '$Id' was not found." }
    $control
}

# Returns true if the control exists and is currently onscreen.
function Test-Shown([string]$Id) {
    $control = Find $Id
    [bool]($control -and -not $control.Current.IsOffscreen)
}

# Returns a control's ValuePattern value (for inputs) or its UIA Name.
function Get-Said([string]$Id) {
    $control = Find $Id
    if (-not $control) { return $null }
    $value = $null
    if ($control.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$value)) { return $value.Current.Value }
    $control.Current.Name
}

# Returns an InfoBar's visible Title and Message joined with ' / ', or null if hidden.
function Get-Reported([string]$Bar) {
    $control = Find $Bar
    if (-not $control -or $control.Current.IsOffscreen) { return $null }
    $parts = foreach ($part in 'Title', 'Message') {
        $found = Find $part $control
        if ($found -and $found.Current.Name) { $found.Current.Name }
    }
    $parts -join ' / '
}

# Returns true if a CheckBox or ToggleSwitch is toggled On.
function Test-Ticked([string]$Id) {
    $state = (Need $Id).GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Current.ToggleState
    $state -eq [Windows.Automation.ToggleState]::On
}

function Set-Typed([string]$Id, [string]$Text) {
    (Need $Id).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Text)
}

# Returns ListItem descendants of $List, optionally filtered by AutomationId wildcard $Like.
function Get-Rows([string]$List, [string]$Like = '*') {
    $rows = New-Object Windows.Automation.PropertyCondition ($script:Element::ControlTypeProperty), ([Windows.Automation.ControlType]::ListItem)
    @((Need $List).FindAll($script:Tree::Descendants, $rows) | Where-Object { $_.Current.AutomationId -like $Like })
}

# Returns the display names of rows in $List in order.
function Get-Listed([string]$List, [string]$Like = '*') {
    @(Get-Rows $List $Like | ForEach-Object { $_.Current.Name })
}

# Selects a list row by display name, retrying if WinUI container recycling invalidates a row.
function Select-Listed([string]$List, [string]$Name, [string]$Like = '*') {
    $chosen = [Windows.Automation.SelectionItemPattern]::Pattern
    foreach ($try in 1..10) {
        $row = Get-Rows $List $Like | Where-Object { $_.Current.Name -eq $Name } | Select-Object -First 1
        if (-not $row) { throw "Row '$Name' not found in '$List' (found: $((Get-Listed $List $Like) -join ', '))." }
        try { $row.GetCurrentPattern($chosen).Select() } catch { Start-Sleep -Milliseconds 200; continue }
        Start-Sleep -Milliseconds 200
        $again = Get-Rows $List $Like | Where-Object { $_.Current.Name -eq $Name } | Select-Object -First 1
        if ($again -and $again.GetCurrentPattern($chosen).Current.IsSelected) { return }
    }
    throw "Could not select '$Name' in '$List'."
}

# Returns true if the named row in $List is currently selected.
function Test-Selected([string]$List, [string]$Name, [string]$Like = '*') {
    $row = Get-Rows $List $Like | Where-Object { $_.Current.Name -eq $Name } | Select-Object -First 1
    [bool]($row -and $row.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected)
}

# Finds a control by UIA Name and ControlType across the main window and app popups.
function Find-Called([string]$Name, [Windows.Automation.ControlType]$Kind) {
    $called = New-Object Windows.Automation.AndCondition `
        (New-Object Windows.Automation.PropertyCondition ($script:Element::NameProperty), $Name),
        (New-Object Windows.Automation.PropertyCondition ($script:Element::ControlTypeProperty), $Kind)
    $found = $script:Window.FindFirst($script:Tree::Descendants, $called)
    if ($found) { return $found }
    $ours = New-Object Windows.Automation.PropertyCondition ($script:Element::ProcessIdProperty), $script:App.Id
    foreach ($window in $script:Element::RootElement.FindAll($script:Tree::Children, $ours)) {
        $found = $window.FindFirst($script:Tree::Descendants, $called)
        if ($found) { return $found }
    }
}

# Sets text on an Edit control identified by its accessible Name.
function Set-TypedCalled([string]$Name, [string]$Text) {
    $box = Find-Called $Name ([Windows.Automation.ControlType]::Edit)
    if (-not $box) { throw "Edit control '$Name' was not found." }
    $box.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Text)
}

# Expands a ComboBox and selects the item with display name $Choice, retrying transient UIA errors.
function Select-Chosen($Box, [string]$Choice) {
    $named = if ($Box -is [string]) { $Box } else { $null }
    $deadline = (Get-Date).AddSeconds(15)
    $state = 'never found'
    while ($true) {
        $offered = $null
        try {
            if ($named) { $Box = Need $named }
            $opens = $Box.GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern)
            $state = $opens.Current.ExpandCollapseState
            if ($state -ne [Windows.Automation.ExpandCollapseState]::Expanded) { $opens.Expand() }
            foreach ($wait in 1..6) {
                $offered = Find-Called $Choice ([Windows.Automation.ControlType]::ListItem)
                if ($offered) { break }
                Start-Sleep -Milliseconds 150
            }
            if ($offered) {
                $offered.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
                try { $opens.Collapse() } catch {}
                return
            }
        } catch {
            $state = "error: $($_.Exception.Message)"
        }
        if ((Get-Date) -gt $deadline) { throw "ComboBox did not offer '$Choice' (last state: $state)." }
        Start-Sleep -Milliseconds 200
    }
}
function Get-Chosen([string]$Id) {
    $chosen = (Need $Id).GetCurrentPattern([Windows.Automation.SelectionPattern]::Pattern).Current.GetSelection()
    if ($chosen.Count -gt 0) { $chosen[0].Current.Name }
}

# Selects a NavigationViewItem or other SelectionItemPattern control by AutomationId.
function Select-Control([string]$Id) {
    (Need $Id).GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
}

# Navigates to Settings home, or directly to a category subpage (Account, General, Security,
# Browsers, AutoType, SshAgent).
function Open-Settings([string]$Page = '') {
    # Navigate back to Settings home if currently on a subpage.
    if (Find 'SettingsPageTitle') { Invoke-Back }
    if (-not (Find 'SettingsHomeTitle')) {
        Select-Control 'SettingsItem'
        Wait-Until 'Settings home' { Find 'SettingsHomeTitle' } 10
    }
    if (-not $Page) { return }
    Wait-Until "Settings category '$Page'" { Find "SettingsCategory$Page" } 10
    Invoke-Pressed "SettingsCategory$Page"
    Wait-Until "Settings page '$Page'" { Find 'SettingsPageTitle' } 10
    Wait-Slid
}

# Waits for the Settings horizontal slide transition (~300ms) to finish before taking screenshots.
function Wait-Slid { Start-Sleep -Milliseconds 450 }

# Finds or invokes the TitleBar back button.
function Find-Back { Find 'PART_BackButton' }
function Invoke-Back {
    Wait-Until 'back button' { $back = Find-Back; $back -and -not $back.Current.IsOffscreen } 10
    Invoke-Pressed 'PART_BackButton'
    Wait-Until 'Settings home' { Find 'SettingsHomeTitle' } 10
    Wait-Slid
}

# Returns the visible breadcrumb item names in the Settings BreadcrumbBar.
function Get-Trail {
    $trail = Find 'SettingsPageTitle'
    if (-not $trail) { $trail = Find 'SettingsHomeTitle' }
    if (-not $trail) { return @() }
    $buttons = New-Object Windows.Automation.PropertyCondition ($script:Element::ControlTypeProperty), ([Windows.Automation.ControlType]::Button)
    @($trail.FindAll($script:Tree::Descendants, $buttons) | ForEach-Object { $_.Current.Name })
}

# Clicks a breadcrumb item by name.
function Invoke-Trail([string]$Name) {
    $trail = Need 'SettingsPageTitle'
    $named = New-Object Windows.Automation.AndCondition `
        (New-Object Windows.Automation.PropertyCondition ($script:Element::NameProperty), $Name),
        (New-Object Windows.Automation.PropertyCondition ($script:Element::ControlTypeProperty), ([Windows.Automation.ControlType]::Button))
    $crumb = $trail.FindFirst($script:Tree::Descendants, $named)
    if (-not $crumb) { throw "Breadcrumb '$Name' not found (trail: $((Get-Trail) -join ' > '))." }
    Invoke-Pressed $crumb
}

# Parses the test profile's settings.json.
function Get-WrittenSettings {
    Get-Content -LiteralPath (Join-Path $script:Profile 'settings.json') -Raw | ConvertFrom-Json
}

# Scrolls the nearest scrollable ancestor until control $Id is onscreen, centered in its visible range.
function Show-Control([string]$Id) {
    if (Test-Shown $Id) { return }
    $walker = [Windows.Automation.TreeWalker]::RawViewWalker
    $around = $walker.GetParent((Need $Id))
    $scroll = $null
    while ($around -and -not $around.TryGetCurrentPattern([Windows.Automation.ScrollPattern]::Pattern, [ref]$scroll)) {
        $around = $walker.GetParent($around)
    }
    if (-not $scroll) { throw "'$Id' is offscreen and has no scrollable ancestor." }
    $seenFrom = @()
    foreach ($percent in 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100) {
        $scroll.SetScrollPercent([Windows.Automation.ScrollPattern]::NoScroll, $percent)
        Start-Sleep -Milliseconds 150
        if (Test-Shown $Id) { $seenFrom += $percent }
    }
    if ($seenFrom.Count -eq 0) { throw "'$Id' did not come into view at any scroll position." }
    $scroll.SetScrollPercent([Windows.Automation.ScrollPattern]::NoScroll, $seenFrom[[int][Math]::Floor($seenFrom.Count / 2)])
    Wait-Until "'$Id' visible" { Test-Shown $Id } 10
}
function Test-Enabled([string]$Id) {
    $control = Find $Id
    [bool]($control -and $control.Current.IsEnabled)
}

# Reads plain text from the clipboard, retrying briefly if another process holds the clipboard lock.
function Get-Copied {
    for ($tried = 0; $tried -lt 40; $tried++) {
        try { return (Get-Clipboard -Raw) } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'Could not read the clipboard.'
}

# Writes plain text to the clipboard, retrying briefly on contention.
function Set-Copied([string]$Text) {
    for ($tried = 0; $tried -lt 40; $tried++) {
        try { Set-Clipboard $Text; return } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'Could not write to the clipboard.'
}

# Automates a standard Win32 Open/Save file dialog (#32770) owned by the app, typing $Path
# into the filename edit box and clicking the primary Open/Save button.
function Set-FileChosen([string]$Path) {
    $ours = New-Object Windows.Automation.PropertyCondition ($script:Element::ProcessIdProperty), $script:App.Id
    $isDialog = New-Object Windows.Automation.PropertyCondition ($script:Element::ClassNameProperty), '#32770'
    $dialog = $null
    $deadline = (Get-Date).AddSeconds(20)
    while (-not $dialog) {
        # Depending on owner style, the #32770 dialog may be a top-level window or a child of the main window.
        foreach ($window in $script:Element::RootElement.FindAll($script:Tree::Children, $ours)) {
            if ($window.Current.ClassName -eq '#32770') { $dialog = $window; break }
            $inside = $window.FindFirst($script:Tree::Descendants, $isDialog)
            if ($inside) { $dialog = $inside; break }
        }
        if ($dialog) { break }
        if ((Get-Date) -gt $deadline) { throw 'File dialog did not appear within 20 seconds.' }
        Start-Sleep -Milliseconds 150
    }
    # Common File Dialog uses classic Win32 controls, so drive them via Win32 messages.
    # The filename box is the visible Edit inside a ComboBox; button ID '1' is Open/Save.
    $windows = {
        param([string]$Class)
        foreach ($part in $dialog.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            if ($part.Current.ClassName -eq $Class -and $part.Current.NativeWindowHandle -ne 0) {
                [pscustomobject]@{ Handle = [IntPtr]$part.Current.NativeWindowHandle; Id = $part.Current.AutomationId }
            }
        }
    }
    # Diagnostic summary of dialog controls on failure.
    $described = {
        $parts = foreach ($part in $dialog.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            if ($part.Current.ClassName -in 'Edit', 'Button', 'ComboBox', 'Static') {
                '{0}#{1}"{2}"' -f $part.Current.ClassName, $part.Current.AutomationId, $part.Current.Name
            }
        }
        '"{0}": {1}' -f $dialog.Current.Name, (($parts | Select-Object -First 60) -join ' | ')
    }
    $box = [IntPtr]::Zero
    $deadline = (Get-Date).AddSeconds(10)
    while ($box -eq [IntPtr]::Zero) {
        foreach ($edit in (& $windows 'Edit')) {
            $class = New-Object Text.StringBuilder 64
            [NwWindow]::GetClassName([NwWindow]::GetParent($edit.Handle), $class, 64) | Out-Null
            if ($class.ToString() -eq 'ComboBox' -and [NwWindow]::IsWindowVisible($edit.Handle)) { $box = $edit.Handle; break }
        }
        if ($box -ne [IntPtr]::Zero) { break }
        if ((Get-Date) -gt $deadline) { throw "File dialog filename edit box not found. Controls: $(& $described)" }
        Start-Sleep -Milliseconds 200
    }
    # Capture the dialog's initial suggested filename and folder for test assertions.
    $getText = 0x000D
    $suggested = New-Object Text.StringBuilder 520
    [NwWindow]::SendMessageText($box, $getText, [IntPtr]520, $suggested) | Out-Null
    $address = foreach ($part in $dialog.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        if ($part.Current.ClassName -eq 'ToolbarWindow32' -and $part.Current.Name -match '^[^:]+: (.+)$') { $Matches[1]; break }
    }
    $script:FileDialog = [pscustomobject]@{ Suggested = $suggested.ToString(); Folder = [string]$address }
    # Send WM_CHAR character by character (Save dialogs ignore WM_SETTEXT over a suggested name).
    $selectAll = 0x00B1
    $typed = 0x0102
    $click = 0x00F5
    [NwWindow]::SendMessage($box, $selectAll, [IntPtr]::Zero, [IntPtr](-1)) | Out-Null
    foreach ($character in $Path.ToCharArray()) {
        [NwWindow]::SendMessage($box, $typed, [IntPtr][int]$character, [IntPtr]::Zero) | Out-Null
    }
    $button = (& $windows 'Button' | Where-Object { $_.Id -eq '1' } | Select-Object -First 1).Handle
    if (-not $button) { throw 'File dialog primary button (ID 1) was not found.' }
    [NwWindow]::PostMessage($button, $click, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
    $deadline = (Get-Date).AddSeconds(10)
    while ([NwWindow]::IsWindow($button)) {
        if ((Get-Date) -gt $deadline) {
            throw "File dialog did not close after clicking primary button. Controls: $(& $described)"
        }
        Start-Sleep -Milliseconds 150
    }
}

# Posts WM_WTSSESSION_CHANGE (WTS_SESSION_LOCK) to simulate locking the Windows session.
function Send-SessionLocked {
    $changed = 0x02B1
    $locked = 7
    [NwWindow]::PostMessage($script:App.MainWindowHandle, $changed, [IntPtr]$locked, [IntPtr]::Zero) | Out-Null
}

# Minimizes and restores the app window to simulate switching back to NativeWarden.
function Send-CameBack {
    $handle = [IntPtr]$script:App.MainWindowHandle
    $minimized = 6
    $restored = 9
    [NwWindow]::ShowWindow($handle, $minimized) | Out-Null
    Start-Sleep -Milliseconds 500
    [NwWindow]::ShowWindow($handle, $restored) | Out-Null
    # Emit a zero-delta mouse event so Windows permits SetForegroundWindow from this process.
    [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
    [NwWindow]::SetForegroundWindow($handle) | Out-Null
    Start-Sleep -Milliseconds 500
}

# Returns true if the app's main window is currently in the foreground.
function Test-InFront {
    [NwWindow]::GetForegroundWindow() -eq [IntPtr]$script:App.MainWindowHandle
}

# Launches a dummy WinForms window in a separate process and clicks it so it holds true
# foreground input focus (testing foreground lock / activation behavior). Call Stop-OtherProgram to clean up.
function Start-OtherProgramInFront {
    $shows = 'Add-Type -AssemblyName System.Windows.Forms; ' +
        '$form = New-Object Windows.Forms.Form; $form.Text = ''Another program''; ' +
        '$form.StartPosition = ''Manual''; $form.Left = 420; $form.Top = 160; $form.Width = 760; $form.Height = 420; ' +
        '[Windows.Forms.Application]::Run($form)'
    $script:Other = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-Command', $shows -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while ($script:Other.MainWindowHandle -eq 0) {
        if ($script:Other.HasExited) { throw 'Helper foreground window exited during startup.' }
        if ((Get-Date) -gt $deadline) { throw 'Helper foreground window did not appear within 30 seconds.' }
        Start-Sleep -Milliseconds 200
        $script:Other.Refresh()
    }
    $handle = [IntPtr]$script:Other.MainWindowHandle
    $leftDown = 0x0002
    $leftUp = 0x0004
    $deadline = (Get-Date).AddSeconds(10)
    do {
        Start-Sleep -Milliseconds 300
        # Bring the new window to the foreground, then click inside it so it owns recent input.
        [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::SetForegroundWindow($handle) | Out-Null
        Start-Sleep -Milliseconds 200
        $rect = New-Object NwWindow+RECT
        [NwWindow]::GetWindowRect($handle, [ref]$rect) | Out-Null
        [NwWindow]::SetCursorPos([int](($rect.Left + $rect.Right) / 2), [int](($rect.Top + $rect.Bottom) / 2)) | Out-Null
        [NwWindow]::mouse_event($leftDown, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::mouse_event($leftUp, 0, 0, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 300
        if ((Get-Date) -gt $deadline) { throw 'Could not bring helper foreground window to the front.' }
    } while ([NwWindow]::GetForegroundWindow() -ne $handle)
}

function Stop-OtherProgram {
    if ($script:Other -and -not $script:Other.HasExited) { Stop-Process -Id $script:Other.Id -Force -ErrorAction SilentlyContinue }
    if ($script:Other) { Move-PointerAway }
    $script:Other = $null
}

# Sets the text inside the title-bar AutoSuggestBox search field.
function Set-Searched([string]$Text) {
    $box = Find 'TextBox' (Need 'Search')
    if (-not $box) { throw 'Inner TextBox of Search AutoSuggestBox not found.' }
    $box.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Text)
}

# Opens the CommandBar overflow menu ("MoreButton") and invokes an overflow command by AutomationId.
function Invoke-More([string]$Id) {
    Invoke-Pressed 'MoreButton'
    $deadline = (Get-Date).AddSeconds(10)
    while (-not (Find $Id)) {
        if ((Get-Date) -gt $deadline) { throw "Overflow command '$Id' did not appear." }
        Start-Sleep -Milliseconds 150
    }
    Invoke-Pressed $Id
}

# Finds the first control in the main window whose AutomationId matches wildcard $Pattern.
function Find-Like([string]$Pattern) {
    # Ignore transient UIA errors if the visual tree mutates during traversal.
    try {
        foreach ($part in $script:Window.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            if ($part.Current.AutomationId -like $Pattern) { return $part }
        }
    } catch {}
}

# Invokes or toggles a control by AutomationId or AutomationElement.
# Retries briefly on ElementNotAvailableException / ArgumentException, which WinUI SplitButton
# can throw transiently right after a page opens.
function Invoke-Pressed($Id) {
    foreach ($try in 1..4) {
        $control = if ($Id -is [string]) { Need $Id } else { $Id }
        if (-not $control) { throw 'No control provided to Invoke-Pressed.' }
        if (-not $control.Current.IsEnabled) { throw "Control '$Id' is disabled." }
        $pattern = $null
        if ($control.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
            try {
                $pattern.Invoke()
                return
            } catch {
                $why = $_.Exception.InnerException
                $refused = ($why -is [Windows.Automation.ElementNotAvailableException]) -or ($why -is [ArgumentException])
                if (-not $refused -or $Id -isnot [string] -or $try -eq 4) { throw }
                Start-Sleep -Milliseconds 150
            }
        }
        elseif ($control.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern, [ref]$pattern)) { $pattern.Toggle(); return }
        else { throw "Control '$Id' supports neither InvokePattern nor TogglePattern." }
    }
}

# Polls $Is until it returns truthy, the app exits unexpectedly, or $Seconds elapses.
function Wait-Until([string]$What, [scriptblock]$Is, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Is)) {
        if ($script:App.HasExited) { throw "App exited unexpectedly while waiting for $What." }
        if ((Get-Date) -gt $deadline) { throw "Timed out after $Seconds s waiting for $What." }
        Start-Sleep -Milliseconds 150
    }
}

function Assert-Equal($Actual, $Expected, [string]$What) {
    if ($Actual -ne $Expected) { throw "$What was '$Actual', expected '$Expected'." }
}

function Assert-True($Condition, [string]$What) {
    if (-not $Condition) { throw "Assertion failed: $What." }
}

# Captures a PNG screenshot of the main window (or $Of) when NW_RENDER_DIR is set.
function Save-Picture([string]$Name, [IntPtr]$Of = [IntPtr]::Zero) {
    if (-not $env:NW_RENDER_DIR) { return }
    Start-Sleep -Milliseconds 700
    New-Item -ItemType Directory -Force $env:NW_RENDER_DIR | Out-Null
    $pictured = if ($Of -ne [IntPtr]::Zero) { $Of } else { [IntPtr]$script:App.MainWindowHandle }
    $rect = New-Object NwWindow+RECT
    [NwWindow]::GetWindowRect($pictured, [ref]$rect) | Out-Null
    $bitmap = New-Object Drawing.Bitmap ($rect.Right - $rect.Left), ($rect.Bottom - $rect.Top)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $surface = $graphics.GetHdc()
    [NwWindow]::PrintWindow($pictured, $surface, 2) | Out-Null
    $graphics.ReleaseHdc($surface)
    $bitmap.Save((Join-Path $env:NW_RENDER_DIR "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
}

# Launches the app, runs $Test, closes cleanly, and emits a GitHub Actions error on failure.
function Invoke-Test([string]$Platform, [string]$Configuration, [scriptblock]$Test, [hashtable]$Settings = @{ status_icon = $false }) {
    $script:Step = 'starting the app'
    $failure = $null
    try {
        Start-App $Platform $Configuration $Settings
        & $Test
        $script:Step = 'closing the app'
        $ended = Stop-App
        Assert-Equal $ended 0 'App exit code on close'
    } catch {
        $failure = "During $($script:Step): $($_.Exception.Message)"
        try { Save-Picture 'failed' } catch {}
    } finally {
        Stop-App | Out-Null
    }
    if ($failure) {
        Write-Host "::error::$failure"
        exit 1
    }
}

function Step([string]$Name) {
    $script:Step = $Name
    Write-Host "- $Name"
}
