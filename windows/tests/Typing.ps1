# End-to-end desktop tests for Auto-Type, the floating TOTP CodePanel, and the browser
# SavePanel (new login, password update, master password reprompt, Never for this site,
# and Edit in desktop app), plus keyboard shortcuts (custom shortcut, Escape, Ctrl+F).
#
# Uses a small WPF target window in a separate process that logs its fields to a temp file,
# and sends real keyboard/mouse input so focus-preservation and SendInput are tested for real.
# Do not use the keyboard or mouse while this test runs.
#
# Requires NW_TEST_SERVER, NW_TEST_PLAIN_EMAIL, and NW_TEST_PLAIN_PASSWORD (set by ..\live-tests.ps1).
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NwKeys {
  [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
  [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int key);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr window);
}
"@
# Release any stuck modifier keys (Shift, Ctrl, Win, Alt) left down by a VM focus switch.
# Tap an unassigned key (0xE8) before releasing Alt so it doesn't activate a window menu bar.
foreach ($key in 0x10, 0x11, 0x5B, 0x5C, 0x12) {
    if ([NwKeys]::GetAsyncKeyState($key) -band 0x8000) {
        Write-Host ("Releasing stuck modifier key: 0x{0:X2}" -f $key)
        if ($key -eq 0x12) {
            [NwKeys]::keybd_event(0xE8, 0, 0, [UIntPtr]::Zero)
            [NwKeys]::keybd_event(0xE8, 0, 2, [UIntPtr]::Zero)
        }
        [NwKeys]::keybd_event([byte]$key, 0, 2, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 100
    }
}

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}
$server = $env:NW_TEST_SERVER
$password = $env:NW_TEST_PLAIN_PASSWORD
$isPlain = $server -like 'http://*' -and $server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)'
# NW_SETTING_AUTOTYPE and NW_SETTING_AUTOTYPE_BY_SHORTCUT
$setting = 'Setting14'
$shortcutSetting = 'Setting18'

# Separate WPF target app script and shared output file for reading typed text.
$stamp = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$typedFile = Join-Path ([IO.Path]::GetTempPath()) "nw-typed-$stamp.txt"
$targetFile = Join-Path ([IO.Path]::GetTempPath()) "nw-typing-target-$stamp.ps1"
[IO.File]::WriteAllText($targetFile, @'
param([string]$Title, [string]$Typed)
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$window = New-Object Windows.Window
$window.Title = $Title
$window.WindowStartupLocation = 'Manual'
$window.Left = 300; $window.Top = 120; $window.Width = 420; $window.Height = 240
$panel = New-Object Windows.Controls.StackPanel
$panel.Margin = '20'
$user = New-Object Windows.Controls.TextBox
$user.Margin = '0,0,0,12'
[Windows.Automation.AutomationProperties]::SetAutomationId($user, 'user')
$pass = New-Object Windows.Controls.PasswordBox
$pass.Margin = '0,0,0,12'
[Windows.Automation.AutomationProperties]::SetAutomationId($pass, 'pass')
$button = New-Object Windows.Controls.Button
$button.Content = 'Nothing'; $button.Width = 120; $button.HorizontalAlignment = 'Left'
[Windows.Automation.AutomationProperties]::SetAutomationId($button, 'button')
$said = { [IO.File]::WriteAllText($Typed, $user.Text + '|' + $pass.Password) }
$user.add_TextChanged($said)
$pass.add_PasswordChanged($said)
[void]$panel.Children.Add($user)
[void]$panel.Children.Add($pass)
[void]$panel.Children.Add($button)
$window.Content = $panel
[void]$window.ShowDialog()
'@)
$script:Target = $null
function Start-Target([string]$Title) {
    Stop-Target
    [IO.File]::WriteAllText($typedFile, '|')
    $with = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$targetFile`" -Title `"$Title`" -Typed `"$typedFile`""
    $script:Target = Start-Process -FilePath 'powershell.exe' -ArgumentList $with -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while ($script:Target.MainWindowHandle -eq 0) {
        if ($script:Target.HasExited) { throw 'Target window process exited during startup.' }
        if ((Get-Date) -gt $deadline) { throw 'Target window did not appear within 30 seconds.' }
        Start-Sleep -Milliseconds 200
        $script:Target.Refresh()
    }
}
function Stop-Target {
    if ($script:Target -and -not $script:Target.HasExited) { Stop-Process -Id $script:Target.Id -Force -ErrorAction SilentlyContinue }
    $script:Target = $null
    Move-PointerAway
}
# Clicks the center of $Control with the real mouse and moves the pointer away.
function Invoke-Clicked($Control) {
    $place = $Control.Current.BoundingRectangle
    [NwWindow]::SetCursorPos([int]($place.Left + $place.Width / 2), [int]($place.Top + $place.Height / 2)) | Out-Null
    Start-Sleep -Milliseconds 100
    [NwWindow]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    [NwWindow]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 300
    Move-PointerAway
}
function Find-InTarget([string]$Control) {
    $window = $script:Element::FromHandle([IntPtr]$script:Target.MainWindowHandle)
    $window.FindFirst($script:Tree::Descendants, (New-Object Windows.Automation.PropertyCondition ($script:Element::AutomationIdProperty), $Control))
}
# Brings the target window to the foreground and clicks into $Control (clearing fields unless -Keep).
function Set-TargetFocus([string]$Control, [switch]$Keep) {
    $handle = [IntPtr]$script:Target.MainWindowHandle
    if (-not $Keep) {
        foreach ($name in 'user', 'pass') {
            (Find-InTarget $name).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('')
        }
        Start-Sleep -Milliseconds 200
        Clear-Typed
    }
    $deadline = (Get-Date).AddSeconds(10)
    do {
        [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::SetForegroundWindow($handle) | Out-Null
        Start-Sleep -Milliseconds 300
        $wanted = Find-InTarget $Control
        Invoke-Clicked $wanted
        if ((Get-Date) -gt $deadline) { throw 'Could not focus target window.' }
    } while ([NwWindow]::GetForegroundWindow() -ne $handle -or -not $wanted.Current.HasKeyboardFocus)
}
function Test-TargetInFront { [NwWindow]::GetForegroundWindow() -eq [IntPtr]$script:Target.MainWindowHandle }
# Reads "username|password" written by the target window with shared read/write access.
function Get-Typed {
    foreach ($try in 1..40) {
        try {
            $stream = New-Object IO.FileStream $typedFile, ([IO.FileMode]::Open), ([IO.FileAccess]::Read), ([IO.FileShare]::ReadWrite)
            try { return (New-Object IO.StreamReader $stream).ReadToEnd() } finally { $stream.Dispose() }
        } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'Could not read target window state file.'
}
function Clear-Typed {
    foreach ($try in 1..40) {
        try { [IO.File]::WriteAllText($typedFile, '|'); return } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'Could not reset target window state file.'
}
# Clicks the Type button for row $At with a real mouse click (UIA Invoke wouldn't test no-activate).
function Invoke-Type([int]$At) {
    $button = Need "TypingType$At"
    if (-not $button.Current.IsEnabled) { throw "Type button $At is disabled." }
    Invoke-Clicked $button
}
# Windows 11 Notepad regression test helper (RichEdit drops/reorders characters if SendInput
# sends bursts too fast). Opens a temp file, types into it, and cleans up the tab/window.
$script:Notepad = $null
$script:NotepadBox = $null
$script:NotepadWasRunning = $false
$notepadFile = Join-Path ([IO.Path]::GetTempPath()) "nw-typing-note-$stamp.txt"
function Start-Notepad {
    [IO.File]::WriteAllText($notepadFile, '')
    $script:NotepadWasRunning = [bool](Get-Process Notepad -ErrorAction SilentlyContinue)
    Start-Process notepad.exe -ArgumentList "`"$notepadFile`""
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 300
        $script:Notepad = Get-Process Notepad -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like "nw-typing-note-$stamp*" } | Select-Object -First 1
    } while (-not $script:Notepad -and (Get-Date) -lt $deadline)
    if (-not $script:Notepad) { return $false }
    $window = $script:Element::FromHandle([IntPtr]$script:Notepad.MainWindowHandle)
    foreach ($part in $window.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        $pattern = $null
        if ($part.Current.ClassName -like 'RichEdit*' -and $part.TryGetCurrentPattern([Windows.Automation.TextPattern]::Pattern, [ref]$pattern)) {
            $script:NotepadBox = $part
            return $true
        }
    }
    # Classic Notepad (non-RichEdit): close and skip this check.
    Stop-Notepad
    $false
}
function Get-NotepadText {
    $script:NotepadBox.GetCurrentPattern([Windows.Automation.TextPattern]::Pattern).DocumentRange.GetText(-1).TrimEnd("`r", "`n")
}
function Set-NotepadFocus {
    $handle = [IntPtr]$script:Notepad.MainWindowHandle
    $deadline = (Get-Date).AddSeconds(10)
    do {
        [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::SetForegroundWindow($handle) | Out-Null
        Start-Sleep -Milliseconds 300
        Invoke-Clicked $script:NotepadBox
        if ((Get-Date) -gt $deadline) { throw 'Could not focus Notepad.' }
    } while ([NwWindow]::GetForegroundWindow() -ne $handle)
}
function Wait-NotepadText([string]$What, [string]$Text) {
    try { Wait-Until $What { (Get-NotepadText) -ceq $Text } 30 } catch { throw "$($_.Exception.Message) Actual Notepad text: [$(Get-NotepadText)]." }
}
function Stop-Notepad {
    if ($script:Notepad -and -not $script:Notepad.HasExited) {
        if ($script:NotepadBox) {
            try {
                Set-NotepadFocus
                # Select all, Delete, Save, Close tab (Ctrl+A, Del, Ctrl+S, Ctrl+W).
                foreach ($keys in @(0x11, 0x41), @(0x2E), @(0x11, 0x53), @(0x11, 0x57)) {
                    Send-Shortcut ([byte[]]$keys)
                    Start-Sleep -Milliseconds 700
                }
            } catch {}
        }
        $script:Notepad.Refresh()
        if (-not $script:NotepadWasRunning -and -not $script:Notepad.HasExited) { $script:Notepad.CloseMainWindow() | Out-Null }
    }
    $script:Notepad = $null
    $script:NotepadBox = $null
    Remove-Item -LiteralPath $notepadFile -Force -ErrorAction SilentlyContinue
    Move-PointerAway
}
function Wait-Typed([string]$What, [scriptblock]$Is, [int]$Seconds = 20) {
    try { Wait-Until $What $Is $Seconds } catch { throw "$($_.Exception.Message) Actual target fields: [$(Get-Typed)]." }
}
# Presses and releases a virtual-key chord (default: Ctrl+Alt+B).
function Send-Shortcut([byte[]]$Keys = @(0x11, 0x12, 0x42)) {
    $up = 2
    foreach ($key in $Keys) { [NwKeys]::keybd_event($key, 0, 0, [UIntPtr]::Zero) }
    Start-Sleep -Milliseconds 60
    [array]::Reverse($Keys)
    foreach ($key in $Keys) { [NwKeys]::keybd_event($key, 0, $up, [UIntPtr]::Zero) }
}
function Test-Asking { [bool](Find 'TypingInto') -and (Test-Shown 'TypingInto') }
function Test-Listing { [bool](Find 'TypingPanelLogin') -and (Test-Shown 'TypingPanelLogin') }
# Walks up UIA ancestors to find the top-level HWND hosting control $Id.
function Find-WindowOf([string]$Id) {
    $shown = Find $Id
    $walker = [Windows.Automation.TreeWalker]::RawViewWalker
    while ($shown -and $shown.Current.NativeWindowHandle -eq 0) { $shown = $walker.GetParent($shown) }
    while ($shown -and [NwWindow]::GetParent([IntPtr]$shown.Current.NativeWindowHandle) -ne [IntPtr]::Zero) { $shown = $walker.GetParent($shown) }
    $shown
}
# The client area of the panel holding control $Id, in screen pixels: the panel as it is seen,
# without the invisible frame Windows puts around a window's bounds.
function Get-PanelArea([string]$Id) {
    $handle = [IntPtr](Find-WindowOf $Id).Current.NativeWindowHandle
    $inner = New-Object NwWindow+RECT
    [void][NwWindow]::GetClientRect($handle, [ref]$inner)
    $origin = New-Object NwWindow+POINT
    [void][NwWindow]::ClientToScreen($handle, [ref]$origin)
    New-Object System.Windows.Rect $origin.X, $origin.Y, $inner.Right, $inner.Bottom
}
function Save-WindowOf([string]$Id, [string]$Name) {
    if (-not $env:NW_RENDER_DIR) { return }
    $shown = Find-WindowOf $Id
    if ($shown) { Save-Picture $Name ([IntPtr]$shown.Current.NativeWindowHandle) }
}
function Get-ListedFields {
    $rows = @()
    for ($at = 0; Find "TypingFieldLabel$at"; $at++) {
        $rows += (Get-Said "TypingFieldLabel$at") + '=' + (Get-Said "TypingFieldValue$at")
    }
    $rows -join '; '
}
# Creates a login via the desktop app editor with optional TOTP secret, custom field, and reprompt.
function New-Login([string]$Name, [string]$Username, [string]$Secret, [string]$Address, [string]$Key, [string]$FieldName, [string]$FieldValue, [switch]$Guarded) {
    Invoke-Pressed 'NewButton'
    Wait-Until 'New menu' { Find 'NewLogin' } 10
    Invoke-Pressed 'NewLogin'
    Wait-Until 'New login editor' { (Get-Said 'EditorTitle') -eq 'New login' } 15
    Set-Typed 'Field0' $Username
    Set-Typed 'EditorName' $Name
    Set-Typed 'Field1' $Secret
    if ($Key) { Set-Typed 'Field2' $Key }
    Set-Typed 'Field3' $Address
    if ($FieldName) {
        Invoke-Pressed 'AddField'
        Wait-Until 'custom field' { Find 'Field4.Name' } 10
        Set-Typed 'Field4.Name' $FieldName
        Set-Typed 'Field4' $FieldValue
    }
    if ($Guarded) { Invoke-Pressed 'EditorReprompt' }
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until "login '$Name' saved" { -not (Find 'Save') -and ((Get-Listed 'Items') -contains $Name) } 30
}
# Sends a length-prefixed JSON native messaging request to bundled `nw.exe` and parses the response.
function Get-AskedAsBrowser([hashtable]$Asked) {
    $nw = Join-Path (Split-Path $script:AppPath) 'bin\nw.exe'
    $start = New-Object Diagnostics.ProcessStartInfo $nw, 'chrome-extension://fiecdogjilgghmpnbkkjfobbdhokkkim/'
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.CreateNoWindow = $true
    $run = [Diagnostics.Process]::Start($start)
    try {
        $Asked.protocol = 1
        $said = [Text.Encoding]::UTF8.GetBytes(($Asked | ConvertTo-Json -Depth 6 -Compress))
        $to = $run.StandardInput.BaseStream
        $to.Write([BitConverter]::GetBytes([int]$said.Length), 0, 4)
        $to.Write($said, 0, $said.Length)
        $to.Flush()
        $from = $run.StandardOutput.BaseStream
        $take = {
            param([int]$Count)
            $taken = New-Object byte[] $Count
            for ($at = 0; $at -lt $Count; ) {
                $read = $from.Read($taken, $at, $Count - $at)
                if ($read -le 0) { throw 'nw exited before sending a complete native message.' }
                $at += $read
            }
            , $taken
        }
        $length = [BitConverter]::ToInt32((& $take 4), 0)
        $answer = [Text.Encoding]::UTF8.GetString((& $take $length)) | ConvertFrom-Json
        $to.Close()
        [void]$run.WaitForExit(10000)
        $answer
    } finally {
        if (-not $run.HasExited) { $run.Kill() }
    }
}
function Test-Offering { [bool](Find 'CodePanelCode') -and (Test-Shown 'CodePanelCode') }
function Test-Saving { [bool](Find 'SavePanelSite') -and (Test-Shown 'SavePanelSite') }
function Show-Setting {
    Open-Settings 'AutoType'
    Wait-Until 'Auto-type settings' { Find $setting } 10
    Show-Control $setting
}
function Show-Vault {
    Select-Listed 'Places' 'All items' 'Place*'
    Wait-Until 'vault view restored' { Test-Shown 'Items' } 10
}

# Password exercising ASCII symbols, space, accented Latin, and CJK Unicode typing.
$odd = 'S3cret! p@ss #%&*()[]{}<>=+~;:,./?^' + [char]0x00E9 + [char]0x6F22
$dots = ([string][char]0x2022) * 8

try {
    Invoke-Test $Platform $Configuration {
        Step 'logging in'
        Wait-Until 'login form' { Find 'Submit' }
        Set-Typed 'Server' $server
        Set-Typed 'Email' $env:NW_TEST_PLAIN_EMAIL
        Set-Typed 'Password' $password
        if ($isPlain) {
            Wait-Until 'plain HTTP warning' { Test-Shown 'AllowUnencrypted' } 10
            Invoke-Pressed 'AllowUnencrypted'
        }
        Invoke-Pressed 'Submit'
        Wait-Until 'unlocked vault' { Find 'Items' } 60

        Step 'creating logins with apptitle:// URIs'
        New-Login 'Typing one' 'one' $odd 'apptitle://NW Typing Test' -Key 'JBSWY3DPEHPK3PXP' -FieldName 'Domain' -FieldValue 'CORP'
        New-Login 'Typing two' 'two' 'second-secret' 'apptitle://Typing Pair'
        New-Login 'Typing three' 'three' 'third-secret' 'apptitle://typing pair'
        New-Login 'Typing guarded' 'guard' 'guarded-secret' 'apptitle://Guarded Window' -Guarded
        New-Login 'Typing notes' 'test@example.com' 'boom.com moon S3cret!' 'apptitle://nw-typing-note'

        Step 'verifying shortcut does nothing while it is off'
        Start-Target 'NW Typing Test - Sign in'
        Set-TargetFocus 'user'
        Send-Shortcut
        Start-Sleep -Seconds 3
        Assert-True (-not (Test-Asking) -and -not (Test-Listing)) 'no auto-type UI shown'
        Assert-Equal (Get-Typed) '|' 'Target fields remain empty'

        Step 'turning on the Auto-type shortcut in Settings'
        Show-Setting
        Assert-True (Test-Ticked $setting) 'Auto-type starts on'
        Assert-True (-not (Test-Ticked $shortcutSetting)) 'its shortcut starts off'
        Assert-True (Test-Enabled $shortcutSetting) 'its shortcut can be turned on'
        Assert-True (-not (Test-Enabled 'SettingAutotypeShortcut')) 'the shortcut is not changed while off'
        Invoke-Pressed $shortcutSetting
        Wait-Until 'Auto-type shortcut on' { Test-Ticked $shortcutSetting } 10
        Wait-Until 'the shortcut can be changed' { Test-Enabled 'SettingAutotypeShortcut' } 10
        Assert-True ((Get-Said 'SettingAutotypeShortcut') -like '*Ctrl+Alt+B*') "default shortcut is Ctrl+Alt+B: $(Get-Said 'SettingAutotypeShortcut')"
        Assert-True ((Get-Said 'SettingAutotypeNote') -like '*panel*row number*remember it for that window*') "Auto-type note describes usage: $(Get-Said 'SettingAutotypeNote')"
        Assert-True (-not (Find 'SettingAutotypeTaken')) 'hotkey registered without conflict'
        Show-Control 'SettingAutotypeShortcut'
        Save-Picture 'settings-typing'

        Step 'opening TypingPanel for single-match window without stealing focus'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'TypingPanel visible' { Test-Listing } 20
        Assert-Equal (Get-Said 'TypingPanelLogin') 'Typing one' 'Matched login title'
        Assert-Equal (Get-ListedFields) "Username=one; Password=$dots; Verification code=$dots; Domain=CORP" 'Listed fields and masks'
        Assert-True (-not (Test-Asking)) 'picker skipped for single match'
        Start-Sleep -Milliseconds 600
        Assert-True (Test-TargetInFront) 'target window stayed in foreground'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'cursor stayed in username box'
        Assert-Equal (Get-Typed) '|' 'Nothing typed yet'
        Assert-Equal ((0..3 | ForEach-Object { Get-Said "TypingFieldKey$_" }) -join ', ') 'Ctrl+Alt+1, Ctrl+Alt+2, Ctrl+Alt+3, Ctrl+Alt+4' 'Per-field shortcut labels'
        Assert-True (-not (Find 'TypingPanelHint')) 'refocus hint hidden while target is active'
        Save-WindowOf 'TypingPanelLogin' 'typing-panel'

        Step 'auto-typing username and Unicode password into focused fields'
        Invoke-Type 0
        Wait-Typed 'username typed' { (Get-Typed) -eq 'one|' } 20
        Set-TargetFocus 'pass' -Keep
        Invoke-Type 1
        Wait-Typed 'Unicode password typed accurately' { (Get-Typed) -eq "one|$odd" } 20
        Assert-True (Test-Listing) 'panel stays open for additional fields'

        Step 'verifying clicking TypingPanel preserves focus in target window'
        Set-TargetFocus 'user'
        Invoke-Type 0
        Wait-Typed 'username typed' { (Get-Typed) -eq 'one|' } 20
        Assert-True (Test-TargetInFront) 'target window remained in foreground'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'focus remained in username field'
        Invoke-Type 0
        Wait-Typed 'username typed a second time' { (Get-Typed) -eq 'oneone|' } 20

        Step 'auto-typing TOTP code and custom field'
        Set-TargetFocus 'user'
        Invoke-Type 2
        Wait-Typed 'TOTP code typed' { (Get-Typed) -match '^\d{6}\|$' } 20
        Set-TargetFocus 'user'
        Invoke-Type 3
        Wait-Typed 'custom field typed' { (Get-Typed) -eq 'CORP|' } 20

        Step 'disabling Type buttons and showing hint when target loses focus'
        Set-TargetFocus 'user'
        Send-CameBack
        Wait-Until 'app in foreground' { Test-InFront } 10
        Wait-Until 'Type buttons disabled' { -not (Test-Enabled 'TypingType0') } 10
        Wait-Until 'refocus hint shown' { (Get-Said 'TypingPanelHint') -like '*Click a field in*NW Typing Test - Sign in*' } 10
        Save-WindowOf 'TypingPanelLogin' 'typing-panel-away'
        Set-TargetFocus 'user'
        Wait-Until 'Type buttons re-enabled' { Test-Enabled 'TypingType0' } 10
        Wait-Until 'refocus hint hidden' { -not (Find 'TypingPanelHint') } 10

        Step 'auto-typing via field hotkeys and toggling panel with main shortcut'
        Set-TargetFocus 'user'
        Send-Shortcut @(0x11, 0x12, 0x31)
        Wait-Typed 'username typed via Ctrl+Alt+1' { (Get-Typed) -eq 'one|' } 20
        Set-TargetFocus 'pass' -Keep
        Send-Shortcut @(0x11, 0x12, 0x32)
        Wait-Typed 'password typed via Ctrl+Alt+2' { (Get-Typed) -eq "one|$odd" } 20
        Assert-True (Test-TargetInFront) 'target window remained in foreground'
        # Pressing main shortcut again dismisses the panel; pressing once more reopens it.
        Send-Shortcut
        Wait-Until 'TypingPanel dismissed' { -not (Test-Listing) } 10
        Start-Sleep -Seconds 1
        Assert-Equal (Get-Typed) "one|$odd" 'Target fields unchanged'
        Send-Shortcut @(0x11, 0x12, 0x31)
        Start-Sleep -Seconds 2
        Assert-Equal (Get-Typed) "one|$odd" 'Field hotkey inactive when panel is hidden'
        Send-Shortcut
        Wait-Until 'TypingPanel reopened' { Test-Listing } 20

        Step 'closing panel manually and auto-closing when target window exits'
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'TypingPanel reopened' { Test-Listing } 20
        Stop-Target
        Wait-Until 'TypingPanel closed when target exited' { -not (Test-Listing) } 10

        Step 'regression test: typing into Windows 11 Notepad without character loss or Alt-menu focus'
        if (Start-Notepad) {
            Set-NotepadFocus
            Send-Shortcut
            Wait-Until 'TypingPanel for Notepad' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing notes' } 20
            # Verify releasing Ctrl+Alt+B does not leave focus stranded in Notepad's menu bar.
            Start-Sleep -Milliseconds 500
            Assert-True $script:NotepadBox.Current.HasKeyboardFocus 'focus stayed in Notepad editor after shortcut'
            Invoke-Type 0
            Wait-NotepadText 'username typed into Notepad' 'test@example.com'
            Invoke-Type 1
            Wait-NotepadText 'password typed into Notepad' 'test@example.comboom.com moon S3cret!'
            $rounds = if ($env:NW_TYPING_ROUNDS) { [int]$env:NW_TYPING_ROUNDS } else { 3 }
            foreach ($round in 1..$rounds) {
                Set-NotepadFocus
                Send-Shortcut ([byte[]]@(0x11, 0x41))
                Send-Shortcut ([byte[]]@(0x2E))
                Start-Sleep -Milliseconds 300
                Invoke-Type 1
                Wait-NotepadText "password typed into Notepad (round $round)" 'boom.com moon S3cret!'
                Invoke-Type 0
                Wait-NotepadText "username typed into Notepad (round $round)" 'boom.com moon S3cret!test@example.com'
            }
            # Verify field hotkey (Ctrl+Alt+1) also keeps focus out of Notepad's menu bar.
            Set-NotepadFocus
            Send-Shortcut ([byte[]]@(0x11, 0x41))
            Send-Shortcut ([byte[]]@(0x2E))
            Start-Sleep -Milliseconds 300
            Send-Shortcut @(0x11, 0x12, 0x31)
            Wait-NotepadText 'username typed via Ctrl+Alt+1' 'test@example.com'
            Assert-True $script:NotepadBox.Current.HasKeyboardFocus 'focus stayed in Notepad editor after field hotkey'
            # Refuse to type when the user explicitly focused Notepad's menu bar via bare Alt.
            Send-Shortcut ([byte[]]@(0x12))
            Wait-Until 'Notepad menu bar focused' { -not $script:NotepadBox.Current.HasKeyboardFocus } 10
            Invoke-Type 1
            Start-Sleep -Seconds 2
            Assert-Equal (Get-NotepadText) 'test@example.com' 'Nothing typed into menu bar'
            Assert-True (-not $script:NotepadBox.Current.HasKeyboardFocus) 'menu bar stayed focused'
            Send-Shortcut ([byte[]]@(0x1B))
            Wait-Until 'focus back in Notepad editor' { $script:NotepadBox.Current.HasKeyboardFocus } 10
            Invoke-Pressed 'TypingPanelClose'
            Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10
            Stop-Notepad
        } else {
            Write-Host '  (skipping Notepad regression check: Windows 11 RichEdit Notepad not present)'
        }

        Step 'choosing between multiple matching logins in TypingPicker'
        Start-Target 'Typing Pair'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'TypingPicker visible' { Test-Asking } 20
        Assert-True ((Get-Said 'TypingInto') -like '*Typing Pair*') "picker names target window: $(Get-Said 'TypingInto')"
        Assert-Equal ((Get-Listed 'TypingLogins') -join ', ') 'Typing three, Typing two' 'Matching logins listed'
        Assert-True (-not (Find 'TypingCaution')) 'no browser caution for non-browser window'
        Save-WindowOf 'TypingInto' 'typing-choose'
        Select-Listed 'TypingLogins' 'Typing two'
        Invoke-Pressed 'TypingChoose'
        Wait-Until 'TypingPanel opened for Typing two' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing two' } 20
        Assert-True (-not (Test-Asking)) 'picker closed'
        Wait-Until 'target window restored to foreground' { Test-TargetInFront } 10
        Wait-Until 'Type buttons enabled' { Test-Enabled 'TypingType0' } 10
        Invoke-Type 0
        Wait-Typed 'chosen login username typed' { (Get-Typed) -eq 'two|' } 20
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10

        Step 'searching for a login and remembering the window match pattern'
        Start-Target 'Some other program'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'TypingPicker visible' { Test-Asking } 20
        Assert-True ((Get-Said 'TypingEmpty') -like 'No login is matched to this window*') "no-match message shown: $(Get-Said 'TypingEmpty')"
        Assert-True (-not (Test-Enabled 'TypingChoose')) 'Choose button disabled with no matches'
        Set-Typed 'TypingSearch' 'no such login anywhere'
        Wait-Until 'no search results message' { (Get-Said 'TypingEmpty') -like 'No matching logins found*' } 10
        Set-Typed 'TypingSearch' 'typing three'
        Wait-Until 'search finds Typing three' { ((Get-Listed 'TypingLogins') -join ', ') -eq 'Typing three' } 10
        Assert-True (-not (Test-Ticked 'TypingRemember')) 'Remember checkbox starts unchecked'
        Assert-Equal (Get-Said 'TypingRememberWords') 'Some other program' 'Default remember pattern'
        Assert-True (-not (Test-Enabled 'TypingRememberWords')) 'Pattern input disabled while unchecked'
        Invoke-Pressed 'TypingRemember'
        Wait-Until 'pattern input enabled' { Test-Enabled 'TypingRememberWords' } 10
        # Pattern not present in the window title must be rejected.
        Set-Typed 'TypingRememberWords' 'not in its title'
        Invoke-Pressed 'TypingChoose'
        Wait-Until 'pattern validation error' { Get-Reported 'TypingProblem' } 10
        Assert-True ((Test-Asking) -and -not (Test-Listing)) 'picker stays open on invalid pattern'
        Save-WindowOf 'TypingInto' 'typing-remember'
        Set-Typed 'TypingRememberWords' 'other program'
        Invoke-Pressed 'TypingChoose'
        Wait-Until 'TypingPanel opened for Typing three' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing three' } 20
        Wait-Until 'remembered confirmation shown' { (Get-Said 'TypingPanelRemembered') -like '*other program*' } 30
        Wait-Until 'Type buttons enabled' { Test-Enabled 'TypingType1' } 10
        Invoke-Type 1
        Wait-Typed 'password typed' { (Get-Typed) -eq 'third-secret|' } 20
        Save-WindowOf 'TypingPanelLogin' 'typing-remembered'
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10
        # Next shortcut invocation should match immediately without reopening picker.
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'remembered login opens directly' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing three' } 20
        Assert-True (-not (Test-Asking)) 'picker skipped'
        Assert-True (-not (Find 'TypingPanelRemembered')) 'remembered note not repeated'
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10

        Step 'canceling TypingPicker types nothing'
        Start-Target 'Nothing for this one'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'TypingPicker visible' { Test-Asking } 20
        Invoke-Pressed 'TypingCancel'
        Wait-Until 'TypingPicker closed' { -not (Test-Asking) } 10
        Start-Sleep -Seconds 1
        Assert-True (-not (Test-Listing)) 'TypingPanel not opened'
        Assert-Equal (Get-Typed) '|' 'Nothing typed'

        Step 'reprompting for master password before auto-typing protected login'
        Start-Target 'Guarded Window'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'master password prompt in picker' { Find 'TypingMasterPassword' } 20
        Assert-True ((Get-Said 'TypingAskedFor') -like '*Typing guarded*master password*') "prompt names login: $(Get-Said 'TypingAskedFor')"
        Assert-True (-not (Test-Listing)) 'panel hidden until password verified'
        Save-WindowOf 'TypingInto' 'typing-password'
        Set-Typed 'TypingMasterPassword' 'not the master password'
        Invoke-Pressed 'TypingSubmit'
        Wait-Until 'wrong password error' { (Get-Reported 'TypingWrong') -like '*Incorrect master password*' } 60
        Assert-True (-not (Test-Listing)) 'panel stays hidden after wrong password'
        Set-Typed 'TypingMasterPassword' $password
        Invoke-Pressed 'TypingSubmit'
        Wait-Until 'TypingPanel opened after reprompt' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing guarded' } 60
        Wait-Until 'Type buttons enabled' { Test-Enabled 'TypingType0' } 10
        Invoke-Type 0
        Wait-Typed 'guarded username typed' { (Get-Typed) -eq 'guard|' } 20
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10

        Step 'typing a login chosen in the app into the window that was in front before'
        Show-Vault
        Start-Target 'Nothing for this one either'
        Set-TargetFocus 'user'
        Send-CameBack
        Wait-Until 'app in front' { Test-InFront } 10
        Select-Listed 'Items' 'Typing two'
        Wait-Until 'Type into another app offered' { (Test-Shown 'CommandTypeIntoApp') -and (Test-Enabled 'CommandTypeIntoApp') } 10
        Save-Picture 'detail-type'
        Invoke-Pressed 'CommandTypeIntoApp'
        Wait-Until 'target window back in front' { Test-TargetInFront } 20
        Wait-Until 'TypingPanel opened for the chosen login' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing two' } 20
        Assert-True (-not (Test-Asking)) 'no picker for a login chosen in the app'
        Wait-Until 'Type buttons enabled' { Test-Enabled 'TypingType0' } 10
        Set-TargetFocus 'user' -Keep
        Invoke-Type 0
        Wait-Typed 'chosen username typed' { (Get-Typed) -eq 'two|' } 20
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10

        Step 'unlocking locked vault to resume pending Auto-type request'
        Show-Vault
        Invoke-Pressed 'LockButton'
        Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
        Start-Target 'NW Typing Test'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'app brought forward to unlock screen' { Test-InFront } 20
        Wait-Until 'Auto-type waiting banner' { (Get-Reported 'WaitingBar') -like '*type a login*NW Typing Test*' } 10
        Save-Picture 'typing-waiting'
        Assert-True (-not (Test-Listing)) 'panel hidden while locked'
        Set-Typed 'Password' $password
        Invoke-Pressed 'Submit'
        Wait-Until 'TypingPanel opened after unlock' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing one' } 60
        Wait-Until 'target window restored to foreground' { Test-TargetInFront } 10
        Wait-Until 'Type buttons enabled' { Test-Enabled 'TypingType0' } 10
        Invoke-Type 0
        Wait-Typed 'username typed' { (Get-Typed) -eq 'one|' } 20
        # Locking the vault must dismiss the open TypingPanel.
        Invoke-Pressed 'LockButton'
        Wait-Until 'TypingPanel closed on lock' { -not (Test-Listing) } 20
        Set-Typed 'Password' $password
        Invoke-Pressed 'Submit'
        Wait-Until 'unlocked vault' { Find 'Items' } 60

        Step 'offering floating CodePanel when browser fills login without a TOTP field'
        $nw = Join-Path (Split-Path $script:AppPath) 'bin\nw.exe'
        & $nw settings set browser true | Out-Null
        Assert-Equal $LASTEXITCODE 0 'nw settings set browser true exit code'
        $page = 'https://nw-code.example/login'
        $found = Get-AskedAsBrowser @{ ask = 'logins'; page = $page; search = 'Typing one' }
        Assert-Equal $found.state 'unlocked' 'Vault state reported to browser'
        $login = @($found.logins | Where-Object { $_.name -eq 'Typing one' })[0].id
        Assert-True ([bool]$login) 'found Typing one login'
        Assert-True (-not (Test-Offering)) 'CodePanel hidden before fill'
        Start-Target 'A browser - Sign in'
        Set-TargetFocus 'user'
        # Report the target window's field coordinates in CSS DIPs, matching browser native messaging.
        $enlarged = [NwKeys]::GetDpiForWindow([IntPtr]$script:Target.MainWindowHandle) / 96
        $placed = {
            param([string]$Control)
            $at = (Find-InTarget $Control).Current.BoundingRectangle
            @{ x = [int]($at.Left / $enlarged); y = [int]($at.Top / $enlarged); width = [int]($at.Width / $enlarged); height = [int]($at.Height / $enlarged) }
        }
        $fill = @{
            ask = 'fill'; id = $login; page = $page; elsewhere = $true
            fields = @(
                @{ field = 0; kind = 'text'; shown = $true; editable = $true; screen = (& $placed 'user') },
                @{ field = 1; kind = 'password'; shown = $true; editable = $true; screen = (& $placed 'pass') }
            )
        }
        $filled = Get-AskedAsBrowser $fill
        Assert-Equal @($filled.fills).Count 2 'Browser received 2 field fills'
        Wait-Until 'CodePanel visible' { Test-Offering } 20
        Assert-Equal (Get-Said 'CodePanelLogin') 'Typing one' 'CodePanel login title'
        $shown = Get-Said 'CodePanelCode'
        Assert-True ($shown -match '^\d{3} \d{3}$') "CodePanel shows grouped TOTP code: $shown"
        Assert-Equal (@((Get-Said 'CodePanelCopyKey'), (Get-Said 'CodePanelTypeKey')) -join ', ') 'Ctrl+Alt+C, Ctrl+Alt+V' 'CodePanel hotkey hints'
        # Verify CodePanel is positioned directly to the right of the fields without overlapping.
        $upper = (Find-InTarget 'user').Current.BoundingRectangle
        $lower = (Find-InTarget 'pass').Current.BoundingRectangle
        $panel = Get-PanelArea 'CodePanelCode'
        Write-Host "  fields: $([int]$upper.Left),$([int]$upper.Top) to $([int]$lower.Right),$([int]$lower.Bottom); CodePanel: $([int]$panel.Left),$([int]$panel.Top)"
        Assert-True ($panel.Left -ge $lower.Right -and $panel.Left -le $lower.Right + 60 * $enlarged) 'CodePanel sits to the right of fields'
        Assert-True ([Math]::Abs($panel.Top - $upper.Top) -le 40 * $enlarged) 'CodePanel aligns with top of fields'
        Start-Sleep -Milliseconds 600
        Assert-True (Test-TargetInFront) 'target window stayed in foreground'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'cursor stayed in target field'
        Save-WindowOf 'CodePanelCode' 'code-panel'
        Wait-Until 'Type button enabled' { Test-Enabled 'CodePanelType' } 10
        Invoke-Clicked (Need 'CodePanelType')
        Wait-Typed 'TOTP code typed from CodePanel' { (Get-Typed) -match '^\d{6}\|$' } 20
        Wait-Until 'CodePanel dismissed' { -not (Test-Offering) } 10
        Assert-True (Test-TargetInFront) 'target window stayed in foreground'

        Step 'typing, copying, skipping, and dismissing CodePanel'
        # Ctrl+Alt+V types the offered code.
        Set-TargetFocus 'user'
        [void](Get-AskedAsBrowser $fill)
        Wait-Until 'CodePanel visible' { Test-Offering } 20
        Send-Shortcut @(0x11, 0x12, 0x56)
        Wait-Typed 'TOTP code typed via Ctrl+Alt+V' { (Get-Typed) -match '^\d{6}\|$' } 20
        Wait-Until 'CodePanel dismissed' { -not (Test-Offering) } 10
        # Ctrl+Alt+C copies the code without typing.
        $copiedBefore = Get-Copied
        Set-TargetFocus 'user'
        [void](Get-AskedAsBrowser $fill)
        Wait-Until 'CodePanel visible' { Test-Offering } 20
        Send-Shortcut @(0x11, 0x12, 0x43)
        Wait-Until 'TOTP code copied' { (Get-Copied) -match '^\d{6}$' } 10
        Wait-Until 'CodePanel dismissed' { -not (Test-Offering) } 10
        Start-Sleep -Seconds 1
        Assert-Equal (Get-Typed) '|' 'Nothing typed when copying code'
        if ($copiedBefore) { Set-Copied $copiedBefore } else { Set-Copied ' ' }
        # When the page already has a one-time-code input, CodePanel must not appear.
        $withCode = $fill.Clone()
        $withCode.fields = @($fill.fields) + @(@{ field = 2; kind = 'text'; autocomplete = 'one-time-code'; shown = $true; editable = $true })
        $filled = Get-AskedAsBrowser $withCode
        Assert-Equal @($filled.fills).Count 3 'Browser received 3 fills including TOTP'
        Start-Sleep -Seconds 2
        Assert-True (-not (Test-Offering)) 'CodePanel skipped when page had TOTP input'
        # Close button dismisses CodePanel without typing.
        [void](Get-AskedAsBrowser $fill)
        Wait-Until 'CodePanel visible' { Test-Offering } 20
        Invoke-Clicked (Need 'CodePanelClose')
        Wait-Until 'CodePanel dismissed' { -not (Test-Offering) } 10
        Assert-Equal (Get-Typed) '|' 'Nothing typed on dismiss'

        Step 'offering SavePanel for a newly submitted browser login'
        $typedPage = 'https://www.nw-typed.example/login'
        $typed = {
            param([string]$Username, [string]$Secret, [int]$Tab)
            @{
                ask = 'typed'; tab = $Tab; page = $typedPage
                fields = @(
                    @{ field = 0; kind = 'text'; shown = $true; editable = $true; value = $Username; screen = (& $placed 'user') },
                    @{ field = 1; kind = 'password'; shown = $true; editable = $true; value = $Secret; screen = (& $placed 'pass') }
                )
            }
        }
        $landed = { param([int]$Tab, [bool]$Asks) @{ ask = 'landed'; tab = $Tab; asks = $Asks } }
        Assert-True (-not (Test-Saving)) 'SavePanel initially hidden'
        Set-TargetFocus 'user'
        $told = Get-AskedAsBrowser (& $typed 'someone@nw-typed.example' 'typed-first-1' 7)
        Assert-Equal $told.waits $true 'Core waits for landing page result'
        Start-Sleep -Seconds 2
        Assert-True (-not (Test-Saving)) 'SavePanel waits until landing page reported'
        # Failed login (landing page still has password input) must not show SavePanel.
        [void](Get-AskedAsBrowser (& $landed 7 $true))
        Start-Sleep -Seconds 2
        Assert-True (-not (Test-Saving)) 'SavePanel not shown for failed login'
        # Successful login (landing page has no password input) shows SavePanel.
        $told = Get-AskedAsBrowser (& $typed 'someone@nw-typed.example' 'typed-first-1' 7)
        Assert-Equal $told.waits $true 'Core waits again'
        [void](Get-AskedAsBrowser (& $landed 7 $false))
        Wait-Until 'SavePanel visible' { Test-Saving } 20
        Assert-Equal (Get-Said 'SavePanelTitle') 'Save this login?' 'SavePanel title'
        Assert-Equal (Get-Said 'SavePanelSite') 'nw-typed.example' 'SavePanel site'
        Assert-Equal (Get-Said 'SavePanelUsername') 'someone@nw-typed.example' 'SavePanel username'
        Assert-Equal (Get-Said 'SavePanelSave') 'Save' 'Save button label'
        Assert-True (-not (Find 'SavePanelWhat') -or -not (Test-Shown 'SavePanelWhat')) 'update summary hidden for new login'
        $upper = (Find-InTarget 'user').Current.BoundingRectangle
        $lower = (Find-InTarget 'pass').Current.BoundingRectangle
        $panel = Get-PanelArea 'SavePanelSite'
        $button = (Need 'SavePanelSave').Current.BoundingRectangle
        Write-Host "  fields: $([int]$upper.Left),$([int]$upper.Top) to $([int]$lower.Right),$([int]$lower.Bottom); SavePanel: $([int]$panel.Left),$([int]$panel.Top) ($([int]$panel.Width)x$([int]$panel.Height)); button height $([int]$button.Height), bottom offset $([int]($button.Bottom - $panel.Top))"
        Assert-True ($panel.Left -ge $lower.Right -and $panel.Left -le $lower.Right + 60 * $enlarged) 'SavePanel sits to the right of fields'
        Assert-True ([Math]::Abs($panel.Top - $upper.Top) -le 40 * $enlarged) 'SavePanel aligns with top of fields'
        Assert-True ($button.Top -ge $panel.Top -and $button.Height -ge 28 * $enlarged -and $panel.Bottom - $button.Bottom -ge 10 * $enlarged) 'Save button fits cleanly inside panel'
        Assert-True ($panel.Bottom - $button.Bottom -le 24 * $enlarged) 'no excess whitespace below Save button'
        Start-Sleep -Milliseconds 600
        Assert-True (Test-TargetInFront) 'target window stayed in foreground'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'cursor stayed in target field'
        Save-WindowOf 'SavePanelSite' 'save-panel'
        Invoke-Clicked (Need 'SavePanelSave')
        Wait-Until 'SavePanel closed after save' { -not (Test-Saving) } 30
        Assert-True (Test-TargetInFront) 'target window stayed in foreground'
        Wait-Until 'new login appears in vault' { (Get-Listed 'Items') -contains 'nw-typed.example' } 30
        Assert-Equal (& $nw get 'nw-typed.example') 'typed-first-1' 'Saved password'
        Assert-Equal (& $nw get 'nw-typed.example' --field username) 'someone@nw-typed.example' 'Saved username'
        Assert-Equal (& $nw get 'nw-typed.example' --field uri) 'https://www.nw-typed.example' 'Saved URI'

        Step 'skipping unchanged password and offering update for changed password'
        # Matching existing password: still replies waits=true (no vault oracle), then stays silent.
        $told = Get-AskedAsBrowser (& $typed 'someone@nw-typed.example' 'typed-first-1' 8)
        Assert-Equal $told.waits $true 'waits=true even for existing credentials'
        [void](Get-AskedAsBrowser (& $landed 8 $false))
        Start-Sleep -Seconds 2
        Assert-True (-not (Test-Saving)) 'no prompt when password is unchanged'
        # Changed password offers an update.
        $told = Get-AskedAsBrowser (& $typed 'someone@nw-typed.example' 'typed-second-2' 8)
        Assert-Equal $told.waits $true 'waits=true for updated password'
        [void](Get-AskedAsBrowser (& $landed 8 $false))
        Wait-Until 'SavePanel update visible' { Test-Saving } 20
        Assert-Equal (Get-Said 'SavePanelTitle') 'Update password?' 'Update title'
        Assert-True ((Get-Said 'SavePanelWhat') -like '*nw-typed.example* already has a different saved password.') "update summary: $(Get-Said 'SavePanelWhat')"
        Assert-Equal (Get-Said 'SavePanelSave') 'Update' 'Update button label'
        $panel = Get-PanelArea 'SavePanelSite'
        $button = (Need 'SavePanelSave').Current.BoundingRectangle
        Write-Host "  update SavePanel: $([int]$panel.Width)x$([int]$panel.Height); button height $([int]$button.Height), bottom offset $([int]($button.Bottom - $panel.Top))"
        Assert-True ($button.Top -ge $panel.Top -and $button.Height -ge 28 * $enlarged -and $panel.Bottom - $button.Bottom -ge 10 * $enlarged) 'Update button fits cleanly inside panel'
        Assert-True ($panel.Bottom - $button.Bottom -le 24 * $enlarged) 'no excess whitespace below Update button'
        Save-WindowOf 'SavePanelSite' 'save-panel-update'
        Invoke-Clicked (Need 'SavePanelClose')
        Wait-Until 'SavePanel dismissed' { -not (Test-Saving) } 10
        Start-Sleep -Seconds 1
        Assert-Equal (& $nw get 'nw-typed.example') 'typed-first-1' 'Password unchanged after dismiss'
        [void](Get-AskedAsBrowser (& $typed 'someone@nw-typed.example' 'typed-second-2' 8))
        [void](Get-AskedAsBrowser (& $landed 8 $false))
        Wait-Until 'SavePanel update visible again' { Test-Saving } 20
        Invoke-Clicked (Need 'SavePanelSave')
        Wait-Until 'SavePanel closed after update' { -not (Test-Saving) } 30
        Assert-Equal (& $nw get 'nw-typed.example') 'typed-second-2' 'Password updated in vault'
        # Verify CodePanel and SavePanel avoid overlapping when shown simultaneously.
        [void](Get-AskedAsBrowser $fill)
        Wait-Until 'CodePanel visible' { Test-Offering } 20
        [void](Get-AskedAsBrowser (& $typed 'another@nw-typed.example' 'typed-third-3' 9))
        [void](Get-AskedAsBrowser (& $landed 9 $false))
        Wait-Until 'SavePanel visible beside CodePanel' { Test-Saving } 20
        $code = Get-PanelArea 'CodePanelCode'
        $panel = Get-PanelArea 'SavePanelSite'
        Write-Host "  CodePanel: $([int]$code.Left),$([int]$code.Top) to $([int]$code.Right),$([int]$code.Bottom); SavePanel: $([int]$panel.Left),$([int]$panel.Top) to $([int]$panel.Right),$([int]$panel.Bottom)"
        Assert-True ($panel.Left -ge $code.Right -or $panel.Right -le $code.Left -or $panel.Top -ge $code.Bottom -or $panel.Bottom -le $code.Top) 'CodePanel and SavePanel do not overlap'
        Save-WindowOf 'SavePanelSite' 'save-panel-beside-code'
        Invoke-Clicked (Need 'SavePanelClose')
        Wait-Until 'SavePanel closed' { -not (Test-Saving) } 10
        Assert-True (Test-Offering) 'CodePanel stays open when SavePanel closes'
        Invoke-Clicked (Need 'CodePanelClose')
        Wait-Until 'CodePanel closed' { -not (Test-Offering) } 10

        Step 'requiring master password in SavePanel when updating a reprompt-protected login'
        'guarded-first-1' | & $nw add 'Typed guarded' --username 'guard@nw-typed.example' --password-stdin --ask-again --uri 'https://guarded.nw-typed.example/' | Out-Null
        Assert-Equal $LASTEXITCODE 0 'nw add guarded login exit code'
        $guarded = & $typed 'guard@nw-typed.example' 'guarded-second-2' 10
        $guarded.page = 'https://guarded.nw-typed.example/login'
        Set-TargetFocus 'user'
        $told = Get-AskedAsBrowser $guarded
        Assert-Equal $told.waits $true 'waits=true for guarded login'
        [void](Get-AskedAsBrowser (& $landed 10 $false))
        Wait-Until 'guarded SavePanel visible' { Test-Saving } 20
        Assert-Equal (Get-Said 'SavePanelTitle') 'Update password?' 'Update title'
        Assert-True ((Get-Said 'SavePanelWhat') -like '*Typed guarded* already has a different saved password and requires your master password to update.') "reprompt summary: $(Get-Said 'SavePanelWhat')"
        Assert-True (Test-Shown 'SavePanelPassword') 'master password input visible'
        Assert-True (-not (Test-Enabled 'SavePanelSave')) 'Update button disabled until password entered'
        Assert-True (-not (Find 'SavePanelWrong') -or -not (Test-Shown 'SavePanelWrong')) 'wrong-password hint initially hidden'
        $panel = Get-PanelArea 'SavePanelSite'
        $button = (Need 'SavePanelSave').Current.BoundingRectangle
        Write-Host "  reprompt SavePanel: $([int]$panel.Width)x$([int]$panel.Height); button height $([int]$button.Height), bottom offset $([int]($button.Bottom - $panel.Top))"
        Assert-True ($button.Top -ge $panel.Top -and $button.Height -ge 28 * $enlarged -and $panel.Bottom - $button.Bottom -ge 10 * $enlarged) 'Update button fits cleanly inside panel'
        Assert-True ($panel.Bottom - $button.Bottom -le 24 * $enlarged) 'no excess whitespace below Update button'
        Start-Sleep -Milliseconds 600
        Assert-True (Test-TargetInFront) 'target window stays in foreground until password box is clicked'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'cursor stays in target field'
        Save-WindowOf 'SavePanelSite' 'save-panel-password'
        # Clicking the password box allows SavePanel to activate and accept keystrokes.
        Invoke-Clicked (Need 'SavePanelPassword')
        Wait-Until 'SavePanelPassword focused' { (Need 'SavePanelPassword').Current.HasKeyboardFocus } 10
        foreach ($key in 0x57, 0x52, 0x4F, 0x4E, 0x47) { Send-Shortcut @($key); Start-Sleep -Milliseconds 40 }
        Wait-Until 'Update button enabled' { Test-Enabled 'SavePanelSave' } 10
        Assert-Equal (Get-Typed) '|' 'Keystrokes did not leak into target window'
        # Submitting wrong master password via Enter shows inline error and clears input.
        Send-Shortcut @(0x0D)
        Wait-Until 'wrong password error shown' { Test-Shown 'SavePanelWrong' } 30
        Assert-Equal (Get-Said 'SavePanelWrong') 'Incorrect master password.' 'Wrong master password message'
        Assert-True (-not (Test-Enabled 'SavePanelSave')) 'Update disabled after clearing wrong password'
        Assert-True (-not (Find 'SavePanelProblem') -or -not (Test-Shown 'SavePanelProblem')) 'no duplicate error banner'
        Assert-Equal (& $nw get 'Typed guarded') 'guarded-first-1' 'Vault password unchanged'
        $panel = Get-PanelArea 'SavePanelSite'
        $button = (Need 'SavePanelSave').Current.BoundingRectangle
        Assert-True ($button.Height -ge 28 * $enlarged -and $panel.Bottom - $button.Bottom -ge 10 * $enlarged) 'Update button still fits after error expands panel'
        Save-WindowOf 'SavePanelSite' 'save-panel-password-wrong'
        # Submitting correct master password updates the login and restores focus to target window.
        Set-Typed 'SavePanelPassword' $password
        Wait-Until 'Update button enabled' { Test-Enabled 'SavePanelSave' } 10
        Invoke-Clicked (Need 'SavePanelSave')
        Wait-Until 'SavePanel closed' { -not (Test-Saving) } 40
        Assert-Equal (& $nw get 'Typed guarded') 'guarded-second-2' 'Vault password updated'
        Wait-Until 'target window restored to foreground' { Test-TargetInFront } 10

        Step 'excluding a site with "Never for this site" and re-allowing it in Settings'
        $edited = & $typed 'edited@nw-edit.example' 'edited-first-1' 11
        $edited.page = 'https://www.nw-edit.example/login'
        $typeEdited = {
            [void](Get-AskedAsBrowser $edited)
            [void](Get-AskedAsBrowser (& $landed 11 $false))
        }
        Set-TargetFocus 'user'
        & $typeEdited
        Wait-Until 'SavePanel visible' { Test-Saving } 20
        Assert-True ((Get-Said 'SavePanelEdit') -like 'Edit*') "Edit button label: $(Get-Said 'SavePanelEdit')"
        Assert-Equal (Get-Said 'SavePanelNever') 'Never for this site' 'Never button label'
        $panel = Get-PanelArea 'SavePanelSite'
        $never = (Need 'SavePanelNever').Current.BoundingRectangle
        $edit = (Need 'SavePanelEdit').Current.BoundingRectangle
        $button = (Need 'SavePanelSave').Current.BoundingRectangle
        Write-Host "  SavePanel width $([int]$panel.Width); Never=$([int]($never.Left - $panel.Left))..$([int]($never.Right - $panel.Left)), Edit=$([int]($edit.Left - $panel.Left))..$([int]($edit.Right - $panel.Left)), Save=$([int]($button.Left - $panel.Left))..$([int]($button.Right - $panel.Left))"
        Assert-True ($never.Left -ge $panel.Left -and $never.Right -le $edit.Left -and $edit.Right -le $button.Left -and $button.Right -le $panel.Right) 'Never, Edit, and Save buttons fit side by side'
        Assert-True ($never.Width -gt 60 * $enlarged -and $edit.Width -gt 30 * $enlarged) 'button widths accommodate labels'
        Save-WindowOf 'SavePanelSite' 'save-panel-choices'
        Invoke-Clicked (Need 'SavePanelNever')
        Wait-Until 'SavePanel closed' { -not (Test-Saving) } 10
        Assert-True (Test-TargetInFront) 'target window stayed in foreground'
        & $typeEdited
        Start-Sleep -Seconds 2
        Assert-True (-not (Test-Saving)) 'excluded site no longer prompts'
        # Verify excluded site appears under Settings > Browsers and can be removed.
        Open-Settings 'Browsers'
        Wait-Until 'excluded site listed' { Find 'SettingNeverSite0' } 10
        Show-Control 'SettingNeverSite0'
        Assert-Equal (Get-Said 'SettingNeverSite0') 'nw-edit.example' 'Excluded site name'
        Save-Picture 'settings-never'
        Invoke-Pressed 'SettingNeverRemove0'
        Wait-Until 'excluded sites list cleared' { (Find 'SettingNeverNone') -and -not (Find 'SettingNeverSite0') } 10

        Step 'opening offered login in desktop editor via Edit button'
        Set-TargetFocus 'user'
        & $typeEdited
        Wait-Until 'SavePanel visible again' { Test-Saving } 20
        Invoke-Clicked (Need 'SavePanelEdit')
        Wait-Until 'New login editor opened' { (Get-Said 'EditorTitle') -eq 'New login' } 15
        Wait-Until 'app window brought to front' { Test-InFront } 10
        Assert-True (-not (Test-Saving)) 'SavePanel dismissed'
        Assert-Equal (Get-Said 'EditorName') 'nw-edit.example' 'Prefilled editor name'
        Assert-Equal (Get-Said 'Field0') 'edited@nw-edit.example' 'Prefilled username'
        Assert-Equal (Get-Said 'Field3') 'https://www.nw-edit.example' 'Prefilled URI'
        Assert-True (Test-Enabled 'Save') 'Save button enabled'
        Save-Picture 'save-in-editor'
        Set-Typed 'EditorName' 'Looked over first'
        Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
        Invoke-Pressed 'Save'
        Wait-Until 'edited login saved' { -not (Find 'Save') -and ((Get-Listed 'Items') -contains 'Looked over first') } 30
        Assert-Equal (& $nw get 'Looked over first') 'edited-first-1' 'Saved password'
        Assert-Equal (& $nw get 'Looked over first' --field username) 'edited@nw-edit.example' 'Saved username'
        & $nw settings set browser false | Out-Null
        Start-Target 'NW Typing Test'

        Step 'recording a custom Auto-type shortcut and navigating back with Alt+Left'
        Show-Setting
        Send-CameBack
        Wait-Until 'app in foreground' { Test-InFront } 10
        Show-Control 'SettingAutotypeShortcut'
        (Need 'SettingAutotypeShortcut').SetFocus()
        Invoke-Pressed 'SettingAutotypeShortcut'
        Wait-Until 'shortcut capture mode' { (Get-Said 'SettingAutotypeShortcut') -eq 'Press a new shortcut' } 10
        # Record Ctrl+Shift+K.
        Send-Shortcut @(0x11, 0x10, 0x4B)
        Wait-Until 'button shows Ctrl+Shift+K' { (Get-Said 'SettingAutotypeShortcut') -like '*Ctrl+Shift+K*' } 10
        Wait-Until 'shortcut persisted' { (Get-WrittenSettings).autotype_shortcut -eq 'ctrl+shift+k' } 10
        Assert-True (-not (Find 'SettingAutotypeTaken')) 'new shortcut registered cleanly'
        # Unmodified key must be ignored.
        (Need 'SettingAutotypeShortcut').SetFocus()
        Invoke-Pressed 'SettingAutotypeShortcut'
        Wait-Until 'shortcut capture mode' { (Get-Said 'SettingAutotypeShortcut') -eq 'Press a new shortcut' } 10
        Send-Shortcut @(0x51)
        Wait-Until 'previous shortcut restored' { (Get-Said 'SettingAutotypeShortcut') -like '*Ctrl+Shift+K*' } 10
        Assert-Equal (Get-WrittenSettings).autotype_shortcut 'ctrl+shift+k' 'Persisted shortcut unchanged'
        # Alt+Left navigates back to Settings home.
        Assert-True (Test-Shown 'PART_BackButton') 'back button visible'
        Send-Shortcut @(0x12, 0x25)
        Wait-Until 'Settings home restored' { Find 'SettingsHomeTitle' } 10
        Assert-True (-not (Find 'SettingsPageTitle')) 'subpage closed'
        Wait-Until 'back button hidden' { -not (Test-Shown 'PART_BackButton') } 10
        Set-TargetFocus 'user'
        Send-Shortcut
        Start-Sleep -Seconds 3
        Assert-True (-not (Test-Listing)) 'old Ctrl+Alt+B shortcut unregistered'
        Send-Shortcut @(0x11, 0x10, 0x4B)
        Wait-Until 'TypingPanel opens on Ctrl+Shift+K' { Test-Listing } 20
        Assert-Equal (Get-Said 'TypingFieldKey0') 'Ctrl+Shift+1' 'Field hotkey updated to Ctrl+Shift+1'
        Send-Shortcut @(0x11, 0x10, 0x31)
        Wait-Typed 'username typed via Ctrl+Shift+1' { (Get-Typed) -eq 'one|' } 20
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'TypingPanel closed' { -not (Test-Listing) } 10

        Step 'clearing item selection with Escape'
        Show-Vault
        Send-CameBack
        Wait-Until 'app in foreground' { Test-InFront } 10
        $held = @(Get-Listed 'Items')[0]
        function Select-Held {
            Select-Listed 'Items' $held
            Wait-Until 'item selected' { (Get-Said 'DetailName') -eq $held } 15
            (Get-Rows 'Items' | Where-Object { $_.Current.Name -eq $held } | Select-Object -First 1).SetFocus()
            Start-Sleep -Milliseconds 300
        }
        function Wait-LetGo([string]$After) {
            Wait-Until "selection cleared ($After)" { (Test-Shown 'NoSelection') -and -not (Test-Selected 'Items' $held) } 10
            Assert-True (-not (Test-Shown 'DetailName')) "detail hidden ($After)"
        }
        $escape = @(0x1B)
        Select-Held
        Send-Shortcut $escape
        Wait-LetGo 'with focus in item list'
        Send-Shortcut $escape
        Start-Sleep -Milliseconds 500
        Assert-True (Test-Shown 'NoSelection') 'Escape is a no-op with nothing selected'
        # Open menu consumes first Escape; second Escape clears selection.
        Select-Held
        Invoke-Pressed 'MoreButton'
        Wait-Until 'overflow menu open' { Find 'CommandAttach' } 10
        Send-Shortcut $escape
        Wait-Until 'overflow menu closed' { -not (Find 'CommandAttach') } 10
        Start-Sleep -Milliseconds 500
        Assert-Equal (Get-Said 'DetailName') $held 'Selection preserved after closing menu'
        Send-Shortcut $escape
        Wait-LetGo 'after closing menu'
        # Open editor consumes first Escape; second Escape clears selection.
        Select-Held
        Invoke-Pressed 'CommandEdit'
        Wait-Until 'editor open' { Find 'EditorName' } 10
        Send-Shortcut $escape
        Wait-Until 'editor closed' { -not (Find 'EditorName') -and (Test-Shown 'CommandEdit') } 10
        Start-Sleep -Milliseconds 500
        Assert-Equal (Get-Said 'DetailName') $held 'Selection preserved after closing editor'
        Send-Shortcut $escape
        Wait-LetGo 'after closing editor'
        # Escape while viewing Settings must not clear vault item selection.
        Select-Held
        Open-Settings
        Send-Shortcut $escape
        Start-Sleep -Milliseconds 700
        Show-Vault
        Assert-Equal (Get-Said 'DetailName') $held 'Selection preserved after Escape in Settings'
        Select-Held
        Send-Shortcut $escape
        Wait-LetGo 'at the end'

        Step 'focusing search with Ctrl+F from Settings'
        Open-Settings 'Security'
        Assert-True (-not (Test-Shown 'Search')) 'search hidden in Settings'
        Send-CameBack
        Wait-Until 'app in foreground' { Test-InFront } 10
        Send-Shortcut @(0x11, 0x46)
        Wait-Until 'vault list and search box restored' { (Test-Shown 'Items') -and (Test-Shown 'Search') } 10
        Assert-True (-not (Find 'SettingsPageTitle')) 'Settings closed'
        Wait-Until 'back button hidden' { -not (Test-Shown 'PART_BackButton') } 10
        Wait-Until 'search box focused' { (Find 'TextBox' (Need 'Search')).Current.HasKeyboardFocus } 10
        $sought = @(Get-Listed 'Items')[0]
        Send-Shortcut @(0x5A)
        Send-Shortcut @(0x5A)
        Send-Shortcut @(0x5A)
        Wait-Until 'search filtered to 0 items' { @(Get-Listed 'Items').Count -eq 0 } 10
        Set-Searched ''
        Wait-Until 'item list restored' { @(Get-Listed 'Items') -contains $sought } 10

        Step 'disabling Auto-type unregisters shortcut'
        Show-Setting
        Invoke-Pressed $setting
        Wait-Until 'Auto-type disabled' { -not (Test-Ticked $setting) } 10
        Wait-Until 'its shortcut is not turned on or off while it is off' { -not (Test-Enabled $shortcutSetting) } 10
        Assert-True (-not (Test-Enabled 'SettingAutotypeShortcut')) 'the shortcut is not changed while Auto-type is off'
        Set-TargetFocus 'user'
        Send-Shortcut @(0x11, 0x10, 0x4B)
        Start-Sleep -Seconds 3
        Assert-True (-not (Test-Asking) -and -not (Test-Listing)) 'no auto-type UI shown'
        Assert-Equal (Get-Typed) '|' 'Nothing typed while Auto-type is disabled'
        Stop-Target
    } $null
} finally {
    Stop-Target
    Stop-Notepad
    Remove-Item -LiteralPath $typedFile, $targetFile -Force -ErrorAction SilentlyContinue
}
Write-Host 'Auto-type, CodePanel, and SavePanel tests passed.'
