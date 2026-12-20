# Live UI integration tests against a real Vaultwarden test server: 2FA login, vault
# browsing, shortcut tooltips, item details, TOTP codes, clipboard clearing, search, master
# password reprompt, CRUD for all item types, attachments, folders, Sends, settings,
# password generator, SSH agent, session lock, tampered settings reset, logout, a login's
# passkey, and scanning an authenticator key from a QR code on the screen.
#
# Expects three accounts seeded by `nw-testkit` (normally prepared by `..\live-tests.ps1`):
# - 2FA + reprompt account: NW_TEST_SERVER, NW_TEST_EMAIL, NW_TEST_PASSWORD, NW_TEST_CODE
# - Account holding a passkey: NW_TEST_PASSKEY_EMAIL, NW_TEST_PASSKEY_PASSWORD
# - Plain account: NW_TEST_PLAIN_EMAIL, NW_TEST_PLAIN_PASSWORD
#
# Note: Clipboard tests overwrite the current clipboard contents, and selecting an area of the
# screen to scan moves the real mouse pointer and presses Escape.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_EMAIL', 'NW_TEST_PASSWORD', 'NW_TEST_CODE', 'NW_TEST_PASSKEY_EMAIL', 'NW_TEST_PASSKEY_PASSWORD', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}
$server = $env:NW_TEST_SERVER
$email = $env:NW_TEST_EMAIL
$password = $env:NW_TEST_PASSWORD
$code = $env:NW_TEST_CODE
# True if the core requires acknowledging an unencrypted non-loopback HTTP URL.
$isPlain = $server -like 'http://*' -and $server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)'

# AutomationId wildcard distinguishing sidebar NavigationViewItems from item list rows.
$aPlace = 'Place*'
# Construct non-ASCII characters via [char] so Windows PowerShell 5.1 parses them cleanly
# regardless of the system code page.
$concealed = [string][char]0x2022 * 8
$middleDot = [char]0x00B7
$openQuote = [char]0x201C
$enDash = [char]0x2013
$closeQuote = [char]0x201D
# Short clipboard auto-clear timeout (seconds) used in this test run.
$clearAfter = 10

# The QR code a website would show for an authenticator key, as rows of dark (#) and light (.)
# squares. It says `otpauth://totp/Example:octocat?secret=JBSWY3DPEHPK3PXP&issuer=Example`.
$scannedSecret = 'JBSWY3DPEHPK3PXP'
$codeSquares = @'
#######.###.#.#.#..##...##.#..#######
#.....#....#.##.####.#.###.#..#.....#
#.###.#..#....##.##..#....#.#.#.###.#
#.###.#.#.####....#....#.####.#.###.#
#.###.#.##.###..##....##....#.#.###.#
#.....#.#.##....##.#.....##.#.#.....#
#######.#.#.#.#.#.#.#.#.#.#.#.#######
........#.#.###.....###.#.#..........
#...#.###.#..#.##..##..#.#########..#
.#.###.#.#....#...##...##..#..###..#.
#.##.###.#..#..#...#.#.#....#.#.#.#..
....##.#.....#####.####.#...#.#..###.
###.#.#.#.####...#..###.#..#..##..###
#..#...#....####..#..#.#..##...##..#.
..##..##..#.#...##..#..#.####...####.
........##.####.####..#..#.##.#.#.#..
###...###...#.....##..##..#.#.....###
###..#.##...###.#..###.#####.####.##.
..#..##..##.###.###.#..#......#####..
.#.....#####..#..##..#.#..###.###.#.#
.#.#.#####.#####.#.#.###...####..###.
#.##...#####...###.....#######.##..#.
..#######.#..###..#.######.###....#.#
#.#..#....##.##.#..###.###.#..#.#.#.#
##..###.#.##..#.#...#.....#.#.##.####
#........##.###...##..###..#.#.##.#..
..#..##.....#.##.###..#...#......##..
.....#...#...#.###.###..#.####..#..##
####.###....#.#..##..##.#..##########
........#...#.......##.#...##...##.##
#######.#.###.#.##.....#..#.#.#.#.###
#.....#...##..#####.#.###...#...#.#..
#.###.#.##.#..#...##..##..#.#######.#
#.###.#....#..#.##.##..###.#####.....
#.###.#..#..##..###.###......###.#.#.
#.....#...####...##..#.#.........###.
#######.###...##.###.##.#...#.#.#.###
'@
# A separate program that shows the code in a window of its own, as a browser would, with
# each square four pixels wide.
$stamp = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$squaresFile = Join-Path ([IO.Path]::GetTempPath()) "nw-code-$stamp.txt"
$codeFile = Join-Path ([IO.Path]::GetTempPath()) "nw-code-$stamp.ps1"
[IO.File]::WriteAllText($squaresFile, $codeSquares)
[IO.File]::WriteAllText($codeFile, @'
param([string]$Squares, [int]$Left, [int]$Top)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type 'using System.Runtime.InteropServices; public static class Sharp { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); }'
[Sharp]::SetProcessDPIAware() | Out-Null
$rows = [IO.File]::ReadAllLines($Squares)
$scale = 4
$margin = 4 * $scale
$side = $rows.Count * $scale + 2 * $margin
$picture = New-Object Drawing.Bitmap $side, $side
$drawing = [Drawing.Graphics]::FromImage($picture)
$drawing.Clear([Drawing.Color]::White)
for ($y = 0; $y -lt $rows.Count; $y++) {
    for ($x = 0; $x -lt $rows[$y].Length; $x++) {
        if ($rows[$y][$x] -eq '#') { $drawing.FillRectangle([Drawing.Brushes]::Black, $margin + $x * $scale, $margin + $y * $scale, $scale, $scale) }
    }
}
$form = New-Object Windows.Forms.Form
$form.Text = 'Set up two-step login'
$form.StartPosition = 'Manual'
$form.Left = $Left; $form.Top = $Top
$form.ClientSize = New-Object Drawing.Size ($side + 48), ($side + 48)
$form.BackColor = [Drawing.Color]::White
$shown = New-Object Windows.Forms.PictureBox
$shown.Image = $picture
$shown.SizeMode = 'AutoSize'
$shown.Left = 24; $shown.Top = 24
$form.Controls.Add($shown)
[Windows.Forms.Application]::Run($form)
'@)
# The program showing the code. Its name must not be `$code`: PowerShell tells no capitals
# apart, and that is the two-step code this script logs in with.
$script:CodeWindow = $null
# Shows the code at ($Left, $Top) on the screen and waits for its window.
function Start-CodeShown([int]$Left, [int]$Top) {
    Stop-CodeShown
    $with = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$codeFile`" -Squares `"$squaresFile`" -Left $Left -Top $Top"
    $script:CodeWindow = Start-Process -FilePath 'powershell.exe' -ArgumentList $with -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while ($script:CodeWindow.MainWindowHandle -eq 0) {
        if ($script:CodeWindow.HasExited) { throw 'The window showing the QR code exited during startup.' }
        if ((Get-Date) -gt $deadline) { throw 'The window showing the QR code did not appear within 30 seconds.' }
        Start-Sleep -Milliseconds 200
        $script:CodeWindow.Refresh()
    }
}
function Stop-CodeShown {
    if ($script:CodeWindow -and -not $script:CodeWindow.HasExited) { Stop-Process -Id $script:CodeWindow.Id -Force -ErrorAction SilentlyContinue }
    $script:CodeWindow = $null
}
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NwSelecting {
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string kind, string title);
  [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr hwnd, int which, out int value, int size);
}
"@
# The window that dims the screen while an area of it is being selected, if there is one.
function Find-Selecting {
    $found = [NwSelecting]::FindWindow('NativeWardenScreenArea', $null)
    if ($found -ne [IntPtr]::Zero) { $found }
}
# Whether the app's main window is cloaked: off the screen, though not hidden.
function Test-OutOfSight {
    $cloaked = 0
    [NwSelecting]::DwmGetWindowAttribute([IntPtr]$script:App.MainWindowHandle, 14, [ref]$cloaked, 4) | Out-Null
    $cloaked -ne 0
}
# Presses and lets go of a key with real keyboard input, holding the keys $With (such as Ctrl) down.
function Send-Key([byte]$Key, [byte[]]$With = @()) {
    foreach ($held in $With) { [NwSelecting]::keybd_event($held, 0, 0, [UIntPtr]::Zero) }
    [NwSelecting]::keybd_event($Key, 0, 0, [UIntPtr]::Zero)
    [NwSelecting]::keybd_event($Key, 0, 2, [UIntPtr]::Zero)
    foreach ($held in $With) { [NwSelecting]::keybd_event($held, 0, 2, [UIntPtr]::Zero) }
}
# Saves a picture of the whole primary screen, as the user sees it, when NW_RENDER_DIR is set.
function Save-Screen([string]$Name) {
    if (-not $env:NW_RENDER_DIR) { return }
    Start-Sleep -Milliseconds 300
    New-Item -ItemType Directory -Force $env:NW_RENDER_DIR | Out-Null
    $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bitmap = New-Object Drawing.Bitmap $bounds.Width, $bounds.Height
    [Drawing.Graphics]::FromImage($bitmap).CopyFromScreen($bounds.Location, [Drawing.Point]::Empty, $bounds.Size)
    $bitmap.Save((Join-Path $env:NW_RENDER_DIR "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
}
# Drags the real mouse from one point of the screen to another, and moves the pointer away.
# With -Pictured, saves a picture of the screen before letting go.
function Invoke-Dragged([int]$FromX, [int]$FromY, [int]$ToX, [int]$ToY, [string]$Pictured = '') {
    [NwWindow]::SetCursorPos($FromX, $FromY) | Out-Null
    Start-Sleep -Milliseconds 150
    [NwWindow]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    foreach ($part in 1..8) {
        [NwWindow]::SetCursorPos([int]($FromX + ($ToX - $FromX) * $part / 8), [int]($FromY + ($ToY - $FromY) * $part / 8)) | Out-Null
        Start-Sleep -Milliseconds 40
    }
    if ($Pictured) { Save-Screen $Pictured }
    [NwWindow]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 200
    Move-PointerAway
}
# The six-digit code an authenticator key makes for the 30 seconds numbered $Slot (RFC 6238).
function Get-CodeAt([string]$Secret, [long]$Slot) {
    $letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    $bits = -join ($Secret.ToCharArray() | ForEach-Object { [Convert]::ToString($letters.IndexOf($_), 2).PadLeft(5, '0') })
    $key = [byte[]](0..([Math]::Floor($bits.Length / 8) - 1) | ForEach-Object { [Convert]::ToByte($bits.Substring($_ * 8, 8), 2) })
    $counter = [BitConverter]::GetBytes($Slot)
    [Array]::Reverse($counter)
    $signed = (New-Object Security.Cryptography.HMACSHA1 (, $key)).ComputeHash($counter)
    $at = $signed[19] -band 0x0F
    # Shifting a byte keeps only a byte, so each one is widened first.
    $four = $signed[$at..($at + 3)] | ForEach-Object { [int]$_ }
    $number = (($four[0] -band 0x7F) -shl 24) -bor ($four[1] -shl 16) -bor ($four[2] -shl 8) -bor $four[3]
    ($number % 1000000).ToString('000000')
}

Invoke-Test $Platform $Configuration {
    Step 'checking initial window size and entering credentials'
    Wait-Until 'login form' { Find 'Submit' }
    # Verify initial window opens at 980x720 DIPs (clamped to monitor working area).
    $first = Get-FirstSize
    $wide = [Math]::Round(980 * $first.Dots / 96)
    $high = [Math]::Round(720 * $first.Dots / 96)
    $screen = [System.Windows.Forms.Screen]::FromHandle($script:App.MainWindowHandle).WorkingArea
    Assert-Equal $first.Width ([int][Math]::Min($wide, $screen.Width)) 'Initial window width'
    Assert-Equal $first.Height ([int][Math]::Min($high, $screen.Height)) 'Initial window height'
    Set-Typed 'Server' $server
    Set-Typed 'Email' $email
    if ($isPlain) {
        Step 'blocking plain HTTP login until explicitly allowed'
        Wait-Until 'plain HTTP warning' { Test-Shown 'AllowUnencrypted' } 10
        Set-Typed 'Password' $password
        Invoke-Pressed 'Submit'
        Wait-Until 'unencrypted refusal error' { Get-Reported 'ProblemBar' } 20
        Assert-True (-not (Test-Shown 'Code')) 'two-step prompt not shown'
        Invoke-Pressed 'AllowUnencrypted'
    }

    Step 'rejecting wrong master password'
    Set-Typed 'Password' 'not the master password'
    Invoke-Pressed 'Submit'
    Wait-Until 'wrong credentials error' { (Get-Reported 'ProblemBar') -like 'Incorrect email address or master password.*' } 60
    Save-Picture 'login-refused'

    Step 'submitting credentials for two-step verification'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'two-step code input' { Test-Shown 'Code' } 60
    Assert-Equal (Get-Said 'Submit') 'Continue' 'Two-step submit button label'
    Assert-Equal (Get-Said 'Instructions') 'Enter the 6-digit code from your authenticator app.' 'Two-step instructions'
    Assert-True (Test-Shown 'Cancel') 'Cancel button is visible'
    Assert-True (-not (Test-Shown 'Email')) 'email input hidden on two-step screen'
    Assert-True (-not (Test-Shown 'Method')) 'method dropdown hidden when only one method exists'
    Assert-True (-not (Get-Reported 'ProblemBar')) 'no error shown when advancing to two-step'
    Save-Picture 'login-code'

    Step 'canceling two-step verification and retrying'
    Invoke-Pressed 'Cancel'
    Wait-Until 'credentials step restored' { Test-Shown 'Email' } 20
    Assert-Equal (Get-Said 'Email') $email 'Email preserved after canceling'
    if ($isPlain) {
        # Plain HTTP override must not persist across canceled logins.
        Assert-True (-not (Test-Ticked 'AllowUnencrypted')) 'plain HTTP override cleared on cancel'
        Invoke-Pressed 'AllowUnencrypted'
    }
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'two-step code input' { Test-Shown 'Code' } 60

    Step 'rejecting wrong two-step code then completing login'
    Set-Typed 'Code' '000000'
    Invoke-Pressed 'Submit'
    Wait-Until 'invalid code error' { (Get-Reported 'ProblemBar') -like 'Invalid verification code.*' } 60
    Set-Typed 'Code' $code
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    # Account email and server live in Settings > Account, not the title bar.
    Assert-True (-not (Find 'AccountName')) 'account email is not shown in title bar'
    Open-Settings 'Account'
    Wait-Until 'Account settings' { Find 'AccountName' } 10
    Assert-Equal (Get-Said 'AccountName') $email 'Account email'
    Assert-Equal (Get-Said 'AccountServer') $server 'Account server URL'
    Assert-True (Test-Enabled 'AccountLogOut') 'Log Out button enabled'
    # Search box hides outside the vault list; Lock button stays accessible.
    Assert-True (-not (Test-Shown 'Search')) 'search box hidden on Settings view'
    Assert-True (Test-Shown 'LockButton') 'Lock button remains visible on Settings view'
    Save-Picture 'settings-account'
    Select-Control 'GeneratorItem'
    Wait-Until 'Password Generator page' { Find 'GeneratorTitle' } 10
    Assert-True (-not (Test-Shown 'Search')) 'search box hidden on Password Generator view'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'vault view restored' { Test-Shown 'Items' } 10
    Wait-Until 'search box restored' { Test-Shown 'Search' } 10

    Step 'verifying vault list and title bar alignment'
    Wait-Until 'initial 4 items' { (Get-Listed 'Items').Count -eq 4 } 30
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Example, GitHub, Sealed, Wifi' 'Sorted vault items'
    Assert-True (Test-Selected 'Places' 'All items' $aPlace) 'All items selected in sidebar'
    Assert-True (Test-Shown 'NoSelection') 'empty detail placeholder shown initially'
    # Verify the title-bar search box aligns with the item list column and title-bar buttons.
    $box = (Need 'Search').Current.BoundingRectangle
    $list = (Need 'Items').Current.BoundingRectangle
    Assert-True ([Math]::Abs($box.Left - ($list.Left + 12)) -le 3) "search left aligns with list inset: $($box.Left) vs $($list.Left)"
    Assert-True ([Math]::Abs($box.Right - ($list.Right - 12)) -le 3) "search right aligns with list inset: $($box.Right) vs $($list.Right)"
    Assert-True ([Math]::Abs($list.Width - 320) -le 2) "item list width is 320px: $($list.Width)"
    Assert-True (Test-Enabled 'LockButton') 'Lock button enabled in title bar'
    $sync = (Need 'SyncButton').Current.BoundingRectangle
    $lock = (Need 'LockButton').Current.BoundingRectangle
    $least = (Need 'Minimize').Current.BoundingRectangle
    $line = $box.Top + $box.Bottom
    Assert-True ([Math]::Abs(($lock.Top + $lock.Bottom) - $line) -le 2) "Lock button vertically centered with search: $($lock.Top)-$($lock.Bottom)"
    Assert-True ([Math]::Abs(($sync.Top + $sync.Bottom) - $line) -le 2) "Sync button vertically centered with search: $($sync.Top)-$($sync.Bottom)"
    Assert-True ([Math]::Abs(($least.Top + $least.Bottom) - $line) -le 2) "Minimize button vertically centered with search: $($least.Top)-$($least.Bottom)"
    Assert-True ($sync.Right -le $lock.Left -and $lock.Right -le $least.Left) 'Title bar order: Sync, Lock, caption buttons'
    Assert-True (($least.Left - $lock.Right) -le 24) "no excessive gap before caption buttons: $($least.Left - $lock.Right)"
    Invoke-Pressed 'SyncButton'
    Wait-Until 'sync completed' { (Get-Said 'Status') -like 'Synced*' } 30
    Save-Picture 'vault'

    Step 'showing button shortcuts but no tooltip for window-wide ones'
    # A button's tooltip shows its shortcut. Ctrl+F belongs to no control, so it opens no tooltip
    # where the pointer rests, nor when it moves keyboard focus into the search box.
    $button = (Need 'SyncButton').Current.BoundingRectangle
    Move-PointerAway -Seen
    Start-Sleep -Milliseconds 500
    Move-Mouse ([int]($button.Left + $button.Width / 2)) ([int]($button.Top + $button.Height / 2))
    Wait-Until 'F5 tooltip on the Sync button' { (Get-ToolTips) -contains 'F5' } 10
    $row = (Get-Rows 'Items')[1].Current.BoundingRectangle
    Move-PointerAway -Seen
    Start-Sleep -Milliseconds 500
    foreach ($nudge in 0..3) {
        Move-Mouse ([int]($row.Left + $row.Width / 2) + $nudge) ([int]($row.Top + $row.Height / 2))
        Start-Sleep -Milliseconds 50
    }
    Start-Sleep -Milliseconds 2000
    Assert-Equal (Get-ToolTips).Count 0 'Tooltips open while the pointer rests on a list row'
    $control = 0x11
    Send-Key 0x46 $control
    Wait-Until 'Ctrl+F focuses the search box' { (Find 'TextBox' (Need 'Search')).Current.HasKeyboardFocus } 10
    Start-Sleep -Milliseconds 2500
    $tips = Get-ToolTips
    Assert-True ($tips.Count -eq 0) "no tooltip after Ctrl+F, but saw: $($tips -join ', ')"
    Move-PointerAway -Seen

    Step 'configuring 10-second clipboard auto-clear'
    Open-Settings 'Security'
    Wait-Until 'Security settings' { Test-Shown 'Setting0' } 10
    Assert-True (-not (Test-Path (Join-Path $script:Profile 'settings.json'))) 'settings.json not created before first change'
    Select-Chosen 'Setting2' "$clearAfter seconds"
    Wait-Until 'settings.json updated' { (Get-WrittenSettings).clear_clipboard_secs -eq $clearAfter } 10
    Assert-True ((Get-WrittenSettings).signature -like 'v1.*') 'settings.json is signed'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'vault view restored' { Test-Shown 'Items' } 10

    Step 'filtering by sidebar places'
    Select-Listed 'Places' 'Secure notes' $aPlace
    Wait-Until 'Secure notes filtered' { ((Get-Listed 'Items') -join ', ') -eq 'Wifi' } 10
    Select-Listed 'Places' 'Work' $aPlace
    Wait-Until 'Work folder filtered' { ((Get-Listed 'Items') -join ', ') -eq 'GitHub' } 10
    Select-Listed 'Places' 'Trash' $aPlace
    Wait-Until 'empty Trash message' { Test-Shown 'NothingListed' } 10
    Assert-Equal (Get-Said 'NothingListed') 'Trash is empty' 'Empty Trash placeholder'
    Assert-Equal (Get-Listed 'Items').Count 0 'Trash item count'
    Save-Picture 'vault-empty'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'all 4 items restored' { (Get-Listed 'Items').Count -eq 4 } 10
    Assert-True (-not (Test-Shown 'NothingListed')) 'empty placeholder hidden when items exist'

    Step 'inspecting selected item details'
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'GitHub detail loaded' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Assert-Equal (Get-Said 'DetailPlace') "Login $middleDot Work" 'Item type and folder'
    Assert-Equal (Get-Said 'Field0.Label') 'Username' 'Field 0 label'
    Assert-Equal (Get-Said 'Field0.Value') 'octocat' 'Username value'
    Assert-Equal (Get-Said 'Field1.Label') 'Password' 'Field 1 label'
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'Password concealed initially'
    Assert-Equal (Get-Said 'Field3.Value') 'https://github.com/login' 'Website URI'
    Assert-True (Find 'Field3.Open') 'URI field has Open button'
    Assert-True (-not (Find 'Field0.Open')) 'username field has no Open button'
    Assert-Equal (Get-Said 'Field4.Label') 'API key' 'Custom field label'
    Assert-Equal (Get-Said 'Field4.Value') $concealed 'Concealed custom field'
    Assert-Equal (Get-Said 'Field5.Value') 'A sample login.' 'Notes value'

    Step 'verifying website favicon loads'
    Wait-Until 'detail website icon' { Find 'DetailIcon' } 120
    Assert-True (Find 'RowIcon') 'list row shows website icon'
    Save-Picture 'vault-item'

    Step 'verifying live TOTP code and countdown'
    Assert-Equal (Get-Said 'Field2.Label') 'Verification code' 'TOTP field label'
    Assert-True ((Get-Said 'Field2.Value') -match '^\d{3} \d{3}$') 'TOTP code formatted in two groups'
    Assert-True (Test-Shown 'Field2.Ring') 'TOTP countdown ring visible'
    Assert-True (-not (Test-Shown 'Field2.Reveal')) 'TOTP Reveal button hidden when shown'
    $left = Get-Said 'Field2.Time'
    Assert-True ($left -match '^\d+ s$') 'TOTP remaining seconds displayed'
    Wait-Until 'TOTP countdown ticks' { (Get-Said 'Field2.Time') -ne $left } 10

    Step 'revealing and hiding password'
    Assert-Equal (Find 'Field1.Reveal').Current.Name 'Show' 'Reveal button accessible name'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'password revealed' { (Get-Said 'Field1.Value') -eq 'correct horse battery staple' } 10
    Assert-Equal (Find 'Field1.Reveal').Current.Name 'Hide' 'Hide button accessible name'
    Assert-Equal (Get-Said 'Field4.Value') $concealed 'Other concealed field stays hidden'
    Save-Picture 'vault-revealed'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'password concealed again' { (Get-Said 'Field1.Value') -eq $concealed } 10

    Step 'copying plain fields and ungrouped TOTP code'
    Assert-Equal (Find 'Field0.Copy').Current.Name 'Copy' 'Copy button accessible name'
    Invoke-Pressed 'Field0.Copy'
    Wait-Until 'Copy button feedback' { (Find 'Field0.Copy').Current.Name -eq 'Copied' } 5
    Wait-Until 'username on clipboard' { (Get-Copied) -eq 'octocat' } 10
    Wait-Until 'Copy button resets' { (Find 'Field0.Copy').Current.Name -eq 'Copy' } 10
    Invoke-Pressed 'Field2.Copy'
    Wait-Until 'ungrouped TOTP code on clipboard' { (Get-Copied) -match '^\d{6}$' } 10
    Assert-True (Find 'Field5.Copy') 'notes field has Copy button'

    Step 'verifying secret clipboard auto-clear behavior'
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'password on clipboard' { (Get-Copied) -eq 'correct horse battery staple' } 10
    Wait-Until 'clipboard cleared after timeout' { -not (Get-Copied) } ($clearAfter + 10)
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'password on clipboard' { (Get-Copied) -eq 'correct horse battery staple' } 10
    Set-Copied 'copied by somebody else since'
    Start-Sleep -Seconds ($clearAfter + 3)
    Assert-Equal (Get-Copied) 'copied by somebody else since' 'Third-party clipboard content is not overwritten'
    Invoke-Pressed 'Field0.Copy'
    Wait-Until 'username on clipboard' { (Get-Copied) -eq 'octocat' } 10
    Start-Sleep -Seconds ($clearAfter + 3)
    Assert-Equal (Get-Copied) 'octocat' 'Non-secret value stays on clipboard'

    Step 'searching items'
    Set-Searched 'wifi'
    Wait-Until 'search results for wifi' { ((Get-Listed 'Items') -join ', ') -eq 'Wifi' } 10
    Set-Searched 'nothing like this'
    Wait-Until 'no-results placeholder' { Test-Shown 'NothingListed' } 10
    Assert-Equal (Get-Said 'NothingListed') "No results for $($openQuote)nothing like this$closeQuote" 'No-results message'
    Assert-Equal (Get-Listed 'Items').Count 0 'Unmatched search count'
    Save-Picture 'vault-nothing-found'
    Set-Searched ''
    Wait-Until 'all 4 items restored' { (Get-Listed 'Items').Count -eq 4 } 10

    Step 'canceling master password reprompt'
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'Sealed detail loaded' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Assert-Equal (Get-Said 'Field0.Value') 'keeper' 'Non-concealed field visible without reprompt'
    Assert-True (-not (Find 'AskPassword')) 'viewing item does not prompt'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'reprompt dialog' { Find 'AskPassword' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Continue' 'Reprompt primary button label'
    Save-Picture 'ask-password'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'reprompt dialog closed' { -not (Find 'AskPassword') } 10
    Start-Sleep -Seconds 1
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'Password remains hidden after cancel'

    Step 'retrying reprompt after wrong password'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'reprompt dialog' { Find 'AskPassword' } 10
    Assert-True (-not (Find 'AskPasswordWrong')) 'fresh reprompt shows no error'
    Set-Typed 'AskPassword' 'not the master password'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'wrong password error in reprompt' { Find 'AskPasswordWrong' } 60
    Assert-Equal (Get-Reported 'AskPasswordWrong') 'Incorrect master password.' 'Wrong reprompt error message'
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'Password remains hidden'
    Save-Picture 'ask-password-wrong'
    Set-Typed 'AskPassword' $password
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'password revealed after reprompt' { (Get-Said 'Field1.Value') -eq 'under seal' } 60
    Assert-True (-not (Find 'AskPassword')) 'reprompt dialog closed'

    Step 'reusing reprompt approval while item stays selected'
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'password copied without re-prompting' { (Get-Copied) -eq 'under seal' } 10
    Assert-True (-not (Find 'AskPassword')) 'no second reprompt while item stays open'

    Step 're-requiring reprompt after switching away and back'
    Select-Listed 'Items' 'Wifi'
    Wait-Until 'Wifi detail loaded' { (Get-Said 'DetailName') -eq 'Wifi' } 15
    Assert-Equal (Get-Said 'DetailPlace') 'Secure note' 'Wifi item type'
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'Sealed detail reloaded' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'Password hidden again'
    Set-Copied 'not the password'
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'reprompt dialog' { Find 'AskPassword' } 10
    Invoke-Pressed 'CloseButton'
    Wait-Until 'reprompt dialog closed' { -not (Find 'AskPassword') } 10
    Start-Sleep -Seconds 1
    Assert-Equal (Get-Copied) 'not the password' 'Clipboard unchanged after canceling reprompt'

    Step 'checking status line'
    Assert-True ((Get-Said 'Status') -like 'Synced *') 'status line shows last sync time'
    Assert-True (-not (Get-Reported 'ProblemBar')) 'no vault error banner'

    Step 'toggling favorite status'
    Select-Listed 'Items' 'Example'
    Wait-Until 'Example detail loaded' { (Get-Said 'DetailName') -eq 'Example' } 15
    Assert-True (-not (Test-Ticked 'CommandFavorite')) 'not favorited initially'
    Assert-True (-not (Test-Shown 'CommandRestore')) 'Restore hidden outside Trash'
    Assert-True (Test-Shown 'DetailDates') 'created/updated dates shown'
    Invoke-Pressed 'CommandFavorite'
    Wait-Until 'favorite toggled on' { Test-Ticked 'CommandFavorite' } 30
    Select-Listed 'Places' 'Favorites' $aPlace
    Wait-Until 'Favorites shows Example' { ((Get-Listed 'Items') -join ', ') -eq 'Example' } 10
    Save-Picture 'vault-favorite'
    Invoke-Pressed 'CommandFavorite'
    Wait-Until 'Favorites empty' { (Get-Said 'NothingListed') -eq 'No favorites' -and (Test-Shown 'NothingListed') } 30
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'all 4 items restored' { (Get-Listed 'Items').Count -eq 4 } 10

    Step 'uploading, downloading, and removing an attachment'
    $attached = Join-Path ([IO.Path]::GetTempPath()) ('nw-attached-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    $copy = Join-Path ([IO.Path]::GetTempPath()) ('nw-copy-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($attached, 'what the file says')
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'GitHub detail loaded' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Assert-True (-not (Find 'Attachment0.Name')) 'no attachments initially'
    Invoke-More 'CommandAttach'
    Set-FileChosen $attached
    Wait-Until 'attachment uploaded' { (Get-Said 'Attachment0.Name') -eq (Split-Path $attached -Leaf) } 60
    Show-Control 'Attachment0.Size'
    Assert-True (Test-Shown 'Attachment0.Size') 'attachment size visible'
    Save-Picture 'vault-attachment'
    Invoke-Pressed 'Attachment0.Save'
    Set-FileChosen $copy
    Wait-Until 'attachment saved with matching contents' { (Test-Path $copy) -and ((Get-Content $copy -Raw) -eq 'what the file says') } 60
    Invoke-Pressed 'Attachment0.Remove'
    Wait-Until 'remove attachment confirmation' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Remove' 'Remove button label'
    Assert-True ((Get-Said 'ConfirmBody') -like ('*' + (Split-Path $attached -Leaf) + '*')) 'confirmation names the file'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'confirmation closed' { -not (Find 'PrimaryButton') } 10
    Assert-True (Find 'Attachment0.Name') 'attachment preserved on cancel'
    Invoke-Pressed 'Attachment0.Remove'
    Wait-Until 'remove attachment confirmation' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'attachment removed' { -not (Find 'Attachment0.Name') } 60
    Remove-Item -LiteralPath $attached, $copy -Force -ErrorAction SilentlyContinue

    Step 'viewing and copying password history'
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'Sealed detail loaded' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Assert-True ((Get-Said 'Past0.Label') -like 'Until *') 'past password shows timestamp'
    Assert-Equal (Get-Said 'Past0.Value') $concealed 'Past password concealed initially'
    Invoke-Pressed 'Past0.Reveal'
    Wait-Until 'reprompt dialog' { Find 'AskPassword' } 10
    Set-Typed 'AskPassword' $password
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'past password revealed' { (Get-Said 'Past0.Value') -eq 'under wraps' } 60
    Assert-Equal (Find 'Past0.Reveal').Current.Name 'Hide' 'Hide button accessible name'
    Save-Picture 'vault-history'
    Invoke-Pressed 'Past0.Copy'
    Wait-Until 'past password copied' { (Get-Copied) -eq 'under wraps' } 10
    Invoke-Pressed 'Past0.Reveal'
    Wait-Until 'past password hidden again' { (Get-Said 'Past0.Value') -eq $concealed } 10

    Step 'trashing and restoring an item'
    Select-Listed 'Items' 'Example'
    Wait-Until 'Example detail loaded' { (Get-Said 'DetailName') -eq 'Example' } 15
    Invoke-Pressed 'CommandTrash'
    Wait-Until 'Example removed from All items' { ((Get-Listed 'Items') -join ', ') -eq 'GitHub, Sealed, Wifi' } 30
    Assert-True (-not (Find 'PrimaryButton')) 'moving to Trash requires no confirmation'
    Select-Listed 'Places' 'Trash' $aPlace
    Wait-Until 'Example listed in Trash' { ((Get-Listed 'Items') -join ', ') -eq 'Example' } 10
    Select-Listed 'Items' 'Example'
    Wait-Until 'Example detail loaded in Trash' { (Get-Said 'DetailName') -eq 'Example' } 15
    Assert-Equal (Get-Said 'DetailPlace') "Login $middleDot In trash" 'Trashed item metadata'
    Assert-True (Test-Shown 'CommandRestore') 'Restore shown in Trash'
    Assert-True (Test-Shown 'CommandDelete') 'Delete shown in Trash'
    Assert-True (-not (Test-Shown 'CommandTrash')) 'Move to trash hidden in Trash'
    Assert-True (-not (Test-Shown 'CommandFavorite')) 'Favorite hidden in Trash'
    Save-Picture 'vault-trash'
    Invoke-Pressed 'CommandRestore'
    Wait-Until 'Trash empty after restore' { (Get-Listed 'Items').Count -eq 0 } 30
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'all 4 items restored' { (Get-Listed 'Items').Count -eq 4 } 10

    Step 'permanently deleting a trashed item with confirmation'
    Select-Listed 'Items' 'Example'
    Wait-Until 'Example detail loaded' { (Get-Said 'DetailName') -eq 'Example' } 15
    Invoke-Pressed 'CommandTrash'
    Wait-Until 'Example trashed' { (Get-Listed 'Items').Count -eq 3 } 30
    Select-Listed 'Places' 'Trash' $aPlace
    Wait-Until 'Example in Trash' { ((Get-Listed 'Items') -join ', ') -eq 'Example' } 10
    Select-Listed 'Items' 'Example'
    Wait-Until 'Example detail loaded' { (Get-Said 'DetailName') -eq 'Example' } 15
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'delete confirmation dialog' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Delete' 'Delete confirmation button label'
    Assert-True ((Get-Said 'ConfirmBody') -like '*Example*') 'confirmation names the item'
    Save-Picture 'delete'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'confirmation closed' { -not (Find 'PrimaryButton') } 10
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Example' 'Item remains in Trash on cancel'
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'delete confirmation dialog' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'Trash empty' { (Get-Listed 'Items').Count -eq 0 } 30
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'remaining 3 items' { ((Get-Listed 'Items') -join ', ') -eq 'GitHub, Sealed, Wifi' } 10

    Step 'reprompting before trashing a protected item'
    Select-Listed 'Items' 'Wifi'
    Wait-Until 'Wifi detail loaded' { (Get-Said 'DetailName') -eq 'Wifi' } 15
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'Sealed detail loaded' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Invoke-Pressed 'CommandTrash'
    Wait-Until 'reprompt dialog' { Find 'AskPassword' } 10
    Invoke-Pressed 'CloseButton'
    Wait-Until 'reprompt dialog closed' { -not (Find 'AskPassword') } 10
    Start-Sleep -Seconds 1
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'GitHub, Sealed, Wifi' 'Protected item not trashed after canceling reprompt'

    Step 'creating a new login'
    Assert-True (-not (Test-Shown 'Save')) 'editor initially closed'
    Invoke-Pressed 'NewButton'
    Wait-Until 'New item menu' { Find 'NewLogin' } 10
    foreach ($kind in 'NewSecureNote', 'NewCard', 'NewIdentity', 'NewSshKey') {
        Assert-True (Find $kind) "New menu includes $kind"
    }
    Invoke-Pressed 'NewLogin'
    Wait-Until 'New login editor' { (Get-Said 'EditorTitle') -eq 'New login' } 15
    Assert-True (-not (Test-Enabled 'Save')) 'Save disabled for empty draft'
    Assert-True (-not (Test-Shown 'CommandEdit')) 'item commands hidden while editing'
    Set-Typed 'Field0' 'me@example.com'
    Assert-True (-not (Test-Enabled 'Save')) 'Save still disabled without item name'
    Set-Typed 'EditorName' 'Bank'
    Wait-Until 'Save button enabled' { Test-Enabled 'Save' } 10
    Set-Typed 'Field1' 'first password'
    Set-Typed 'Field3' 'https://bank.example'

    Step 'adding and removing URI, custom hidden field, and boolean field'
    Assert-True (-not (Find 'Field4.Remove')) 'only one URI field initially'
    Invoke-Pressed 'AddWebsite'
    Wait-Until 'second URI field' { Find 'Field4.Remove' } 10
    Set-Typed 'Field4' 'https://login.bank.example'
    Select-Chosen 'Field4.Matching' 'Exact'
    Invoke-Pressed 'AddField'
    Wait-Until 'custom text field' { Find 'Field5.Name' } 10
    Set-Typed 'Field5.Name' 'PIN'
    Set-Typed 'Field5' '1234'
    Assert-True (-not (Find 'Field5.Reveal')) 'plain custom field has no reveal toggle'
    Invoke-Pressed 'Field5.Conceal'
    Wait-Until 'concealed custom field' { Find 'Field5.Reveal' } 10
    Invoke-Pressed 'AddCheckbox'
    Wait-Until 'custom checkbox field' { Find 'Field6.Name' } 10
    Set-Typed 'Field6.Name' 'Paperless'
    Invoke-Pressed 'Field6'
    Invoke-Pressed 'AddWebsite'
    Wait-Until 'third URI field' { Find 'Field5.Matching' } 10
    Invoke-Pressed 'Field5.Remove'
    Wait-Until 'third URI field removed' { -not (Find 'Field5.Matching') } 10
    Assert-Equal (Get-Said 'Field5.Name') 'PIN' 'Custom field index shifted back after removal'

    Step 'assigning folder/favorite and saving new login'
    Select-Chosen 'EditorFolder' 'Work'
    Invoke-Pressed 'EditorFavorite'
    Save-Picture 'editor-new'
    Invoke-Pressed 'Save'
    Wait-Until 'Bank detail loaded' { (Get-Said 'DetailName') -eq 'Bank' } 60
    Assert-True (-not (Test-Shown 'Save')) 'editor closed after save'
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Bank, GitHub, Sealed, Wifi' 'New item appears in sorted list'
    Assert-True (Test-Selected 'Items' 'Bank') 'new item is selected'
    Assert-Equal (Get-Said 'DetailPlace') "Login $middleDot Work" 'Item type and folder'
    Assert-True (Test-Ticked 'CommandFavorite') 'favorite flag saved'
    Assert-Equal (Get-Said 'Field0.Value') 'me@example.com' 'Saved username'
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'Saved password concealed'
    Assert-Equal (Get-Said 'Field2.Value') 'https://bank.example' 'First saved URI'
    Assert-Equal (Get-Said 'Field3.Value') 'https://login.bank.example' 'Second saved URI'
    Assert-Equal (Get-Said 'Field4.Label') 'PIN' 'Custom field label'
    Assert-Equal (Get-Said 'Field4.Value') $concealed 'Custom hidden field concealed'
    Assert-Equal (Get-Said 'Field5.Label') 'Paperless' 'Custom boolean label'
    Assert-Equal (Get-Said 'Field5.Value') 'Yes' 'Checked boolean value'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'saved password revealed' { (Get-Said 'Field1.Value') -eq 'first password' } 10

    Step 'generating a new password in editor and verifying password history'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit login editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Assert-Equal (Get-Said 'EditorName') 'Bank' 'Editor name'
    Assert-Equal (Get-Said 'Field0') 'me@example.com' 'Editor username'
    Assert-True (-not (Test-Enabled 'Save')) 'Save disabled before changes'
    Invoke-Pressed 'Field1.Generate'
    Wait-Until 'Save enabled after password generation' { Test-Enabled 'Save' } 10
    Save-Picture 'editor-edit'
    Invoke-Pressed 'Save'
    Wait-Until 'password history populated' { Find 'Past0.Value' } 60
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'generated password revealed' { (Get-Said 'Field1.Value') -ne $concealed } 10
    $made = Get-Said 'Field1.Value'
    Assert-True ($made.Length -ge 8 -and $made -ne 'first password') 'new password generated'
    Invoke-Pressed 'Past0.Reveal'
    Wait-Until 'previous password in history' { (Get-Said 'Past0.Value') -eq 'first password' } 10
    Assert-True (-not (Find 'Field2.Ring')) 'no TOTP ring on item without TOTP'

    Step 'adjusting generator options from editor SplitButton flyout'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit login editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    $choices = (Need 'Field1.Generate').GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern)
    $choices.Expand()
    Wait-Until 'generator options flyout' { (Find 'GeneratorSymbols') -and (Find 'GeneratorLength') } 10
    Assert-True (Test-Ticked 'GeneratorSymbols') 'Symbols checked by default'
    Assert-True (Test-Ticked 'GeneratorDigits') 'Digits checked by default'
    Save-Picture 'editor-generator'
    Invoke-Pressed 'GeneratorSymbols'
    Wait-Until 'symbols=false persisted' { (Get-WrittenSettings).generator.symbols -eq $false } 10
    $choices.Collapse()
    Wait-Until 'flyout closed' { -not (Find 'GeneratorSymbols') } 10
    Invoke-Pressed 'Field1.Generate'
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'second history entry created' { (Find 'Past1.Value') -and (Test-Shown 'CommandEdit') } 60
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'alphanumeric password revealed' { (Get-Said 'Field1.Value') -ne $concealed } 10
    Assert-True ((Get-Said 'Field1.Value') -match '^[A-Za-z0-9]+$') "generated password has no symbols: $(Get-Said 'Field1.Value')"
    # Restore symbols setting for subsequent tests.
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit login editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    $choices = (Need 'Field1.Generate').GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern)
    $choices.Expand()
    Wait-Until 'generator options flyout' { Find 'GeneratorSymbols' } 10
    Assert-True (-not (Test-Ticked 'GeneratorSymbols')) 'Symbols remains unchecked'
    Invoke-Pressed 'GeneratorSymbols'
    Wait-Until 'symbols=true restored' { (Get-WrittenSettings).generator.symbols -eq $true } 10
    $choices.Collapse()
    Wait-Until 'flyout closed' { -not (Find 'GeneratorSymbols') } 10
    Invoke-Pressed 'Cancel'
    Wait-Until 'detail view restored' { Test-Shown 'CommandEdit' } 10

    Step 'visiting Settings and Password Generator while editing and returning to draft'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit login editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Set-Typed 'EditorName' 'Bank (half done)'
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Assert-True (Test-Selected 'Places' 'All items' $aPlace) 'All items stays selected'
    Assert-True (-not (Test-Enabled 'Place0')) 'vault places disabled while editing'
    Select-Control 'SettingsItem'
    Wait-Until 'Settings home' { Test-Shown 'SettingsHomeTitle' } 10
    Assert-True (-not (Test-Shown 'EditorName')) 'Settings replaces editor view'
    Assert-True (Test-Enabled 'Place0') 'active place re-enabled to return to editor'
    Assert-True (-not (Test-Enabled 'Place1')) 'other places stay disabled while editor is open'
    Save-Picture 'settings-while-editing'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'editor restored' { Test-Shown 'EditorName' } 10
    Assert-Equal (Get-Said 'EditorName') 'Bank (half done)' 'Unsaved draft preserved after Settings'
    Assert-True (-not (Test-Enabled 'Place0')) 'places disabled again when back in editor'
    Select-Control 'GeneratorItem'
    Wait-Until 'Password Generator' { Test-Shown 'GeneratorExample' } 10
    Assert-True (Test-Enabled 'Place0') 'active place enabled to return from Generator'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'editor restored' { Test-Shown 'EditorName' } 10
    Assert-Equal (Get-Said 'EditorName') 'Bank (half done)' 'Unsaved draft preserved after Generator'
    Invoke-Pressed 'Cancel'
    Wait-Until 'discard confirmation' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'detail view restored' { Test-Shown 'CommandEdit' } 10
    Assert-Equal (Get-Said 'DetailName') 'Bank' 'Item unchanged after discarding'
    Assert-True (Test-Enabled 'Place1') 'places re-enabled after closing editor'

    Step 'confirming discard of unsaved edits'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit login editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Invoke-Pressed 'Cancel'
    Wait-Until 'detail view restored' { Test-Shown 'CommandEdit' } 10
    Assert-True (-not (Find 'PrimaryButton')) 'canceling clean editor needs no confirmation'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit login editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Set-Typed 'EditorName' 'Bank (renamed)'
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Cancel'
    Wait-Until 'discard confirmation' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Discard' 'Discard button label'
    Assert-Equal (Get-Said 'CloseButton') 'Keep editing' 'Keep editing button label'
    Save-Picture 'discard'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'confirmation closed' { -not (Find 'PrimaryButton') } 10
    Assert-Equal (Get-Said 'EditorName') 'Bank (renamed)' 'Draft intact after clicking Keep editing'
    Invoke-Pressed 'Cancel'
    Wait-Until 'discard confirmation' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'original item restored' { (Get-Said 'DetailName') -eq 'Bank' } 15

    Step 'enabling master password reprompt on an item'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit login editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Invoke-Pressed 'EditorReprompt'
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'detail view restored' { Test-Shown 'CommandEdit' } 60
    Select-Listed 'Items' 'Wifi'
    Wait-Until 'Wifi detail loaded' { (Get-Said 'DetailName') -eq 'Wifi' } 15
    Select-Listed 'Items' 'Bank'
    Wait-Until 'Bank detail loaded' { (Get-Said 'DetailName') -eq 'Bank' } 15
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'reprompt dialog' { Find 'AskPassword' } 10
    Set-Typed 'AskPassword' $password
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'editor opened after reprompt' { (Get-Said 'EditorTitle') -eq 'Edit login' } 60
    Invoke-Pressed 'Cancel'
    Wait-Until 'detail view restored' { Test-Shown 'CommandEdit' } 10

    Step 'creating a secure note of several lines'
    $edit = [Windows.Automation.ControlType]::Edit
    $choices = [Windows.Automation.ControlType]::ComboBox
    Invoke-Pressed 'NewButton'
    Wait-Until 'New item menu' { Find 'NewSecureNote' } 10
    Invoke-Pressed 'NewSecureNote'
    Wait-Until 'New secure note editor' { (Get-Said 'EditorTitle') -eq 'New secure note' } 15
    Set-Typed 'EditorName' 'Recipe'
    Set-TypedCalled 'Notes' "Flour`nwater`nsalt"
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'Recipe saved' { (Get-Said 'DetailName') -eq 'Recipe' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'Secure note' 'Secure note type'
    # The box ends its lines with carriage returns; the note is saved with line feeds.
    Assert-Equal (Get-Said 'Field0.Value') "Flour`nwater`nsalt" 'Secure note body'

    Step 'editing a secure note of several lines'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Edit secure note editor' { (Get-Said 'EditorTitle') -eq 'Edit secure note' } 15
    $notes = (Find-Called 'Notes' $edit).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
    Assert-Equal (($notes.Current.Value -split "`r`n|`r|`n") -join ' / ') 'Flour / water / salt' 'Every line of the note in the editor'
    Save-Picture 'editor-note'
    $notes.SetValue($notes.Current.Value + "`nyeast")
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'edited note saved' { Test-Shown 'CommandEdit' } 60
    Assert-Equal (Get-Said 'Field0.Value') "Flour`nwater`nsalt`nyeast" 'Secure note body after adding a line'

    Step 'creating a card, identity, and SSH key'
    Invoke-Pressed 'NewButton'
    Wait-Until 'New item menu' { Find 'NewCard' } 10
    Invoke-Pressed 'NewCard'
    Wait-Until 'New card editor' { (Get-Said 'EditorTitle') -eq 'New card' } 15
    Set-Typed 'EditorName' 'Visa'
    Set-TypedCalled 'Cardholder name' 'A Holder'
    Select-Chosen (Find-Called 'Brand' $choices) 'Visa'
    Select-Chosen (Find-Called 'Expiration month' $choices) ("03 $enDash " + (Get-Culture).DateTimeFormat.GetMonthName(3))
    Save-Picture 'editor-card'
    Invoke-Pressed 'Save'
    Wait-Until 'Visa card saved' { (Get-Said 'DetailName') -eq 'Visa' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'Card' 'Card type'
    Assert-Equal (Get-Said 'Field0.Value') 'A Holder' 'Cardholder name'
    Assert-Equal (Get-Said 'Field1.Value') 'Visa' 'Card brand'

    Invoke-Pressed 'NewButton'
    Wait-Until 'New item menu' { Find 'NewIdentity' } 10
    Invoke-Pressed 'NewIdentity'
    Wait-Until 'New identity editor' { (Get-Said 'EditorTitle') -eq 'New identity' } 15
    Set-Typed 'EditorName' 'Me'
    Set-TypedCalled 'First name' 'Ada'
    Set-TypedCalled 'City' 'London'
    Invoke-Pressed 'Save'
    Wait-Until 'Identity saved' { (Get-Said 'DetailName') -eq 'Me' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'Identity' 'Identity type'

    Invoke-Pressed 'NewButton'
    Wait-Until 'New item menu' { Find 'NewSshKey' } 10
    Invoke-Pressed 'NewSshKey'
    Wait-Until 'New SSH key editor' { (Get-Said 'EditorTitle') -eq 'New SSH key' } 15
    Set-Typed 'EditorName' 'Deploy key'
    Save-Picture 'editor-ssh-key'
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'SSH key saved' { (Get-Said 'DetailName') -eq 'Deploy key' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'SSH key' 'SSH key type'
    Assert-True ((Get-Said 'Field0.Value') -like 'ssh-ed25519 *') 'auto-generated SSH public key present'
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Bank, Deploy key, GitHub, Me, Recipe, Sealed, Visa, Wifi' 'All 8 items listed'

    Step 'creating, renaming, populating, and deleting a folder'
    Assert-True (-not (Test-Shown 'FolderButton')) 'folder menu hidden outside folder scope'
    Invoke-Pressed 'NewButton'
    Wait-Until 'New menu' { Find 'NewFolder' } 10
    Invoke-Pressed 'NewFolder'
    Wait-Until 'folder name dialog' { Find 'FolderName' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Create' 'Create folder button label'
    Set-Typed 'FolderName' 'Travel'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'Travel folder in sidebar' { (Get-Listed 'Places' $aPlace) -contains 'Travel' } 30
    Select-Listed 'Places' 'Travel' $aPlace
    Wait-Until 'empty folder message' { Test-Shown 'NothingListed' } 10
    Assert-True (Test-Shown 'FolderButton') 'folder menu shown inside folder scope'
    Invoke-Pressed 'FolderButton'
    Wait-Until 'folder menu' { Find 'FolderRename' } 10
    Invoke-Pressed 'FolderRename'
    Wait-Until 'rename folder dialog' { Find 'FolderName' } 10
    Assert-Equal (Get-Said 'FolderName') 'Travel' 'Current folder name prefilled'
    Assert-Equal (Get-Said 'PrimaryButton') 'Rename' 'Rename button label'
    Set-Typed 'FolderName' 'Trips'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'Trips folder in sidebar' { (Get-Listed 'Places' $aPlace) -contains 'Trips' } 30
    Assert-True (-not ((Get-Listed 'Places' $aPlace) -contains 'Travel')) 'old folder name removed'
    Wait-Until 'Trips folder stays selected' { Test-Selected 'Places' 'Trips' $aPlace } 10
    Invoke-Pressed 'NewButton'
    Wait-Until 'New menu' { Find 'NewSecureNote' } 10
    Invoke-Pressed 'NewSecureNote'
    Wait-Until 'New secure note editor' { (Get-Said 'EditorTitle') -eq 'New secure note' } 15
    Set-Typed 'EditorName' 'Packing list'
    Invoke-Pressed 'Save'
    Wait-Until 'Packing list saved' { (Get-Said 'DetailName') -eq 'Packing list' } 60
    Assert-Equal (Get-Said 'DetailPlace') "Secure note $middleDot Trips" 'Item created inside folder inherits folder'
    Save-Picture 'vault-folder'
    Invoke-Pressed 'FolderButton'
    Wait-Until 'folder menu' { Find 'FolderDelete' } 10
    Invoke-Pressed 'FolderDelete'
    Wait-Until 'delete folder confirmation' { Find 'ConfirmBody' } 10
    Assert-True ((Get-Said 'ConfirmBody') -like '*Trips*') 'confirmation names folder'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'Trips folder removed' { -not ((Get-Listed 'Places' $aPlace) -contains 'Trips') } 30
    Wait-Until 'selection returns to All items' { Test-Selected 'Places' 'All items' $aPlace } 10
    Wait-Until 'item preserved after folder deletion' { (Get-Listed 'Items') -contains 'Packing list' } 10

    Step 'creating, copying link for, and deleting a text Send'
    Invoke-Pressed 'NewButton'
    Wait-Until 'New menu' { Find 'NewTextSend' } 10
    Invoke-Pressed 'NewTextSend'
    Wait-Until 'New text Send editor' { (Get-Said 'EditorTitle') -eq 'New text Send' } 15
    Assert-True (-not (Find 'EditorFolder')) 'Sends have no folder picker'
    Assert-True (-not (Find 'EditorReprompt')) 'Sends have no reprompt option'
    Set-Typed 'EditorName' 'Door code'
    Set-TypedCalled 'Text' 'The code is 4711.'
    Save-Picture 'editor-send'
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'text Send saved' { (Get-Said 'DetailName') -eq 'Door code' } 60
    Assert-True (Test-Selected 'Places' 'Sends' $aPlace) 'Sends place selected'
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Door code' 'Send listed'
    Assert-Equal (Get-Said 'DetailPlace') 'Text Send' 'Send type'
    Assert-True (-not (Test-Shown 'CommandFavorite')) 'Sends cannot be favorited'
    Assert-True (-not (Test-Shown 'CommandTrash')) 'Sends cannot be trashed'
    Save-Picture 'vault-send'
    Invoke-Pressed 'CommandCopyLink'
    Wait-Until 'Send link copied' { (Get-Copied) -like "$server/#/send/*" } 10
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'delete Send confirmation' { Find 'ConfirmBody' } 10
    Assert-True ((Get-Said 'ConfirmBody') -like '*Door code*') 'confirmation names Send'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'Sends empty' { (Test-Shown 'NothingListed') -and (Get-Said 'NothingListed') -eq 'No Sends' } 30

    Step 'creating and deleting a file Send'
    $shared = Join-Path ([IO.Path]::GetTempPath()) ('nw-shared-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($shared, 'what is shared')
    Invoke-Pressed 'NewButton'
    Wait-Until 'New menu' { Find 'NewFileSend' } 10
    Invoke-Pressed 'NewFileSend'
    Wait-Until 'New file Send editor' { (Get-Said 'EditorTitle') -eq 'New file Send' } 15
    Set-Typed 'EditorName' 'A file'
    Wait-Until 'Choose file button' { Find-Like 'Field*.Choose' } 10
    Invoke-Pressed (Find-Like 'Field*.Choose')
    Set-FileChosen $shared
    Wait-Until 'Save enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'file Send saved' { (Get-Said 'DetailName') -eq 'A file' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'File Send' 'File Send type'
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'delete Send confirmation' { Find 'ConfirmBody' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'Sends empty' { Test-Shown 'NothingListed' } 30
    Remove-Item -LiteralPath $shared -Force -ErrorAction SilentlyContinue
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'all 9 items listed' { (Get-Listed 'Items').Count -eq 9 } 10

    Step 'navigating Settings categories, breadcrumbs, and back button'
    Select-Control 'SettingsItem'
    Wait-Until 'Settings home' { Test-Shown 'SettingsHomeTitle' } 10
    Assert-True (-not (Test-Shown 'Items')) 'Settings replaces vault view'
    Assert-Equal (Get-Said 'SettingsHomeTitle') 'Settings' 'Settings root heading'
    Wait-Until 'root breadcrumb' { ((Get-Trail) -join ' > ') -eq 'Settings' } 10
    foreach ($entry in 'Account', 'General', 'Security', 'Browsers', 'AutoType', 'SshAgent') {
        Assert-True (Test-Enabled "SettingsCategory$entry") "category card exists for $entry"
    }
    Assert-Equal (Need 'SettingsCategoryAutoType').Current.Name 'Auto-type' 'Auto-type category label'
    Assert-True (-not (Find 'Setting0')) 'individual settings hidden on home list'
    Assert-True (-not (Test-Shown 'PART_BackButton')) 'back button hidden on Settings home'
    Save-Picture 'settings'
    Invoke-Pressed 'SettingsCategorySecurity'
    Wait-Until 'Security page' { (Get-Said 'SettingsPageTitle') -eq 'Security' } 10
    Wait-Slid
    Assert-True (-not (Find 'SettingsHomeTitle')) 'subpage replaces home list'
    Wait-Until 'Security breadcrumb' { ((Get-Trail) -join ' > ') -eq 'Settings > Security' } 10
    Assert-True (Test-Shown 'PART_BackButton') 'back button visible on subpage'
    Assert-True (-not (Find 'Setting3')) 'other category settings not shown here'
    Assert-Equal (Get-Chosen 'Setting0') '1 hour' 'Default lock timeout'
    Assert-Equal (Get-Chosen 'Setting2') "$clearAfter seconds" 'Configured clipboard timeout'
    Assert-True (Test-Ticked 'Setting13') 'Lock when away enabled by default'
    Assert-True (Test-Shown 'SettingHello') 'Windows Hello row shown under Security'
    Save-Picture 'settings-security'
    # Navigate back via root breadcrumb.
    Invoke-Trail 'Settings'
    Wait-Until 'Settings home restored' { Find 'SettingsHomeTitle' } 10
    Wait-Slid
    Assert-True (-not (Find 'SettingsPageTitle')) 'subpage closed'
    Assert-True (Test-Enabled 'SettingsCategorySecurity') 'category cards visible'
    Wait-Until 'back button hidden' { -not (Test-Shown 'PART_BackButton') } 10
    # Navigate back via title-bar back button.
    Invoke-Pressed 'SettingsCategoryBrowsers'
    Wait-Until 'Browsers page' { (Get-Said 'SettingsPageTitle') -eq 'Browsers' } 10
    Wait-Until 'Browsers breadcrumb' { ((Get-Trail) -join ' > ') -eq 'Settings > Browsers' } 10
    Invoke-Back
    Assert-True (-not (Find 'SettingsPageTitle')) 'subpage closed'
    Wait-Until 'back button hidden' { -not (Test-Shown 'PART_BackButton') } 10
    # Leaving Settings for the vault resets Settings back to home.
    Invoke-Pressed 'SettingsCategoryGeneral'
    Wait-Until 'General page' { (Get-Said 'SettingsPageTitle') -eq 'General' } 10
    Wait-Slid
    Assert-True (Test-Shown 'Setting12') 'tray icon toggle shown under General'
    Assert-True (Test-Shown 'Setting3') 'website icons toggle shown under General'
    Save-Picture 'settings-general'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'vault view restored' { Test-Shown 'Items' } 10
    Wait-Until 'back button hidden' { -not (Test-Shown 'PART_BackButton') } 10
    Select-Control 'SettingsItem'
    Wait-Until 'Settings opens at home' { Test-Shown 'SettingsHomeTitle' } 10
    Assert-True (-not (Find 'SettingsPageTitle')) 'subpage not persisted'
    Open-Settings 'Security'
    Select-Chosen 'Setting0' '15 minutes'
    Wait-Until 'lock timeout persisted' { (Get-WrittenSettings).lock_timeout_secs -eq 900 } 10
    Wait-Until 'Security page shows the new timeout' { (Find 'Setting0') -and (Get-Chosen 'Setting0') -eq '15 minutes' } 10

    Step 'using the standalone Password Generator page'
    Assert-True (-not (Find 'GeneratorExample')) 'generator not embedded inside Settings'
    Select-Control 'GeneratorItem'
    Wait-Until 'Password Generator loaded' { (Find 'GeneratorExample') -and (Find 'GeneratorLength') } 10
    Assert-True ((Get-Said 'GeneratorExample').Length -gt 0) 'initial password generated'
    Assert-True (Test-Ticked 'GeneratorSymbols') 'Symbols checked'
    Save-Picture 'generator'
    Select-Chosen 'GeneratorLength' '32 characters'
    Wait-Until '32-char password generated' { (Get-Said 'GeneratorExample').Length -eq 32 } 10
    Invoke-Pressed 'GeneratorSymbols'
    Wait-Until 'alphanumeric password generated' { (Get-Said 'GeneratorExample') -match '^[A-Za-z0-9]{32}$' } 10
    # Disabling the last remaining character set is rejected with an inline error.
    Assert-True (-not (Find 'GeneratorRefused')) 'no validation error initially'
    Invoke-Pressed 'GeneratorUppercase'
    Wait-Until 'uppercase=false persisted' { (Get-WrittenSettings).generator.uppercase -eq $false } 10
    Invoke-Pressed 'GeneratorLowercase'
    Wait-Until 'digits-only password generated' { (Get-Said 'GeneratorExample') -match '^[0-9]{32}$' } 10
    Invoke-Pressed 'GeneratorDigits'
    Wait-Until 'generator validation error shown' { Test-Shown 'GeneratorRefused' } 10
    Assert-True (Test-Ticked 'GeneratorDigits') 'Digits checkbox stays checked'
    Assert-True ((Get-WrittenSettings).generator.digits -eq $true) 'digits=true preserved on disk'
    Save-Picture 'generator-refused'
    Invoke-Pressed 'GeneratorUppercase'
    Wait-Until 'validation error cleared' { -not (Find 'GeneratorRefused') } 10
    Invoke-Pressed 'GeneratorLowercase'
    Wait-Until 'lowercase=true persisted' { (Get-WrittenSettings).generator.lowercase -eq $true } 10
    $example = Get-Said 'GeneratorExample'
    Invoke-Pressed 'GeneratorAnother'
    Wait-Until 'password regenerated' { (Get-Said 'GeneratorExample') -ne $example } 10
    Assert-True ((Get-Said 'GeneratorExample') -match '^[A-Za-z0-9]{32}$') 'regenerated password matches options'
    Invoke-Pressed 'GeneratorCopy'
    Wait-Until 'generated password copied' { (Get-Copied) -eq (Get-Said 'GeneratorExample') } 10

    Step 'toggling website icons off and back on'
    Open-Settings 'General'
    Wait-Until 'General settings' { Find 'Setting3' } 10
    Assert-True (Test-Ticked 'Setting3') 'website icons enabled by default'
    $tray = Need 'Setting12'
    $icons = Need 'Setting3'
    Invoke-Pressed 'Setting3'
    Wait-Until 'website_icons=false persisted' { (Get-WrittenSettings).website_icons -eq $false } 10
    # Changing a setting updates the page in place: replacing every control made them all flicker.
    Wait-Until 'website icons switch off' { -not (Test-Ticked 'Setting3') } 10
    Assert-True ([Windows.Automation.Automation]::Compare($icons, (Need 'Setting3'))) 'the switch changed is kept, not replaced'
    Assert-True ([Windows.Automation.Automation]::Compare($tray, (Need 'Setting12'))) 'the other switches are kept, not replaced'
    Assert-True (Test-Ticked 'Setting12') 'the tray icon switch still shows on'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'vault view restored' { Test-Shown 'Items' } 10
    Wait-Until 'row favicons hidden' { -not (Find 'RowIcon') } 10
    Open-Settings 'General'
    Wait-Until 'General settings' { Test-Shown 'Setting3' } 10
    Invoke-Pressed 'Setting3'
    Wait-Until 'website_icons=true persisted' { (Get-WrittenSettings).website_icons -eq $true } 10

    Step 'enabling SSH agent'
    Open-Settings 'SshAgent'
    Assert-True (-not (Test-Ticked 'Setting4')) 'SSH agent disabled by default'
    Assert-True (-not (Find 'SshAddress')) 'pipe address hidden when disabled'
    Invoke-Pressed 'Setting4'
    Wait-Until 'SSH agent pipe address' { Find 'SshAddress' } 15
    $agent = Get-Said 'SshAddress'
    Assert-True ($agent -like '\\.\pipe\*') 'SSH agent listens on a Windows named pipe'
    Assert-Equal (Get-Chosen 'Setting5') 'Every time' 'Default SSH confirmation mode'
    Invoke-Pressed 'SshCopyConfig'
    Wait-Until 'SSH config snippet copied' { (Get-Copied) -like '*IdentityAgent*' } 10
    Save-Picture 'settings-ssh'

    Step 'listing vault SSH keys via ssh-add -l'
    $env:SSH_AUTH_SOCK = $agent
    $listed = (& ssh-add -l 2>&1 | ForEach-Object { "$_" }) -join "`n"
    Assert-True ($listed -like '*Deploy key*') "ssh-add lists Deploy key: $listed"

    Step 'denying and approving SSH signing requests'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'vault view restored' { Test-Shown 'Items' } 10
    Select-Listed 'Items' 'Deploy key'
    Wait-Until 'Deploy key detail loaded' { (Get-Said 'DetailName') -eq 'Deploy key' } 15
    $keyFile = Join-Path ([IO.Path]::GetTempPath()) ('nw-key-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.pub')
    $signed = Join-Path ([IO.Path]::GetTempPath()) ('nw-signed-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($keyFile, (Get-Said 'Field0.Value') + "`n")
    [IO.File]::WriteAllText($signed, 'what is signed')
    $sign = { Start-Process -FilePath 'ssh-keygen' -ArgumentList '-Y', 'sign', '-f', $keyFile, '-n', 'file', $signed -PassThru -WindowStyle Hidden }
    $signing = & $sign
    Wait-Until 'SSH signing confirmation dialog' { Find 'SshAskBody' } 30
    Assert-True ((Get-Said 'SshAskBody') -like '*wants to sign a*file*request*') "dialog describes signing namespace: $(Get-Said 'SshAskBody')"
    Assert-Equal (Get-Said 'PrimaryButton') 'Allow' 'Allow button label'
    Assert-Equal (Get-Said 'CloseButton') 'Deny' 'Deny button label'
    Save-Picture 'ssh-ask'
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(20000)) 'ssh-keygen exited'
    Assert-True ($signing.ExitCode -ne 0) 'signing denied'
    Assert-True (-not (Test-Path "$signed.sig")) 'no signature written'
    $signing = & $sign
    Wait-Until 'SSH signing confirmation dialog' { Find 'SshAskBody' } 30
    Invoke-Pressed 'PrimaryButton'
    Assert-True ($signing.WaitForExit(20000)) 'ssh-keygen exited'
    Assert-Equal $signing.ExitCode 0 'signing succeeded'
    Assert-True (Test-Path "$signed.sig") 'signature file created'

    Step 'bringing app to front for SSH confirmation while another app is focused'
    Start-OtherProgramInFront
    Assert-True (-not (Test-InFront)) 'other window is in foreground'
    Remove-Item -LiteralPath "$signed.sig" -Force -ErrorAction SilentlyContinue
    $signing = & $sign
    Wait-Until 'SSH signing confirmation dialog' { Find 'SshAskBody' } 30
    Wait-Until 'app window brought to front' { Test-InFront } 10
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(20000)) 'ssh-keygen exited'
    Assert-True ($signing.ExitCode -ne 0) 'signing denied'
    Stop-OtherProgram

    Step 'testing per-key SSH setup actions on detail page'
    Assert-True (Test-Shown 'DetailSshExplains') 'SSH setup explanation visible'
    Assert-Equal (Get-Said 'DetailSshSave') ('Save public key' + [char]0x2026) 'Save public key button label'
    Assert-Equal (Get-Said 'DetailSshCopy') 'Copy ~/.ssh/config snippet' 'Copy SSH config button label'
    Set-Copied 'something else'
    Invoke-Pressed 'DetailSshCopy'
    Wait-Until 'per-host SSH config copied' { (Get-Copied) -like 'Host example.com*IdentityAgent*IdentityFile ~/.ssh/deploy-key.pub*IdentitiesOnly yes*' } 10
    Save-Picture 'vault-ssh-key'
    # Verify suggested filename and default folder (~/.ssh), while saving to a temp path.
    $public = Join-Path ([IO.Path]::GetTempPath()) ('nw-public-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.pub')
    Invoke-Pressed 'DetailSshSave'
    Set-FileChosen $public
    Assert-Equal $script:FileDialog.Suggested 'deploy-key.pub' 'Suggested public key filename'
    $keys = Join-Path $env:USERPROFILE '.ssh'
    if (Test-Path $keys) {
        Assert-Equal $script:FileDialog.Folder $keys 'Default save directory (~/.ssh)'
    } else {
        Write-Host "  (skipping default folder check: $keys does not exist)"
    }
    Wait-Until 'public key written to disk' { (Test-Path $public) -and (Get-Content $public -Raw) } 20
    Assert-Equal (Get-Content $public -Raw) ((Get-Said 'Field0.Value') + " Deploy key`n") 'Saved public key file contents'
    Assert-True (-not (Get-Reported 'DetailSshProblem')) 'no save error shown'
    # Non-SSH items must not display the SSH setup card.
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'GitHub detail loaded' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Assert-True (-not (Find 'DetailSshSave')) 'login item has no SSH setup card'
    Select-Listed 'Items' 'Deploy key'
    Wait-Until 'Deploy key detail loaded' { (Get-Said 'DetailName') -eq 'Deploy key' } 15

    Step 'handling SSH request while vault is locked'
    Invoke-Pressed 'LockButton'
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Assert-True (-not (Get-Reported 'WaitingBar')) 'no waiting banner initially'
    Remove-Item -LiteralPath "$signed.sig" -Force -ErrorAction SilentlyContinue
    $signing = & $sign
    Wait-Until 'SSH waiting banner on lock screen' { (Get-Reported 'WaitingBar') -like '*Unlock your vault to review the request for SSH key*Deploy key*' } 30
    Save-Picture 'unlock-waiting'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'SSH confirmation dialog after unlock' { Find 'SshAskBody' } 60
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(20000)) 'ssh-keygen exited'
    Assert-True ($signing.ExitCode -ne 0) 'signing denied'
    Remove-Item -LiteralPath $keyFile, $signed -Force -ErrorAction SilentlyContinue
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Open-Settings 'Security'
    Wait-Until 'Security settings' { Test-Shown 'Setting13' } 10

    Step 'verifying session lock does not lock vault when lock_when_away is off'
    Invoke-Pressed 'Setting13'
    Wait-Until 'lock_when_away=false persisted' { (Get-WrittenSettings).lock_when_away -eq $false } 10
    Send-SessionLocked
    Start-Sleep -Seconds 2
    Assert-True (Test-Shown 'Setting13') 'vault stayed unlocked'
    Invoke-Pressed 'Setting13'
    Wait-Until 'lock_when_away=true persisted' { (Get-WrittenSettings).lock_when_away -eq $true } 10
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'vault view restored' { Test-Shown 'Items' } 10
    Assert-True (-not (Test-Shown 'Setting0')) 'Settings closed'

    Step 'verifying session lock locks vault when lock_when_away is on'
    Send-SessionLocked
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Wait-Until 'all 9 items listed' { (Get-Listed 'Items').Count -eq 9 } 30

    Step 'locking vault manually'
    Invoke-Pressed 'LockButton'
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Assert-Equal (Get-Said 'Account') $email 'Locked screen email'
    Assert-Equal (Get-Said 'AccountServer') $server 'Locked screen server'
    Assert-True (-not (Test-Shown 'Search')) 'search hidden while locked'
    Assert-True (-not (Test-Shown 'LockButton')) 'Lock button hidden while locked'
    Assert-True (-not (Test-Shown 'SyncButton')) 'Sync button hidden while locked'
    Save-Picture 'unlock'

    Step 'rejecting wrong password on unlock, then unlocking'
    Set-Typed 'Password' 'not the master password'
    Invoke-Pressed 'Submit'
    Wait-Until 'wrong password error' { Get-Reported 'ProblemBar' } 60
    Assert-Equal (Get-Reported 'ProblemBar') 'Incorrect master password.' 'Wrong unlock password message'
    Assert-True (-not (Find 'Items')) 'vault remains locked'
    Save-Picture 'unlock-refused'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Wait-Until 'all 9 items listed' { (Get-Listed 'Items').Count -eq 9 } 30

    Step 'resetting tampered settings.json on unlock and showing one-time notice'
    Open-Settings 'Security'
    Wait-Until 'Security settings' { Test-Shown 'Setting0' } 10
    Assert-Equal (Get-Chosen 'Setting0') '15 minutes' 'Lock timeout before tampering'
    Invoke-Pressed 'LockButton'
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    $settingsFile = Join-Path $script:Profile 'settings.json'
    $kept = Get-WrittenSettings
    Assert-Equal $kept.lock_timeout_secs 900 'lock_timeout_secs on disk'
    $kept.lock_timeout_secs = 0
    [IO.File]::WriteAllText($settingsFile, ($kept | ConvertTo-Json -Depth 6))
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'settings reset notice' { Find 'NoticeBody' } 60
    Assert-True ((Get-Said 'NoticeBody') -like '*modified externally*reset to their defaults*') "reset notice body: $(Get-Said 'NoticeBody')"
    Assert-Equal (Get-Said 'CloseButton') 'OK' 'Notice dismiss button label'
    Save-Picture 'settings-reset'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'notice closed' { -not (Find 'NoticeBody') } 10
    Assert-True (-not (Test-Path $settingsFile)) 'tampered settings.json removed'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Open-Settings 'Security'
    Wait-Until 'Security settings' { Test-Shown 'Setting0' } 10
    Assert-Equal (Get-Chosen 'Setting0') '1 hour' 'Lock timeout reset to default'
    Assert-Equal (Get-Chosen 'Setting2') '90 seconds' 'Clipboard timeout reset to default'
    # Notice must only display once.
    Invoke-Pressed 'LockButton'
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Start-Sleep -Seconds 1
    Assert-True (-not (Find 'NoticeBody')) 'notice does not reappear on subsequent unlock'
    Wait-Until 'all 9 items listed' { (Get-Listed 'Items').Count -eq 9 } 30

    Step 'canceling logout confirmation'
    Open-Settings 'Account'
    Wait-Until 'Account settings' { Find 'AccountLogOut' } 10
    Invoke-Pressed 'AccountLogOut'
    Wait-Until 'logout confirmation' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Log out' 'Log out button label'
    Assert-True ((Get-Said 'ConfirmBody') -like "*$email*") 'confirmation includes account email'
    Save-Picture 'log-out'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'confirmation closed' { -not (Find 'PrimaryButton') } 10
    Assert-True (Test-Shown 'LockButton') 'vault stays unlocked after canceling logout'
    Assert-Equal (Get-Said 'AccountName') $email 'Account still logged in'

    Step 'logging out'
    Open-Settings 'Account'
    Wait-Until 'Account settings' { Find 'AccountLogOut' } 10
    Invoke-Pressed 'AccountLogOut'
    Wait-Until 'logout confirmation' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'login screen' { Test-Shown 'Email' } 30
    Assert-Equal (Get-Said 'Submit') 'Log in' 'Login button label'
    Assert-Equal (Get-Said 'Email') '' 'Email field cleared after logout'
} $null

# A login that holds a passkey shows it by when it was created, and the editor shows the
# website it is for and removes it.
Invoke-Test $Platform $Configuration {
    Step 'logging into the account that holds a passkey'
    Wait-Until 'login form' { Find 'Submit' }
    Set-Typed 'Server' $server
    Set-Typed 'Email' $env:NW_TEST_PASSKEY_EMAIL
    Set-Typed 'Password' $env:NW_TEST_PASSKEY_PASSWORD
    if ($isPlain) {
        Wait-Until 'plain HTTP warning' { Test-Shown 'AllowUnencrypted' } 10
        Invoke-Pressed 'AllowUnencrypted'
    }
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Wait-Until 'initial 4 items' { ((Get-Listed 'Items') -join ', ') -eq 'Example, GitHub, Passkey, Wifi' } 30

    Step 'showing a passkey by its creation date'
    Select-Listed 'Items' 'Passkey'
    Wait-Until 'Passkey detail loaded' { (Get-Said 'DetailName') -eq 'Passkey' } 15
    Assert-Equal (Get-Said 'Field0.Value') 'someone@passkeys.example' 'Username value'
    Assert-Equal (Get-Said 'Field2.Label') 'Passkey' 'Field 2 label'
    $created = Get-Said 'Field2.Value'
    Assert-True ($created -like 'Created ?*' -and $created -match '\d') "passkey shown by its creation date, was '$created'"
    Assert-True (-not (Find 'Field2.Reveal')) 'passkey has nothing to reveal'
    Assert-Equal (Get-Said 'Field3.Value') 'https://passkeys.example' 'Website URI'
    Save-Picture 'passkey'

    Step 'removing the passkey in the editor'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'Passkey editor' { Test-Shown 'Save' } 15
    Assert-Equal (Get-Said 'Field3') 'passkeys.example' 'Editor shows the website the passkey is for'
    Assert-True (Find 'Field3.Remove') 'passkey can be removed'
    Assert-True (-not (Test-Enabled 'Save')) 'Save disabled before changes'
    Save-Picture 'passkey-editor'
    Invoke-Pressed 'Field3.Remove'
    Wait-Until 'passkey row removed from editor' { (Get-Said 'Field3') -eq 'https://passkeys.example' } 10
    Wait-Until 'Save enabled after removing the passkey' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'editor closed after save' { -not (Test-Shown 'Save') } 60
    Wait-Until 'detail without the passkey' { (Get-Said 'Field2.Value') -eq 'https://passkeys.example' } 15
    Assert-Equal (Get-Said 'Field0.Value') 'someone@passkeys.example' 'Username kept'
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'Password kept'
} $null

# Verify copied secrets are cleared immediately on app exit (even well before the 90s default timeout).
Invoke-Test $Platform $Configuration {
    Step 'logging into plain account'
    Wait-Until 'login form' { Find 'Submit' }
    Set-Typed 'Server' $server
    Set-Typed 'Email' $env:NW_TEST_PLAIN_EMAIL
    Set-Typed 'Password' $env:NW_TEST_PLAIN_PASSWORD
    if ($isPlain) {
        Wait-Until 'plain HTTP warning' { Test-Shown 'AllowUnencrypted' } 10
        Invoke-Pressed 'AllowUnencrypted'
    }
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Wait-Until 'initial 3 items' { ((Get-Listed 'Items') -join ', ') -eq 'Example, GitHub, Wifi' } 30

    Step 'giving up on selecting an area of the screen to scan'
    Invoke-Pressed 'NewButton'
    Wait-Until 'New item menu' { Find 'NewLogin' } 10
    Invoke-Pressed 'NewLogin'
    Wait-Until 'New login editor' { (Get-Said 'EditorTitle') -eq 'New login' } 15
    Assert-Equal (Get-Said 'Field2.Scan') 'Scan QR code on screen' 'Scan button name'
    Assert-True (-not (Find 'Field0.Scan') -and -not (Find 'Field1.Scan') -and -not (Find 'Field3.Scan')) 'only the authenticator key offers a scan'
    Set-Typed 'EditorName' 'Scanned'
    Send-CameBack
    # The screen is dimmed for dragging out an area, and the app's own window is out of
    # sight without being hidden, so that what is under it can be selected.
    Invoke-Pressed 'Field2.Scan'
    Wait-Until 'screen dimmed for selecting' { Find-Selecting } 10
    Wait-Until 'selection has the keyboard' { [NwWindow]::GetForegroundWindow() -eq (Find-Selecting) } 10
    Assert-True (Test-OutOfSight) 'app window is out of sight while selecting'
    Assert-True ([NwWindow]::IsWindowVisible($script:App.MainWindowHandle)) 'app window is not hidden while selecting'
    Save-Screen 'scan-selecting'
    # A press let go where it began selects nothing; Escape gives up.
    Invoke-Dragged 300 300 300 300
    Assert-True (Find-Selecting) 'a click without a drag goes on selecting'
    Send-Key 0x1B
    Wait-Until 'selection ended' { -not (Find-Selecting) } 10
    Wait-Until 'app window back in front' { -not (Test-OutOfSight) -and (Test-InFront) } 10
    Assert-True (-not (Get-Reported 'ProblemBar')) 'giving up is not a problem'
    Assert-True (-not (Test-Ticked 'Field2.Reveal')) 'nothing scanned, so nothing shown'

    Step 'selecting an area with no QR code in it'
    $rect = New-Object NwWindow+RECT
    [NwWindow]::GetWindowRect($script:App.MainWindowHandle, [ref]$rect) | Out-Null
    Invoke-Pressed 'Field2.Scan'
    Wait-Until 'screen dimmed for selecting' { Find-Selecting } 10
    # Where the app's own window is: what is under it has no code, and the core says so.
    Invoke-Dragged ($rect.Left + 200) ($rect.Top + 200) ($rect.Left + 520) ($rect.Top + 420)
    Wait-Until 'selection ended' { -not (Find-Selecting) } 10
    Wait-Until 'no code found' { (Get-Reported 'ProblemBar') -like '*no QR code was found in the selected area*' } 20
    Assert-True (-not (Test-OutOfSight)) 'app window is back in sight'
    Assert-True (-not (Test-Ticked 'Field2.Reveal')) 'nothing scanned, so nothing shown'
    Save-Picture 'editor-scan-failed'

    Step 'scanning an authenticator key from a QR code behind the app window'
    # The page with the code is under NativeWarden's own window, where it usually is when
    # the user comes back to the app to scan it.
    Start-CodeShown ($rect.Left + 80) ($rect.Top + 80)
    Send-CameBack
    Wait-Until 'app window in front of the code' { Test-InFront } 10
    Invoke-Pressed 'Field2.Scan'
    Wait-Until 'screen dimmed for selecting' { Find-Selecting } 10
    $shown = New-Object NwWindow+RECT
    [NwWindow]::GetWindowRect($script:CodeWindow.MainWindowHandle, [ref]$shown) | Out-Null
    Invoke-Dragged ($shown.Right - 12) ($shown.Bottom - 12) ($shown.Left + 12) ($shown.Top + 12) -Pictured 'scan-dragging'
    Wait-Until 'selection ended' { -not (Find-Selecting) } 10
    # A scanned key is shown in the open, and what the last scan complained of is taken back.
    Wait-Until 'scanned key shown' { Test-Ticked 'Field2.Reveal' } 20
    Assert-True (-not (Get-Reported 'ProblemBar')) 'no complaint after a key was scanned'
    Assert-True (-not (Test-OutOfSight) -and (Test-InFront)) 'app window is back in front'
    Save-Picture 'editor-scanned'
    Stop-CodeShown
    Invoke-Pressed 'Save'
    Wait-Until 'Scanned detail loaded' { (Get-Said 'DetailName') -eq 'Scanned' } 60
    # The saved key makes the codes that the key in the QR code makes.
    $field = 0..3 | Where-Object { (Get-Said "Field$_.Label") -eq 'Verification code' } | Select-Object -First 1
    Assert-True ($null -ne $field) 'saved login has a verification code'
    $slot = [long][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() / 30)
    $expected = ($slot - 1), $slot, ($slot + 1) | ForEach-Object { Get-CodeAt $scannedSecret $_ }
    $said = (Get-Said "Field$field.Value") -replace ' ', ''
    Assert-True ($expected -contains $said) "verification code '$said' comes from the scanned key"

    Step 'copying password and closing app'
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'GitHub detail loaded' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'password on clipboard' { (Get-Copied) -eq 'correct horse battery staple' } 10
} $null
Stop-CodeShown
Remove-Item -LiteralPath $squaresFile, $codeFile -Force -ErrorAction SilentlyContinue
if (Get-Copied) {
    Write-Host '::error::Copied secret remained on the clipboard after closing the app.'
    exit 1
}
Write-Host 'Live UI tests passed.'
