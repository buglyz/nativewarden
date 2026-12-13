# Tests the updater of a copy that updates itself (see Updater.h): the first check, the notice
# of a newer version, skipping it, checking by hand in Settings, refusing an update list that
# is not authentic and a download that does not match it, and installing a genuine one.
#
# Runs against a stand-in build, which can be pointed at a local update list, trusts the test
# key that list was signed with, and records the installer it would run instead of running it
# (see Updater.cpp):
#
#   msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=ARM64 -p:NwStandIns=true
#
# The update list is the core's test vector, core\crates\nw-core\tests\vectors\update, written
# by .github\scripts\update-list.mjs with the test key: version 9.8.7, whose "installers" are
# the bytes "installer for x64\n" and "installer for arm64\n".
# Requires NW_TEST_SERVER, NW_TEST_PLAIN_EMAIL, and NW_TEST_PLAIN_PASSWORD (set by ..\live-tests.ps1),
# since Settings opens only with the vault open.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}
$server = $env:NW_TEST_SERVER
$isPlain = $server -like 'http://*' -and $server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)'

$vector = Join-Path $PSScriptRoot '..\..\core\crates\nw-core\tests\vectors\update\update.json'
$genuineList = [IO.File]::ReadAllBytes($vector)
# The same list with one character of its signed manifest changed.
$text = [Text.Encoding]::UTF8.GetString($genuineList)
$at = $text.IndexOf('"manifest": "') + 40
$changed = if ($text[$at] -eq 'A') { 'B' } else { 'A' }
$forgedList = [Text.Encoding]::UTF8.GetBytes($text.Substring(0, $at) + $changed + $text.Substring($at + 1))
$architecture = if ($Platform -eq 'ARM64') { 'arm64' } else { 'x64' }
$genuineInstaller = [Text.Encoding]::UTF8.GetBytes("installer for $architecture`n")
$forgedInstaller = [Text.Encoding]::UTF8.GetBytes("installer for $architecture!")

# What the local server answers, which the test changes as it goes.
$served = [hashtable]::Synchronized(@{ List = $forgedList; Installer = $genuineInstaller })
$listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$serving = [PowerShell]::Create()
[void]$serving.AddScript({
    param($listener, $served)
    while ($true) {
        try { $client = $listener.AcceptTcpClient() } catch { return }
        try {
            $stream = $client.GetStream()
            $stream.ReadTimeout = 2000
            $asked = New-Object byte[] 8192
            $count = $stream.Read($asked, 0, $asked.Length)
            $first = [Text.Encoding]::ASCII.GetString($asked, 0, [Math]::Max($count, 0))
            $body = if ($first -match '^GET /update\.json') { $served.List } elseif ($first -match '^GET /setup\.exe') { $served.Installer } else { $null }
            if ($null -eq $body) {
                $head = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n")
                $stream.Write($head, 0, $head.Length)
            } else {
                $head = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: application/octet-stream`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
                $stream.Write($head, 0, $head.Length)
                $stream.Write($body, 0, $body.Length)
            }
            $stream.Flush()
        } catch {} finally { $client.Close() }
    }
}).AddArgument($listener).AddArgument($served)
[void]$serving.BeginInvoke()

$ran = Join-Path ([IO.Path]::GetTempPath()) ("nw-update-ran-" + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
$env:NW_TEST_UPDATE_LIST = "http://127.0.0.1:$port/update.json"
$env:NW_TEST_UPDATE_INSTALLER = "http://127.0.0.1:$port/setup.exe"
$env:NW_TEST_UPDATE_KEY = 'GX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWE='
$env:NW_TEST_UPDATE_INSTALLED = '1'
$env:NW_TEST_UPDATE_FIRST_CHECK_MS = '1500'
$env:NW_TEST_UPDATE_RAN = $ran

function Show-Updates {
    Open-Settings 'General'
    Wait-Until 'the update row' { Find 'UpdateCheckNow' } 10
    Show-Control 'UpdateCheckNow'
}
function Get-Note { Get-Said 'UpdateNote' }

$script:Step = 'starting the app'
$failure = $null
try {
    Start-App $Platform "$Configuration-standins"

    Step 'logging in, while the first check meets a list that is not authentic'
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
    Start-Sleep -Seconds 2
    Assert-True (-not (Test-Shown 'UpdateNow')) 'a list that is not authentic offers nothing'

    Step 'checking by hand, which says the list could not be verified'
    Show-Updates
    Assert-True ((Get-Said 'UpdateVersion') -like 'NativeWarden *') "the running version is shown: $(Get-Said 'UpdateVersion')"
    Invoke-Pressed 'UpdateCheckNow'
    Wait-Until 'the check to fail' { (Get-Note) -like '*could not be verified*' } 20
    Assert-True (-not (Test-Shown 'UpdateNow')) 'still nothing offered'

    Step 'checking again with the genuine list, which offers the newer version'
    $served.List = $genuineList
    Invoke-Pressed 'UpdateCheckNow'
    Wait-Until 'the offer' { Test-Shown 'UpdateNow' } 20
    Assert-True ((Get-Note) -like '*9.8.7*') "the settings say which version: $(Get-Note)"
    Assert-True ((Get-Reported 'UpdateBar') -like '*9.8.7*') "the notice says which version: $(Get-Reported 'UpdateBar')"
    Save-Picture 'update-notice'

    Step 'skipping it, which hides the notice and remembers the version'
    Invoke-Pressed 'UpdateSkip'
    Wait-Until 'the notice to go' { -not (Test-Shown 'UpdateNow') } 10
    $skipped = Join-Path $script:Profile 'update-skipped.txt'
    Assert-Equal ((Get-Content -LiteralPath $skipped -TotalCount 1).Trim()) '9.8.7' 'The version kept as skipped'

    Step 'checking by hand again, which offers a skipped version anyway'
    Show-Control 'UpdateCheckNow'
    Invoke-Pressed 'UpdateCheckNow'
    Wait-Until 'the offer again' { Test-Shown 'UpdateNow' } 20

    Step 'updating with a download that does not match the list, which is discarded'
    $served.Installer = $forgedInstaller
    Invoke-Pressed 'UpdateNow'
    Wait-Until 'the failure' { Test-Shown 'UpdateTryAgain' } 30
    Assert-True ((Get-Reported 'UpdateBar') -like "*didn't match*") "the notice says why: $(Get-Reported 'UpdateBar')"
    Assert-True (-not (Test-Path -LiteralPath $ran)) 'nothing was run'
    Save-Picture 'update-refused'

    Step 'trying again with the genuine download, which runs the installer and quits'
    $served.Installer = $genuineInstaller
    Invoke-Pressed 'UpdateTryAgain'
    Wait-Until 'the app to quit for the installer' { $script:App.HasExited } 30
    Assert-Equal $script:App.ExitCode 0 'Exit code when quitting for the installer'
    $said = @(Get-Content -LiteralPath $ran)
    Assert-True ($said[0] -like '*\NativeWarden-update\NativeWarden-9.8.7-setup.exe') "the installer run: $($said[0])"
    Assert-Equal $said[1] '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /RELAUNCH=1' 'What the installer is run with'
    $installer = [IO.File]::ReadAllBytes($said[0])
    Assert-True ([Linq.Enumerable]::SequenceEqual([byte[]]$installer, [byte[]]$genuineInstaller)) 'the file run is the genuine download'
} catch {
    $failure = "During $($script:Step): $($_.Exception.Message)"
    try { Save-Picture 'failed' } catch {}
} finally {
    Stop-App | Out-Null
    $listener.Stop()
    [void]$serving.BeginStop($null, $null)
    Remove-Item -LiteralPath $ran -ErrorAction SilentlyContinue
    foreach ($name in 'LIST', 'INSTALLER', 'KEY', 'INSTALLED', 'FIRST_CHECK_MS', 'RAN') {
        Remove-Item "env:NW_TEST_UPDATE_$name" -ErrorAction SilentlyContinue
    }
}
if ($failure) {
    Write-Host "::error::$failure"
    exit 1
}
Write-Host 'The updater offers a newer version from an authentic list, refuses one that is not and a download that does not match, and runs the genuine installer and quits.'
