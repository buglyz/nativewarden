# End-to-end test of the browser extension in headless Microsoft Edge using an isolated
# browser profile and temporary vault profile.
#
# Exercises the full native messaging path: local test page -> extension -> Edge -> `nw`
# -> local agent -> Rust core -> autofill, inline field button, submitted-login capture, and
# passkeys (creating one from a page and signing in with it).
#
#   $env:NW_TEST_SERVER = 'http://192.168.64.1:8181'
#   $env:NW_TEST_PLAIN_EMAIL, $env:NW_TEST_PLAIN_PASSWORD   # seeded via nw-testkit
#   .\tests\Browser.ps1 -Platform ARM64
#
# Build the Windows app first (uses its bundled `nw.exe`). Builds a testing extension bundle
# via `browser\build.ts` (requires Node) unless -Extension points to a prebuilt copy.
#
# Temporarily updates HKCU\Software\Microsoft\Edge\NativeMessagingHosts\app.nativewarden
# to point at the test `nw.exe` and restores the original registry values on exit.
#
# Note: CDP cannot click the browser toolbar icon, so toolbar invocations open popup.html
# in a tab with `?tab=<id>`. The inline field button test triggers the real browser popup.
# Save-login UI prompts in the desktop app are covered in Typing.ps1.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$Extension,
    # Extra flags passed to Edge (e.g. `--disable-blink-features=Focusgroup` to exercise
    # the fallback keyboard navigation path).
    [string[]]$BrowserArguments = @(),
    # Optional PNG path to capture a screenshot of the inline field button.
    [string]$Picture
)
$ErrorActionPreference = 'Stop'

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}

# Fixed extension ID derived from the testing manifest key (allowlisted by `nw`).
$extensionId = 'fiecdogjilgghmpnbkkjfobbdhokkkim'
$hostKey = 'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\app.nativewarden'
# Edge falls back to Chromium and Chrome native messaging host keys if its own is absent.
$otherKeys = @(
    'HKCU:\Software\Chromium\NativeMessagingHosts\app.nativewarden',
    'HKCU:\Software\Google\Chrome\NativeMessagingHosts\app.nativewarden'
)

$script:Step = 'starting'
function Step([string]$Name) {
    $script:Step = $Name
    Write-Host "- $Name"
}
function Assert-Equal($Actual, $Expected, [string]$What) {
    if ("$Actual" -ne "$Expected") { throw "$What was '$Actual', expected '$Expected'." }
}
function Assert-True($Condition, [string]$What) {
    if (-not $Condition) { throw "Assertion failed: $What." }
}
function Wait-Until([string]$What, [scriptblock]$Is, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $Is) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Timed out after $Seconds s waiting for $What."
}

# Invokes `nw --no-prompt` against the temporary test profile and returns stdout.
function Invoke-Nw([string[]]$Arguments, [string]$Typed = $null, [switch]$MayFail) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $script:Nw
    $start.Arguments = (@('--no-prompt') + $Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.CreateNoWindow = $true
    $start.EnvironmentVariables['NW_DATA_DIR'] = $script:Profile
    $process = [Diagnostics.Process]::Start($start)
    if ($null -ne $Typed) { $process.StandardInput.WriteLine($Typed) }
    $process.StandardInput.Close()
    $said = $process.StandardOutput.ReadToEnd()
    $wrong = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0 -and -not $MayFail) {
        throw "nw $($Arguments -join ' ') exited with $($process.ExitCode): $wrong"
    }
    $said
}

# Per-request CDP timeout in milliseconds.
$answersWithin = 20000

# Waits on an async socket/CDP task with a bounded timeout.
function Wait-Asked($Task, [string]$What) {
    try {
        $answered = $Task.Wait($answersWithin)
    } catch {
        $why = $_.Exception
        while ($why.InnerException) { $why = $why.InnerException }
        throw "$What failed: $($why.Message)"
    }
    if (-not $answered) { throw "Browser did not respond within $($answersWithin / 1000) s: $What." }
    $Task.Result
}

# Sends a Chrome DevTools Protocol (CDP) command over WebSocket and waits for its response.
$script:Asked = 0
function Send-Page($Socket, [string]$Method, [hashtable]$With = @{}) {
    $script:Asked++
    $id = $script:Asked
    $text = @{ id = $id; method = $Method; params = $With } | ConvertTo-Json -Depth 8 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $none = [Threading.CancellationToken]::None
    $kind = [Net.WebSockets.WebSocketMessageType]::Text
    [void](Wait-Asked $Socket.SendAsync((New-Object 'ArraySegment[byte]' (, $bytes)), $kind, $true, $none) "sending $Method")
    $buffer = New-Object byte[] 65536
    while ($true) {
        $whole = New-Object IO.MemoryStream
        do {
            $got = Wait-Asked $Socket.ReceiveAsync((New-Object 'ArraySegment[byte]' (, $buffer)), $none) "response to $Method"
            if ($got.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw "CDP WebSocket closed before answering $Method." }
            $whole.Write($buffer, 0, $got.Count)
        } until ($got.EndOfMessage)
        $answer = [Text.Encoding]::UTF8.GetString($whole.ToArray()) | ConvertFrom-Json
        # Skip unsolicited CDP events until the matching command ID arrives.
        if ($answer.id -eq $id) {
            if ($answer.error) { throw "CDP $Method error: $($answer.error.message)" }
            return $answer.result
        }
    }
}
function Connect-Page([string]$Address) {
    $socket = New-Object Net.WebSockets.ClientWebSocket
    [void](Wait-Asked $socket.ConnectAsync([Uri]$Address, [Threading.CancellationToken]::None) "connecting to $Address")
    $socket
}
# Evaluates a JS expression in the target context (awaiting promises). Pass -AsThePerson
# to supply a user gesture (required by chrome.permissions.request).
function Get-InPage($Socket, [string]$Script, [switch]$AsThePerson) {
    $got = Send-Page $Socket 'Runtime.evaluate' @{ expression = $Script; awaitPromise = $true; returnByValue = $true; userGesture = [bool]$AsThePerson }
    if ($got.exceptionDetails) { throw "JS evaluation failed for '$Script': $($got.exceptionDetails.text) $($got.exceptionDetails.exception.description)" }
    $got.result.value
}
# Returns [left, top, width, height] for the element returned by JS expression $Find, or null.
function Get-Box($Socket, [string]$Find) {
    $box = Get-InPage $Socket "(() => { const one = $Find; if (!one) return null; const box = one.getBoundingClientRect(); return [box.left, box.top, box.width, box.height]; })()"
    if ($null -eq $box) { return $null }
    , @($box | ForEach-Object { [double]$_ })
}
# Dispatches a left mouse click at page coordinates ($X, $Y).
function Press-At($Socket, [double]$X, [double]$Y) {
    [void](Send-Page $Socket 'Input.dispatchMouseEvent' @{ type = 'mouseMoved'; x = $X; y = $Y; button = 'none' })
    foreach ($kind in 'mousePressed', 'mouseReleased') {
        [void](Send-Page $Socket 'Input.dispatchMouseEvent' @{ type = $kind; x = $X; y = $Y; button = 'left'; clickCount = 1 })
    }
}
function Press-In($Socket, [string]$Find) {
    $box = Get-Box $Socket $Find
    if ($null -eq $box) { throw "Element not found for click: $Find" }
    Press-At $Socket ($box[0] + $box[2] / 2) ($box[1] + $box[3] / 2)
}
# Calls Edge's DevTools HTTP JSON endpoint.
function Get-FromTools([string]$What, [string]$Method = 'GET') {
    $request = [Net.WebRequest]::Create("http://127.0.0.1:$($script:ToolsPort)/json/$What")
    $request.Method = $Method
    $request.Timeout = $answersWithin
    $request.Proxy = $null
    $response = $request.GetResponse()
    try {
        (New-Object IO.StreamReader ($response.GetResponseStream())).ReadToEnd() | ConvertFrom-Json
    } finally { $response.Close() }
}
# Enumerates CDP targets individually so PowerShell doesn't wrap the JSON array.
function Get-Targets {
    $all = Get-FromTools 'list'
    foreach ($one in $all) { $one }
}
# Opens $Address in a new tab and returns its CDP WebSocket connection.
function Open-Tab([string]$Address) {
    $made = Get-FromTools "new?$([Uri]::EscapeDataString($Address))" 'PUT'
    Connect-Page $made.webSocketDebuggerUrl
}
# Opens popup.html targeting $Tab and waits until it renders logins or a status message.
function Open-Extension([int]$Tab) {
    $popup = Open-Tab "chrome-extension://$extensionId/popup.html?tab=$Tab"
    Wait-Until 'extension popup to finish loading' {
        (Get-InPage $popup 'document.querySelectorAll("#logins button").length > 0 || (document.getElementById("said")?.textContent ?? "") !== ""')
    } 30
    $popup
}
function Get-Listed($Popup) {
    @(Get-InPage $Popup 'Array.from(document.querySelectorAll("#logins button")).map((it) => it.querySelector(".name").textContent + " / " + it.querySelector(".username").textContent)')
}
function Get-Said($Popup) { Get-InPage $Popup 'document.getElementById("said").textContent' }
function Test-OffersToOpen($Popup) { -not (Get-InPage $Popup 'document.getElementById("open").hidden') }

$repository = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$script:App = Join-Path $repository "windows\$Platform\$Configuration\NativeWarden\NativeWarden.exe"
$script:Nw = Join-Path $repository "windows\$Platform\$Configuration\NativeWarden\bin\nw.exe"
if (-not (Test-Path $script:Nw)) {
    Write-Host "::error::$($script:Nw) not found. Build the app first."
    exit 1
}
$edge = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
    (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) {
    Write-Host '::error::Microsoft Edge was not found on this machine.'
    exit 1
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) ("nw-browser-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $scratch | Out-Null
$script:Profile = Join-Path $scratch 'profile'
New-Item -ItemType Directory -Force $script:Profile | Out-Null

$keyBefore = $null
$hadKey = Test-Path $hostKey
if ($hadKey) { $keyBefore = (Get-Item $hostKey).GetValue('') }
# Snapshot fallback Chromium/Chrome host keys before temporarily removing them later.
$othersBefore = @{}
foreach ($key in $otherKeys) { if (Test-Path $key) { $othersBefore[$key] = (Get-Item $key).GetValue('') } }
function Restore-OtherKeys {
    foreach ($key in $script:othersBefore.Keys) {
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
        Set-Item -Path $key -Value $script:othersBefore[$key]
    }
}
$browser = $null
$started = $null
$server = $null
$serving = $null
$failure = $null
try {
    Step 'building testing browser extension'
    if (-not $Extension) {
        if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js was not found. Install Node or pass a prebuilt extension via -Extension.' }
        $sources = Join-Path $repository 'browser'
        if (-not (Test-Path (Join-Path $sources 'node_modules\typescript'))) {
            Push-Location $sources
            try { & npm ci --no-audit --no-fund | Out-Null } finally { Pop-Location }
            if ($LASTEXITCODE -ne 0) { throw "npm ci in browser\ failed with exit code $LASTEXITCODE" }
        }
        & node (Join-Path $sources 'build.ts') --testing --out (Join-Path $scratch 'extension') | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "browser\build.ts failed with exit code $LASTEXITCODE" }
        $Extension = Join-Path $scratch 'extension\chromium'
    }
    Assert-True (Test-Path (Join-Path $Extension 'manifest.json')) "extension manifest exists at $Extension"

    Step 'starting local HTTP test server'
    # Local login page recording input/change events and including an input with an in-field toggle button.
    $page = @'
<!doctype html>
<html><head><meta charset="utf-8"><title>A login</title></head>
<body>
  <input type="search" name="q" id="search" placeholder="Search">
  <form action="/login" method="post">
    <input type="hidden" name="token" value="abc">
    <input type="text" name="login" id="login" autocomplete="username">
    <input type="password" name="password" id="password" autocomplete="current-password">
    <input type="text" name="unseen" id="unseen" style="display: none">
    <button type="submit">Log in</button>
  </form>
  <form action="/other" method="post" style="margin-top: 30px">
    <span style="position: relative; display: inline-block">
      <input type="password" name="other" id="other" style="width: 220px">
      <button type="button" id="eye" style="position: absolute; right: 3px; top: 2px; width: 22px; height: 17px; padding: 0">o</button>
    </span>
  </form>
  <script>
    window.heard = [];
    document.addEventListener("input", (event) => window.heard.push(event.target.id + ":input"));
    document.addEventListener("change", (event) => window.heard.push(event.target.id + ":change"));
  </script>
</body></html>
'@
    # Post-login landing page returned for /welcome (contains no password field).
    $welcome = @'
<!doctype html>
<html><head><meta charset="utf-8"><title>Logged in</title></head>
<body><p id="welcome">Welcome.</p></body></html>
'@
    $server = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
    $server.Start()
    $pagePort = $server.LocalEndpoint.Port
    $serving = [PowerShell]::Create()
    [void]$serving.AddScript({
        param($server, $page, $welcome)
        $login = [Text.Encoding]::UTF8.GetBytes($page)
        $after = [Text.Encoding]::UTF8.GetBytes($welcome)
        while ($true) {
            try { $client = $server.AcceptTcpClient() } catch { return }
            try {
                $stream = $client.GetStream()
                # Short read timeout so speculative preconnect sockets don't block real requests.
                $stream.ReadTimeout = 300
                $asked = New-Object byte[] 8192
                $count = $stream.Read($asked, 0, $asked.Length)
                $first = [Text.Encoding]::ASCII.GetString($asked, 0, [Math]::Max($count, 0))
                $body = if ($first -match '^[A-Z]+ /welcome') { $after } else { $login }
                $head = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
                $stream.Write($head, 0, $head.Length)
                $stream.Write($body, 0, $body.Length)
                $stream.Flush()
            } catch {} finally { $client.Close() }
        }
    }).AddArgument($server).AddArgument($page).AddArgument($welcome)
    [void]$serving.BeginInvoke()
    $pageAddress = "http://127.0.0.1:$pagePort/login"

    Step 'logging in and seeding test logins'
    Invoke-Nw @('login', '--server', $env:NW_TEST_SERVER, '--email', $env:NW_TEST_PLAIN_EMAIL, '--password-stdin', '--allow-unencrypted') $env:NW_TEST_PLAIN_PASSWORD | Out-Null
    Invoke-Nw @('add', 'Browser test', '--username', 'somebody@example.com', '--password-stdin', '--uri', $pageAddress) 'a password, for the page' | Out-Null
    # Login for a different domain (should not match automatically).
    Invoke-Nw @('add', 'Elsewhere', '--username', 'elsewhere', '--password-stdin', '--uri', 'https://elsewhere.example/') 'not for this page' | Out-Null
    # Login for this page with master password reprompt enabled.
    Invoke-Nw @('add', 'Guarded here', '--username', 'guarded', '--password-stdin', '--ask-again', '--uri', $pageAddress) 'guarded' | Out-Null
    # Single-match origin (localhost vs 127.0.0.1) to test immediate auto-fill.
    $onlyAddress = "http://localhost:$pagePort/login"
    Invoke-Nw @('add', 'Only here', '--username', 'only@example.com', '--password-stdin', '--uri', $onlyAddress) 'the only password' | Out-Null

    Step 'registering temporary Edge native messaging host'
    $told = Join-Path $scratch 'app.nativewarden.json'
    [IO.File]::WriteAllText($told, (Invoke-Nw @('browser', 'manifest')), (New-Object Text.UTF8Encoding $false))
    Assert-Equal ((Get-Content $told -Raw | ConvertFrom-Json).path) $script:Nw 'Native messaging manifest path'
    New-Item -Path $hostKey -Force | Out-Null
    Set-Item -Path $hostKey -Value $told

    Step 'launching headless Edge with the extension loaded'
    $env:NW_DATA_DIR = $script:Profile
    $edgeFiles = Join-Path $scratch 'edge'
    $browser = Start-Process -FilePath $edge -PassThru -ArgumentList (@(
        '--headless=new', "--user-data-dir=`"$edgeFiles`"", '--remote-debugging-port=0',
        '--remote-allow-origins=*',
        "--load-extension=`"$Extension`"", '--disable-features=DisableLoadExtensionCommandLineSwitch',
        '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-sync') + $BrowserArguments + @($pageAddress))
    Remove-Item env:NW_DATA_DIR
    $portFile = Join-Path $edgeFiles 'DevToolsActivePort'
    Wait-Until 'Edge DevToolsActivePort file' { Test-Path $portFile } 60
    $script:ToolsPort = [int](Get-Content $portFile -TotalCount 1)
    Wait-Until 'login page target' { @(Get-Targets | Where-Object { $_.type -eq 'page' -and $_.url -eq $pageAddress }).Count -eq 1 } 60
    $pageTarget = Get-Targets | Where-Object { $_.type -eq 'page' -and $_.url -eq $pageAddress } | Select-Object -First 1
    $inPage = Connect-Page $pageTarget.webSocketDebuggerUrl
    Wait-Until 'login page load complete' { (Get-InPage $inPage 'document.readyState') -eq 'complete' } 60

    Step 'resolving login page tab ID via chrome.tabs'
    $own = Open-Tab "chrome-extension://$extensionId/popup.html"
    Wait-Until 'extension APIs ready' { (Get-InPage $own 'typeof chrome !== "undefined" && !!chrome.tabs') } 30
    $tab = 0
    Wait-Until 'login page tab ID' {
        $script:Found = Get-InPage $own "chrome.tabs.query({}).then((tabs) => (tabs.find((tab) => tab.url === '$pageAddress') || {}).id || 0)"
        [int]$script:Found -gt 0
    } 30
    $tab = [int]$script:Found
    [void](Send-Page $own 'Page.close')

    Step 'opening extension while browser integration is disabled'
    $popup = Open-Extension $tab
    Assert-True ((Get-Said $popup) -like '*turned off in NativeWarden*') "popup reports integration disabled: $(Get-Said $popup)"
    Assert-Equal (Get-Listed $popup).Count 0 'Listed logins while disabled'
    Assert-True (Test-OffersToOpen $popup) 'popup offers Open NativeWarden button'
    [void](Send-Page $popup 'Page.close')

    Step 'enabling browser integration on isolated profile'
    $stands = Invoke-Nw @('browser', 'on')
    Assert-True ($stands -like '*enabled*') "nw browser on output: $stands"
    $stands = Invoke-Nw @('browser', '--json') | ConvertFrom-Json
    Assert-Equal $stands.enabled $true 'browser integration enabled'
    Assert-Equal $stands.reachable $false 'test profile skips modifying real browser registry'
    Assert-Equal @($stands.told).Count 0 'browsers registered for test profile'
    Assert-Equal ((Get-Item $hostKey).GetValue('')) $told 'Edge host key still points to temporary manifest'

    Step 'listing matching logins for the page'
    $popup = Open-Extension $tab
    $listed = Get-Listed $popup
    Assert-Equal ($listed -join '; ') 'Browser test / somebody@example.com; Guarded here / Requires master password' 'Listed logins'
    Assert-True ((Get-InPage $popup 'document.getElementById("heading").textContent') -like "*127.0.0.1:$pagePort*") 'popup heading includes site'
    Assert-True ((Get-InPage $popup 'document.activeElement === document.querySelector("#logins button")')) 'first login button has focus'
    Assert-Equal (Get-InPage $popup 'document.documentElement.lang') 'en' 'Popup document lang'
    Assert-True ((Get-InPage $popup 'document.querySelector("main").contains(document.getElementById("logins")) && document.title !== ""')) 'popup uses <main> landmark and non-empty title'

    Step 'navigating login list with keyboard'
    function Send-Key([string]$Key, [int]$Code) {
        foreach ($kind in 'keyDown', 'keyUp') {
            [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = $kind; key = $Key; code = $Key; windowsVirtualKeyCode = $Code; nativeVirtualKeyCode = $Code })
        }
    }
    $at = { [int](Get-InPage $popup 'Array.from(document.querySelectorAll("#logins button")).indexOf(document.activeElement)') }
    Write-Host ("  native focusgroup support: " + (Get-InPage $popup '"focusGroup" in HTMLElement.prototype'))
    Send-Key 'ArrowDown' 40
    Assert-Equal (& $at) 1 'Focused index after ArrowDown'
    Send-Key 'ArrowDown' 40
    Assert-Equal (& $at) 0 'Focused index wraps after ArrowDown'
    Send-Key 'End' 35
    Assert-Equal (& $at) 1 'Focused index after End'
    Send-Key 'ArrowUp' 38
    Assert-Equal (& $at) 0 'Focused index after ArrowUp'
    Send-Key 'ArrowUp' 38
    Assert-Equal (& $at) 1 'Focused index wraps after ArrowUp'
    Send-Key 'Home' 36
    Assert-Equal (& $at) 0 'Focused index after Home'
    Assert-True ((Get-InPage $popup '(() => { const menu = document.getElementById("logins"); return menu.hasAttribute("focusgroup") && ("focusGroup" in HTMLElement.prototype || menu.getAttribute("role") === "menu"); })()')) 'login list has focusgroup attribute (and role=menu fallback if needed)'

    Step 'selecting reprompt-protected login refuses fill'
    [void](Get-InPage $popup 'document.querySelectorAll("#logins button")[1].click()')
    Wait-Until 'reprompt refusal message' { (Get-Said $popup) -ne '' } 20
    Assert-True ((Get-Said $popup) -like '*requires your master password*') "reprompt message shown: $(Get-Said $popup)"
    Assert-Equal (Get-Listed $popup).Count 2 'Both logins remain listed'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("password").value') '' 'Password field remains empty'

    Step 'selecting matching login fills page form'
    [void](Get-InPage $popup 'document.querySelectorAll("#logins button")[0].click()')
    Wait-Until 'password field filled' { (Get-InPage $inPage 'document.getElementById("password").value') -ne '' } 20
    Assert-Equal (Get-InPage $inPage 'document.getElementById("login").value') 'somebody@example.com' 'Filled username'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("password").value') 'a password, for the page' 'Filled password'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("search").value') '' 'Search field untouched'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("unseen").value') '' 'Hidden field untouched'
    Assert-Equal (Get-InPage $inPage 'window.heard.join(" ")') 'login:input login:change password:input password:change' 'Dispatched input/change events'
    Assert-Equal (Get-InPage $inPage 'document.activeElement.id') 'password' 'Focus left on password field'
    Wait-Until 'popup closed after fill' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'searching all vault logins from popup'
    $popup = Open-Extension $tab
    Assert-Equal (Get-InPage $popup 'document.querySelector("label[for=search]").textContent') 'Search all logins' 'Search input label'
    function Search-For([string]$Text) {
        [void](Get-InPage $popup 'document.getElementById("search").focus(); document.getElementById("search").select()')
        if ($Text -eq '') { [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = 'keyDown'; key = 'Backspace'; code = 'Backspace'; windowsVirtualKeyCode = 8; nativeVirtualKeyCode = 8 }) }
        else { [void](Send-Page $popup 'Input.insertText' @{ text = $Text }) }
    }
    Search-For 'no such login anywhere'
    Wait-Until 'no-match message' { (Get-Said $popup) -like '*No logins match*' } 20
    Assert-Equal (Get-Listed $popup).Count 0 'Listed logins for unmatched search'
    Search-For 'elsew'
    Wait-Until 'search match for Elsewhere' { ((Get-Listed $popup) -join '; ') -eq 'Elsewhere / elsewhere' } 20
    Assert-True ((Get-InPage $popup 'document.getElementById("heading").textContent') -like '*Search results for*elsew*') 'heading shows search query'
    Assert-Equal (Get-Said $popup) '' 'Status message cleared when results found'
    # Clearing search restores page matches.
    Search-For ''
    Wait-Until 'page matches restored' { (Get-Listed $popup).Count -eq 2 } 20
    Search-For 'elsew'
    Wait-Until 'search match for Elsewhere again' { ((Get-Listed $popup) -join '; ') -eq 'Elsewhere / elsewhere' } 20

    Step 'confirming cross-site login fill'
    $asks = { [bool](Get-InPage $popup 'document.getElementById("elsewhere").open') }
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'cross-site confirmation dialog' { & $asks } 20
    Assert-True ((Get-InPage $popup 'document.getElementById("elsewhere-title").textContent') -like "*Not saved for 127.0.0.1:$pagePort*") 'dialog title names current site'
    Assert-True ((Get-InPage $popup 'document.getElementById("elsewhere-said").textContent') -like '*Elsewhere*different site*') 'dialog body names chosen login'
    Assert-Equal (Get-InPage $popup 'document.activeElement.id') 'elsewhere-back' 'Cancel/Back button focused by default'
    # Pressing Enter triggers the safe default (Back) and does not fill.
    [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = 'keyDown'; key = 'Enter'; code = 'Enter'; windowsVirtualKeyCode = 13; nativeVirtualKeyCode = 13; text = "`r" })
    [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = 'keyUp'; key = 'Enter'; code = 'Enter'; windowsVirtualKeyCode = 13; nativeVirtualKeyCode = 13 })
    Wait-Until 'confirmation dialog closed' { -not (& $asks) } 20
    Start-Sleep -Milliseconds 500
    Assert-Equal (Get-InPage $inPage 'document.getElementById("password").value') 'a password, for the page' 'Password unchanged after canceling'
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Elsewhere / elsewhere' 'Search result still listed'
    # Confirming fills the cross-site login.
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'confirmation dialog reopened' { & $asks } 20
    [void](Get-InPage $popup 'document.getElementById("elsewhere-fill").click()')
    Wait-Until 'cross-site password filled' { (Get-InPage $inPage 'document.getElementById("password").value') -eq 'not for this page' } 20
    Assert-Equal (Get-InPage $inPage 'document.getElementById("login").value') 'elsewhere' 'Cross-site username filled'
    Wait-Until 'popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'auto-filling single matching login immediately'
    $inOnly = Open-Tab $onlyAddress
    Wait-Until 'localhost login page loaded' { (Get-InPage $inOnly 'document.readyState') -eq 'complete' } 60
    $own = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'localhost tab ID' {
        $script:Found = Get-InPage $own "chrome.tabs.query({}).then((tabs) => (tabs.find((tab) => tab.url === '$onlyAddress') || {}).id || 0)"
        [int]$script:Found -gt 0
    } 30
    $onlyTab = [int]$script:Found
    [void](Send-Page $own 'Page.close')
    # Single match fills immediately and closes popup.
    [void](Open-Tab "chrome-extension://$extensionId/popup.html?tab=$onlyTab")
    Wait-Until 'single match auto-filled' { (Get-InPage $inOnly 'document.getElementById("password").value') -eq 'the only password' } 30
    Assert-Equal (Get-InPage $inOnly 'document.getElementById("login").value') 'only@example.com' 'Auto-filled username'
    Wait-Until 'popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'reopening extension on filled page shows list and allows replacing login'
    $popup = Open-Extension $onlyTab
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Only here / only@example.com' 'Listed login on second invocation'
    Assert-True ((Get-InPage $popup '!document.getElementById("looking").hidden')) 'search box visible'
    Search-For 'browser test'
    Wait-Until 'search match for Browser test' { ((Get-Listed $popup) -join '; ') -eq 'Browser test / somebody@example.com' } 20
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'cross-site confirmation dialog' { [bool](Get-InPage $popup 'document.getElementById("elsewhere").open') } 20
    [void](Get-InPage $popup 'document.getElementById("elsewhere-fill").click()')
    Wait-Until 'replacement login filled' { (Get-InPage $inOnly 'document.getElementById("password").value') -eq 'a password, for the page' } 20
    Assert-Equal (Get-InPage $inOnly 'document.getElementById("login").value') 'somebody@example.com' 'Replacement username filled'
    Wait-Until 'popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'disabling immediate single-match fill via settings'
    Invoke-Nw @('settings', 'set', 'browser_fills_at_once', 'false') | Out-Null
    [void](Send-Page $inOnly 'Page.reload')
    Wait-Until 'localhost page reloaded' { (Get-InPage $inOnly '(document.readyState === "complete") && document.getElementById("password") !== null && document.getElementById("password").value === ""') } 60
    $popup = Open-Extension $onlyTab
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Only here / only@example.com' 'Single login listed instead of auto-filled'
    Assert-Equal (Get-InPage $inOnly 'document.getElementById("password").value') '' 'Password field remains empty'
    [void](Send-Page $popup 'Page.close')
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'options page reflects always-choose setting' { (Get-InPage $options '(document.getElementById("at-once-said")?.textContent ?? "")') -like 'Always show the list of logins*' } 20
    [void](Send-Page $options 'Page.close')
    Invoke-Nw @('settings', 'set', 'browser_fills_at_once', 'true') | Out-Null
    [void](Send-Page $inOnly 'Page.close')

    Step 'enabling inline field button on extension options page'
    # Host element injected by the field content script (top-layer popover with closed shadow DOM).
    $button = 'document.querySelector("html > div[popover]")'
    $inField = Open-Tab $onlyAddress
    Wait-Until 'localhost page loaded' { (Get-InPage $inField 'document.readyState') -eq 'complete' } 60
    [void](Send-Page $inField 'Page.bringToFront')
    [void](Send-Page $inField 'Emulation.setFocusEmulationEnabled' @{ enabled = $true })
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'options page field toggle ready' { [bool](Get-InPage $options '(document.getElementById("field-label")?.textContent ?? "") !== "" && !document.getElementById("field-on").disabled') } 20
    Assert-True (-not (Get-InPage $options 'document.getElementById("field-on").checked')) 'inline field button starts off'
    Assert-Equal ([int](Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.length)')) 0 'Registered content scripts before enabling'
    [void](Send-Page $inField 'Page.bringToFront')
    Press-In $inField 'document.getElementById("password")'
    Start-Sleep -Seconds 1
    Assert-True ($null -eq (Get-Box $inField $button)) 'no button injected before enabling'
    [void](Get-InPage $options 'document.getElementById("field-on").click()' -AsThePerson)
    Wait-Until 'field content script registered' {
        (Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.map((one) => one.id + " " + one.matches.join(" ") + " " + !!one.allFrames).join("; "))') -eq 'field http://127.0.0.1/* http://localhost/* false'
    } 20
    Wait-Until 'field toggle checked' { [bool](Get-InPage $options 'document.getElementById("field-on").checked && !document.getElementById("field-on").disabled') } 20
    Assert-True ((Get-InPage $options 'document.getElementById("field-what").textContent') -like '*permission to access web pages*approve*') 'options page explains site permission requirement'

    Step 'focusing empty login fields shows inline button'
    [void](Send-Page $inField 'Page.bringToFront')
    Press-In $inField 'document.getElementById("password")'
    Wait-Until 'inline button shown in password field' { $null -ne (Get-Box $inField $button) } 20
    $field = Get-Box $inField 'document.getElementById("password")'
    $shown = Get-Box $inField $button
    Write-Host "  password field: $($field -join ', '); inline button: $($shown -join ', ')"
    Assert-True (($shown[0] -gt $field[0] + $field[2] / 2) -and ($shown[0] + $shown[2] -le $field[0] + $field[2]) -and ($shown[1] -ge $field[1]) -and ($shown[1] + $shown[3] -le $field[1] + $field[3])) 'inline button positioned inside trailing edge of field'
    Assert-True ([bool](Get-InPage $inField "$button.matches(':popover-open')")) 'inline button uses top-layer popover'
    Assert-True ([bool](Get-InPage $inField "$button.shadowRoot === null && $button.childElementCount === 0")) 'inline button uses closed shadow root'
    Assert-Equal (Get-InPage $inField 'document.activeElement.id') 'password' 'Focus stays in password field'
    if ($Picture) {
        $taken = Send-Page $inField 'Page.captureScreenshot' @{ format = 'png'; clip = @{ x = 0; y = 0; width = 420; height = 90; scale = 3 } }
        [IO.File]::WriteAllBytes($Picture, [Convert]::FromBase64String($taken.data))
    }
    # Typing hides the inline button; clearing restores it.
    [void](Send-Page $inField 'Input.insertText' @{ text = 'x' })
    Wait-Until 'inline button hidden after typing' { $null -eq (Get-Box $inField $button) } 20
    [void](Get-InPage $inField '(() => { const field = document.getElementById("password"); field.value = ""; field.dispatchEvent(new Event("input", { bubbles: true })); })()')
    Wait-Until 'inline button restored on empty field' { $null -ne (Get-Box $inField $button) } 20
    # Search field should not show button; username field should.
    Press-In $inField 'document.getElementById("search")'
    Wait-Until 'inline button hidden on search input' { $null -eq (Get-Box $inField $button) } 20
    Assert-Equal (Get-InPage $inField 'document.activeElement.id') 'search' 'Focus moved to search input'
    Press-In $inField 'document.getElementById("login")'
    Wait-Until 'inline button shown in username field' { $null -ne (Get-Box $inField $button) } 20
    # Inline button shifts left to avoid overlapping an existing in-field toggle button (#eye).
    Press-In $inField 'document.getElementById("other")'
    Wait-Until 'inline button shown alongside page button' { (Get-InPage $inField 'document.activeElement.id') -eq 'other' -and $null -ne (Get-Box $inField $button) } 20
    $field = Get-Box $inField 'document.getElementById("other")'
    $theirs = Get-Box $inField 'document.getElementById("eye")'
    $shown = Get-Box $inField $button
    Write-Host "  field: $($field -join ', '); page button: $($theirs -join ', '); inline button: $($shown -join ', ')"
    Assert-True (($shown[0] + $shown[2] -le $theirs[0]) -and ($shown[0] -ge $field[0]) -and ($shown[1] -ge $field[1]) -and ($shown[1] + $shown[3] -le $field[1] + $field[3])) 'inline button clears existing page button'
    Press-In $inField 'document.getElementById("login")'
    Wait-Until 'inline button back in username field' { (Get-InPage $inField 'document.activeElement.id') -eq 'login' -and $null -ne (Get-Box $inField $button) } 20
    # Synthetic page clicks must not open the popup.
    [void](Get-InPage $inField "$button.click()")
    Start-Sleep -Seconds 1
    Assert-Equal @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count 0 'Popups opened by synthetic click'

    Step 'clicking inline button opens popup without auto-filling immediately'
    Press-In $inField $button
    Wait-Until 'extension popup opened' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html?*" }).Count -eq 1 } 20
    $opened = Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html?*" } | Select-Object -First 1
    Assert-Equal $opened.url "chrome-extension://$extensionId/popup.html?from=field" 'Popup URL when opened from inline button'
    $popup = Connect-Page $opened.webSocketDebuggerUrl
    Wait-Until 'popup rendered' { [bool](Get-InPage $popup 'document.querySelectorAll("#logins button").length > 0 || (document.getElementById("said")?.textContent ?? "") !== ""') } 30
    # Clicking an in-page button must list matches instead of auto-filling immediately.
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Only here / only@example.com' 'Popup lists single match when opened from page'
    Assert-Equal (Get-InPage $inField 'document.getElementById("password").value + document.getElementById("login").value') '' 'Page fields stay empty until user clicks'
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'chosen login filled' { (Get-InPage $inField 'document.getElementById("password").value') -eq 'the only password' } 20
    Assert-Equal (Get-InPage $inField 'document.getElementById("login").value') 'only@example.com' 'Filled username'
    Wait-Until 'popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20
    # Default action popup URL must be restored for toolbar clicks.
    Assert-True ((Get-InPage $options 'chrome.action.getPopup({})') -eq "chrome-extension://$extensionId/popup.html") 'default toolbar popup URL restored'

    Step 'disabling inline field button removes it from open pages'
    [void](Get-InPage $options 'document.getElementById("field-on").click()' -AsThePerson)
    Wait-Until 'content scripts unregistered' { [int](Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.length)') -eq 0 } 20
    Wait-Until 'field toggle unchecked' { -not (Get-InPage $options 'document.getElementById("field-on").checked') } 20
    [void](Send-Page $options 'Page.close')
    [void](Send-Page $inField 'Page.bringToFront')
    [void](Get-InPage $inField '(() => { const field = document.getElementById("password"); field.value = ""; field.dispatchEvent(new Event("input", { bubbles: true })); })()')
    Press-In $inField 'document.getElementById("search")'
    Press-In $inField 'document.getElementById("password")'
    Start-Sleep -Seconds 1
    Assert-Equal (Get-InPage $inField 'document.activeElement.id') 'password' 'Focus in password field'
    Assert-True ($null -eq (Get-Box $inField $button)) 'inline button removed from already-open page'
    [void](Send-Page $inField 'Page.close')

    Step 'enabling save-typed-logins capture on options page'
    # Spy on sendNativeMessage inside the extension service worker to inspect `typed` and
    # `landed` messages. Because this test uses the headless `nw` agent (no desktop UI),
    # nw returns waits=false; toggle globalThis.nwWaits=true to exercise the `landed` path.
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'options page save toggle ready' { [bool](Get-InPage $options '(document.getElementById("save-label")?.textContent ?? "") !== "" && !document.getElementById("save-on").disabled') } 20
    Assert-True (-not (Get-InPage $options 'document.getElementById("save-on").checked')) 'save-typed-logins starts off'
    [void](Get-InPage $options 'chrome.runtime.sendMessage({ ask: "nothing" }).catch(() => null)')
    Wait-Until 'extension service worker' { @(Get-Targets | Where-Object { $_.type -eq 'service_worker' -and $_.url -like "chrome-extension://$extensionId/*" }).Count -eq 1 } 20
    $behind = Connect-Page (Get-Targets | Where-Object { $_.type -eq 'service_worker' -and $_.url -like "chrome-extension://$extensionId/*" } | Select-Object -First 1).webSocketDebuggerUrl
    [void](Get-InPage $behind @'
(() => {
  globalThis.nwAsked = [];
  globalThis.nwWaits = false;
  const real = chrome.runtime.sendNativeMessage.bind(chrome.runtime);
  const heard = async (host, message) => {
    const answer = await real(host, message);
    globalThis.nwAsked.push({ message, answer });
    return message.ask === "typed" && globalThis.nwWaits ? { ...answer, waits: true } : answer;
  };
  for (const root of [globalThis.browser, globalThis.chrome]) {
    if (root?.runtime) root.runtime.sendNativeMessage = heard;
  }
  return true;
})()
'@)
    # Enumerate recorded native messages of a given `ask` type.
    $askedOf = {
        param([string]$Ask)
        $all = (Get-InPage $behind "JSON.stringify(globalThis.nwAsked.filter((one) => one.message.ask === '$Ask'))") | ConvertFrom-Json
        foreach ($one in $all) { $one }
    }
    # Helper to type credentials into the login form and submit it to $To.
    $typeAndSend = {
        param($Tab, [string]$Username, [string]$Secret, [string]$To)
        [void](Send-Page $Tab 'Page.bringToFront')
        [void](Get-InPage $Tab "(() => { for (const id of ['login', 'password']) document.getElementById(id).value = ''; document.forms[0].action = '$To'; })()")
        Press-In $Tab 'document.getElementById("login")'
        [void](Send-Page $Tab 'Input.insertText' @{ text = $Username })
        Press-In $Tab 'document.getElementById("password")'
        [void](Send-Page $Tab 'Input.insertText' @{ text = $Secret })
        Press-In $Tab 'document.querySelector("form button[type=submit]")'
    }
    $typedAt = Open-Tab $pageAddress
    Wait-Until 'login page loaded' { (Get-InPage $typedAt 'document.readyState') -eq 'complete' } 60
    [void](Send-Page $typedAt 'Emulation.setFocusEmulationEnabled' @{ enabled = $true })
    # Before enabling, submitting a form sends nothing to native messaging.
    & $typeAndSend $typedAt 'early@example.com' 'typed too early' '/login'
    Wait-Until 'post-submit page loaded' { (Get-InPage $typedAt 'document.readyState === "complete" && document.getElementById("password")?.value === ""') -eq $true } 30
    Start-Sleep -Seconds 2
    Assert-Equal @(& $askedOf 'typed').Count 0 'typed messages sent before enabling'
    [void](Send-Page $options 'Page.bringToFront')
    [void](Get-InPage $options 'document.getElementById("save-on").click()' -AsThePerson)
    Wait-Until 'save content script registered' {
        (Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.map((one) => one.id + " " + one.matches.join(" ") + " " + !!one.allFrames).join("; "))') -eq 'save http://127.0.0.1/* http://localhost/* false'
    } 20
    Wait-Until 'save toggle checked' { [bool](Get-InPage $options 'document.getElementById("save-on").checked && !document.getElementById("save-on").disabled') } 20
    Assert-True (-not (Get-InPage $options 'document.getElementById("field-on").checked')) 'field button remains off'
    Assert-True ((Get-InPage $options 'document.getElementById("save-what").textContent') -like '*permission to access web pages*') 'options page explains site permission requirement'

    Step 'submitting login form forwards typed fields to native host'
    & $typeAndSend $typedAt 'typed@example.com' 'a typed password' '/login'
    Wait-Until 'typed message received' { @(& $askedOf 'typed').Count -eq 1 } 30
    $heard = @(& $askedOf 'typed')[0]
    Assert-Equal $heard.message.page $pageAddress 'Submitted page URL'
    $said = @($heard.message.fields | ForEach-Object { "$($_.kind) $($_.name)=$($_.value)" }) -join '; '
    Write-Host "  captured fields: $said"
    Assert-True ($said -like '*text login=typed@example.com*') "username captured: $said"
    Assert-True ($said -like '*password password=a typed password*') "password captured: $said"
    Assert-True ($said -notlike '*token*') "hidden input excluded: $said"
    $where = @($heard.message.fields | Where-Object { $_.kind -eq 'password' })[0].screen
    Assert-True ($null -ne $where -and $where.width -gt 0 -and $where.height -gt 0) 'password field screen bounds included'
    Assert-Equal $heard.answer.state 'unlocked' 'Vault state in response'
    Assert-Equal $heard.answer.waits $false 'waits=false without desktop UI'
    # When waits=false, no `landed` follow-up should be sent.
    Start-Sleep -Seconds 4
    Assert-Equal @(& $askedOf 'landed').Count 0 'landed messages when waits=false'
    Assert-Equal @(& $askedOf 'typed').Count 1 'typed message sent once'

    Step 'reporting post-navigation landing state when core waits'
    [void](Get-InPage $behind 'globalThis.nwWaits = true')
    # Successful login redirects to /welcome (no password field -> asks=false).
    & $typeAndSend $typedAt 'typed@example.com' 'a typed password' '/welcome'
    Wait-Until 'landed message after /welcome' { @(& $askedOf 'landed').Count -eq 1 } 30
    $landed = @(& $askedOf 'landed')[0]
    Assert-Equal $landed.message.asks $false 'Landing page without password field reports asks=false'
    Assert-Equal $landed.message.tab (@(& $askedOf 'typed')[-1].message.tab) 'landed tab matches typed tab'
    # Failed login stays on /login (password field present -> asks=true).
    [void](Send-Page $typedAt 'Page.navigate' @{ url = $pageAddress })
    Wait-Until 'login form reloaded' { (Get-InPage $typedAt 'document.readyState === "complete" && !!document.getElementById("password")') -eq $true } 30
    & $typeAndSend $typedAt 'typed@example.com' 'a wrong password' '/login'
    Wait-Until 'landed message after /login' { @(& $askedOf 'landed').Count -eq 2 } 40
    Assert-Equal (@(& $askedOf 'landed')[-1].message.asks) $true 'Landing page with password field reports asks=true'
    [void](Get-InPage $behind 'globalThis.nwWaits = false')

    Step 'disabling save-typed-logins stops form capture'
    $before = @(& $askedOf 'typed').Count
    [void](Send-Page $options 'Page.bringToFront')
    [void](Get-InPage $options 'document.getElementById("save-on").click()' -AsThePerson)
    Wait-Until 'content scripts unregistered' { [int](Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.length)') -eq 0 } 20
    Wait-Until 'save toggle unchecked' { -not (Get-InPage $options 'document.getElementById("save-on").checked') } 20
    & $typeAndSend $typedAt 'late@example.com' 'typed too late' '/login'
    Wait-Until 'post-submit page loaded' { (Get-InPage $typedAt 'document.readyState === "complete" && document.getElementById("password")?.value === ""') -eq $true } 30
    Start-Sleep -Seconds 2
    Assert-Equal @(& $askedOf 'typed').Count $before 'No typed message sent after disabling'
    [void](Send-Page $options 'Page.close')
    [void](Send-Page $typedAt 'Page.close')
    $behind.Dispose()

    Step 'enabling passkeys on extension options page'
    # A NativeWarden running beside this test registers its own `nw` with Edge again every
    # minute, and one older than this build answers a passkey request as incompatible.
    if ((Get-Item $hostKey).GetValue('') -ne $told) {
        Write-Host '  another NativeWarden registered its own nw with Edge; pointing Edge back at the test nw'
        Set-Item -Path $hostKey -Value $told
    }
    # The page at localhost is a secure context, which `navigator.credentials` needs, and the
    # website a passkey made there is for is `localhost`.
    $inSite = Open-Tab $onlyAddress
    Wait-Until 'localhost page loaded' { (Get-InPage $inSite 'document.readyState') -eq 'complete' } 60
    Assert-True ([bool](Get-InPage $inSite 'navigator.credentials.create.toString().includes("[native code]")')) "page has the browser's own navigator.credentials before enabling"
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'options page passkey toggle ready' { [bool](Get-InPage $options '(document.getElementById("passkey-label")?.textContent ?? "") !== "" && !document.getElementById("passkey-on").disabled') } 20
    Assert-True (-not (Get-InPage $options 'document.getElementById("passkey-on").checked')) 'passkeys start off'
    [void](Get-InPage $options 'document.getElementById("passkey-on").click()' -AsThePerson)
    Wait-Until 'passkey content scripts registered' {
        (Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.map((one) => one.id + (one.world === "MAIN" ? " in the page" : "") + " " + one.runAt).sort().join("; "))') -eq 'passkey document_start; passkey-page in the page document_start'
    } 20
    Wait-Until 'passkey toggle checked' { [bool](Get-InPage $options 'document.getElementById("passkey-on").checked && !document.getElementById("passkey-on").disabled') } 20
    Wait-Until 'navigator.credentials answered by the extension in the open page' { [bool](Get-InPage $inSite 'navigator.credentials.create.name === "create" && !navigator.credentials.create.toString().includes("[native code]")') } 20
    Assert-True ([bool](Get-InPage $inSite 'PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()')) 'page is told a passkey can be kept'

    Step 'creating a passkey from a page saves it in the chosen login'
    $passkeyPopup = "chrome-extension://$extensionId/popup.html?from=passkey"
    # The extension answers a passkey request only from the active tab.
    [void](Send-Page $inSite 'Page.bringToFront')
    Wait-Until 'localhost page tab active' { [bool](Get-InPage $options "chrome.tabs.query({ active: true }).then((tabs) => tabs.some((tab) => tab.url === '$onlyAddress'))") } 20
    [void](Get-InPage $inSite @'
(() => {
  window.made = null;
  navigator.credentials.create({ publicKey: {
    rp: { name: "The Local Site" },
    user: { id: new TextEncoder().encode("user-browser"), name: "passkey@localhost", displayName: "Passkey" },
    challenge: new TextEncoder().encode("a challenge to create"),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  } }).then((made) => {
    window.madeKey = made.response.getPublicKey();
    window.made = {
      id: made.id, type: made.type, attachment: made.authenticatorAttachment,
      isCredential: made instanceof PublicKeyCredential && made.response instanceof AuthenticatorAttestationResponse,
      clientData: new TextDecoder().decode(made.response.clientDataJSON),
      algorithm: made.response.getPublicKeyAlgorithm(),
    };
  }, (failed) => { window.made = { failed: failed.name + ": " + failed.message }; });
  return true;
})()
'@)
    Wait-Until 'passkey popup opened' { @(Get-Targets | Where-Object { $_.url -eq $passkeyPopup }).Count -eq 1 } 20
    $popup = Connect-Page (Get-Targets | Where-Object { $_.url -eq $passkeyPopup } | Select-Object -First 1).webSocketDebuggerUrl
    Wait-Until 'places for the new passkey listed' { [bool](Get-InPage $popup 'document.querySelectorAll("#logins button").length >= 2') } 30
    Assert-Equal (Get-InPage $popup 'document.getElementById("heading").textContent') "Save a passkey for localhost:$pagePort" 'Popup heading for a new passkey'
    Assert-Equal ((Get-Listed $popup) -join '; ') 'New login / Save the passkey in a login of its own; Only here / only@example.com' 'Places offered for the new passkey'
    Assert-True (-not (Get-InPage $popup 'document.getElementById("leave").hidden')) "popup offers the browser's own passkeys and security keys"
    [void](Get-InPage $popup 'document.querySelectorAll("#logins button")[1].click()')
    Wait-Until 'page given the new passkey' { [bool](Get-InPage $inSite 'window.made !== null') } 30
    $made = Get-InPage $inSite 'window.made'
    Assert-True (-not $made.failed) "page's request for a new passkey succeeds: $($made.failed)"
    Assert-True ([bool]$made.isCredential) 'page gets a PublicKeyCredential with an attestation response'
    Assert-Equal "$($made.type) $($made.attachment) $($made.algorithm)" 'public-key platform -7' 'Kind of passkey the page was given'
    $clientData = $made.clientData | ConvertFrom-Json
    Assert-Equal "$($clientData.type) $($clientData.origin) $($clientData.crossOrigin)" "webauthn.create http://localhost:$pagePort False" 'Client data of the new passkey'
    $kept = (Invoke-Nw @('get', 'Only here', '--json') | ConvertFrom-Json).login.passkeys
    Assert-Equal @($kept).Count 1 'Passkeys in the chosen login'
    Assert-Equal "$($kept[0].rp_id) $($kept[0].user_name) $($kept[0].credential_id)" "localhost passkey@localhost $($made.id)" 'Passkey saved in the chosen login'
    Wait-Until 'passkey popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'signing in to the page with the passkey'
    # The page checks the signature as a website would, with the public key it was given when
    # the passkey was made (WebCrypto takes the signature as r and s, not as DER).
    [void](Get-InPage $inSite @'
(() => {
  window.signed = null;
  navigator.credentials.get({ publicKey: { challenge: new TextEncoder().encode("a challenge to sign in"), userVerification: "required" } }).then(async (got) => {
    const der = new Uint8Array(got.response.signature);
    const number = (at) => {
      const bytes = der.slice(at + 2, at + 2 + der[at + 1]);
      const last = bytes.slice(Math.max(0, bytes.length - 32));
      const padded = new Uint8Array(32);
      padded.set(last, 32 - last.length);
      return [padded, at + 2 + der[at + 1]];
    };
    const [r, after] = number(2);
    const [s] = number(after);
    const signature = new Uint8Array(64);
    signature.set(r, 0);
    signature.set(s, 32);
    const data = new Uint8Array(got.response.authenticatorData);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", got.response.clientDataJSON));
    const message = new Uint8Array(data.length + hash.length);
    message.set(data, 0);
    message.set(hash, data.length);
    const key = await crypto.subtle.importKey("spki", window.madeKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    window.signed = {
      id: got.id,
      isAssertion: got instanceof PublicKeyCredential && got.response instanceof AuthenticatorAssertionResponse,
      clientData: new TextDecoder().decode(got.response.clientDataJSON),
      userHandle: new TextDecoder().decode(got.response.userHandle),
      verifies: await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, message),
      flags: data[32],
    };
  }).catch((failed) => { window.signed = { failed: failed.name + ": " + failed.message }; });
  return true;
})()
'@)
    Wait-Until 'passkey popup opened' { @(Get-Targets | Where-Object { $_.url -eq $passkeyPopup }).Count -eq 1 } 20
    $popup = Connect-Page (Get-Targets | Where-Object { $_.url -eq $passkeyPopup } | Select-Object -First 1).webSocketDebuggerUrl
    Wait-Until 'passkeys for the page listed' { [bool](Get-InPage $popup 'document.querySelectorAll("#logins button").length > 0') } 30
    Assert-Equal (Get-InPage $popup 'document.getElementById("heading").textContent') "Sign in to localhost:$pagePort with a passkey" 'Popup heading for a sign-in'
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Only here / passkey@localhost' 'Passkeys offered for the page'
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'page given the signature' { [bool](Get-InPage $inSite 'window.signed !== null') } 30
    $signed = Get-InPage $inSite 'window.signed'
    Assert-True (-not $signed.failed) "page's sign-in with the passkey succeeds: $($signed.failed)"
    Assert-True ([bool]$signed.isAssertion) 'page gets a PublicKeyCredential with an assertion response'
    Assert-Equal "$($signed.id) $($signed.userHandle)" "$($made.id) user-browser" 'Passkey and account that signed in'
    $clientData = $signed.clientData | ConvertFrom-Json
    Assert-Equal "$($clientData.type) $($clientData.origin)" "webauthn.get http://localhost:$pagePort" 'Client data of the sign-in'
    Assert-True ([bool]$signed.verifies) 'signature verifies against the public key given at registration'
    # User present and verified, and a passkey that is backed up (0x01 | 0x04 | 0x08 | 0x10).
    Assert-Equal ([int]$signed.flags) 0x1d 'Authenticator data flags'
    Wait-Until 'passkey popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'refusing a second passkey the vault already holds'
    # The page takes its request back while the popup is open, so it never reaches the
    # browser's own passkey dialog, which on Windows is a system window.
    [void](Get-InPage $inSite @"
(() => {
  window.again = null;
  window.takeBack = new AbortController();
  const id = Uint8Array.from(atob('$($made.id)'.replace(/-/g, '+').replace(/_/g, '/')), (one) => one.charCodeAt(0));
  navigator.credentials.create({ signal: window.takeBack.signal, publicKey: {
    rp: { name: 'The Local Site' },
    user: { id: new TextEncoder().encode('user-browser'), name: 'passkey@localhost', displayName: 'Passkey' },
    challenge: new Uint8Array(16),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    excludeCredentials: [{ type: 'public-key', id }],
  } }).then(() => { window.again = 'answered'; }, (failed) => { window.again = failed.name; });
  return true;
})()
"@)
    Wait-Until 'passkey popup opened' { @(Get-Targets | Where-Object { $_.url -eq $passkeyPopup }).Count -eq 1 } 20
    $popup = Connect-Page (Get-Targets | Where-Object { $_.url -eq $passkeyPopup } | Select-Object -First 1).webSocketDebuggerUrl
    Wait-Until 'popup explains the refusal' { (Get-Said $popup) -like '*already has a passkey*' } 30
    Assert-Equal (Get-Listed $popup).Count 0 'No place offered for a passkey the vault already holds'
    [void](Get-InPage $inSite 'window.takeBack.abort()')
    Wait-Until 'page told its request was taken back' { (Get-InPage $inSite 'window.again') -eq 'AbortError' } 20
    Wait-Until 'passkey popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20
    Assert-Equal @((Invoke-Nw @('get', 'Only here', '--json') | ConvertFrom-Json).login.passkeys).Count 1 'Passkeys in the login after the refusal'
    Assert-True ((Get-InPage $options 'chrome.action.getPopup({})') -eq "chrome-extension://$extensionId/popup.html") 'default toolbar popup URL restored'

    Step 'disabling passkeys gives pages the browser''s own navigator.credentials back'
    [void](Send-Page $options 'Page.bringToFront')
    [void](Get-InPage $options 'document.getElementById("passkey-on").click()' -AsThePerson)
    Wait-Until 'content scripts unregistered' { [int](Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.length)') -eq 0 } 20
    Wait-Until 'passkey toggle unchecked' { -not (Get-InPage $options 'document.getElementById("passkey-on").checked') } 20
    Wait-Until "browser's own navigator.credentials restored in the open page" { [bool](Get-InPage $inSite 'navigator.credentials.get.toString().includes("[native code]") && navigator.credentials.create.toString().includes("[native code]")') } 20
    [void](Send-Page $options 'Page.close')
    [void](Send-Page $inSite 'Page.close')

    Step 'checking shortcut and auto-fill descriptions on options page'
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'shortcut status loaded' { (Get-InPage $options '(document.getElementById("shortcut-said")?.textContent ?? "")') -ne '' } 20
    $stands = Get-InPage $options 'document.getElementById("shortcut-said").textContent'
    Write-Host "  shortcut status: $stands"
    Assert-True ($stands -like 'Press * to open NativeWarden*' -or $stands -like 'No keyboard shortcut is set*') "shortcut status displayed: $stands"
    Assert-True ((Get-InPage $options 'document.getElementById("shortcut-change").textContent') -like 'Change shortcut*') 'button links to browser shortcuts page'
    Wait-Until 'auto-fill description loaded' { (Get-InPage $options '(document.getElementById("at-once-said")?.textContent ?? "")') -like 'Auto-fill single match immediately is turned on*' } 20
    Assert-True ((Get-InPage $options 'document.getElementById("at-once-where").textContent') -like '*NativeWarden app*') 'notes where setting is changed'
    [void](Send-Page $options 'Page.close')

    Step 'opening extension while vault is locked'
    Invoke-Nw @('lock') | Out-Null
    $popup = Open-Extension $tab
    Assert-True ((Get-Said $popup) -like '*NativeWarden is locked*') "popup reports locked vault: $(Get-Said $popup)"
    Assert-Equal (Get-Listed $popup).Count 0 'No logins listed while locked'
    Assert-True (Test-OffersToOpen $popup) 'popup offers Open NativeWarden button'
    Assert-True (-not (Get-InPage $popup '!document.getElementById("looking").hidden')) 'search box hidden while locked'
    [void](Send-Page $popup 'Page.close')

    Step 'opening extension when native messaging host is unregistered'
    Remove-Item -Path $hostKey
    foreach ($key in $otherKeys) { Remove-Item -Path $key -ErrorAction SilentlyContinue }
    try {
        $popup = Open-Extension $tab
        Assert-True ((Get-Said $popup) -like "*Couldn't find NativeWarden*up to a minute*") "popup reports missing native host: $(Get-Said $popup)"
        Assert-True (-not (Test-OffersToOpen $popup)) 'Open button hidden when host is unreachable'
        [void](Send-Page $popup 'Page.close')
    } finally {
        Restore-OtherKeys
    }
    New-Item -Path $hostKey -Force | Out-Null
    Set-Item -Path $hostKey -Value $told
    $popup = Open-Extension $tab
    Assert-True (Test-OffersToOpen $popup) "Open button restored after re-registering host: $(Get-Said $popup)"

    Step 'clicking Open NativeWarden launches desktop app detached from browser'
    $appsBefore = @(Get-Process NativeWarden -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    [void](Get-InPage $popup 'document.getElementById("open").click()')
    Wait-Until 'NativeWarden process launched' { @(Get-Process NativeWarden -ErrorAction SilentlyContinue | Where-Object { $appsBefore -notcontains $_.Id }).Count -ge 1 } 30
    $started = Get-Process NativeWarden | Where-Object { $appsBefore -notcontains $_.Id } | Select-Object -First 1
    Assert-Equal $started.Path $script:App 'Launched app executable path'
    Wait-Until 'popup closed' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20
    Start-Sleep -Seconds 3
    Assert-True (-not $started.HasExited) 'desktop app stays running after native host exits'
} catch {
    $failure = "During $($script:Step): $($_.Exception.Message)"
    Write-Host "::error::$failure"
} finally {
    # Run each cleanup step independently so one failure cannot skip restoring registry keys.
    $tidying = @(
        {
            if ($browser -and -not $browser.HasExited) {
                & taskkill.exe /PID $browser.Id /T /F 2>&1 | Out-Null
            }
        },
        {
            Get-CimInstance Win32_Process -Filter "Name = 'msedge.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -like "*$scratch*" } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        },
        { if ($server) { $server.Stop() } },
        { if ($serving) { [void]$serving.BeginStop($null, $null) } },
        {
            if ($started -and -not $started.HasExited) {
                $env:NW_DATA_DIR = $script:Profile
                try { & $script:App --quit | Out-Null } finally { Remove-Item env:NW_DATA_DIR }
                [void]$started.WaitForExit(15000)
            }
        },
        {
            if ($hadKey) {
                if (-not (Test-Path $hostKey)) { New-Item -Path $hostKey -Force | Out-Null }
                Set-Item -Path $hostKey -Value $keyBefore
            } else { Remove-Item -Path $hostKey -ErrorAction SilentlyContinue }
        },
        { Restore-OtherKeys },
        { Invoke-Nw @('agent', 'stop') -MayFail | Out-Null },
        {
            for ($tries = 0; $tries -lt 20 -and (Test-Path $scratch); $tries++) {
                try { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Milliseconds 300 }
            }
        }
    )
    foreach ($one in $tidying) {
        try { & $one } catch { Write-Host "::warning::Cleanup error: $($_.Exception.Message)" }
    }
}
if ($failure) { exit 1 }
Write-Host 'Browser extension tests passed.'
