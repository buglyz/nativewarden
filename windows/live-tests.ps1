# Runs live integration tests against a throwaway Vaultwarden test server. Seeds three test
# accounts (one plain, one holding a passkey, one with 2FA and reprompt items), then drives
# the Windows app UI.
#
# Point NW_TEST_SERVER at the server started by `core/test-server.sh`:
#
#   $env:NW_TEST_SERVER = 'http://192.168.64.1:8181'
#   .\live-tests.ps1 -Platform ARM64
#
# Build the app first. Set NW_RENDER_DIR to save screenshots of each screen.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
if (-not $env:NW_TEST_SERVER) {
    Write-Host '::error::NW_TEST_SERVER is not set. See the top of this script.'
    exit 1
}

# Build the test-account seeder using the host architecture's Rust toolchain.
try {
    . (Join-Path $PSScriptRoot 'rust-env.ps1')
    Use-Rust ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64')
} catch {
    Write-Host "::error::$($_.Exception.Message)"
    exit 1
}

# Build the seeder first and create the 2FA account last so its TOTP code stays fresh.
Push-Location (Join-Path $PSScriptRoot '..\core')
try {
    $ErrorActionPreference = 'Continue'
    cargo build --quiet --package nw-testkit --example seed 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 12
    if ($LASTEXITCODE -ne 0) { Write-Host '::error::Failed to build the nw-testkit seed example.'; exit 1 }
    # Pre-warm the server's icon cache before creating the 2FA account (on offline test
    # containers, the first icon request can take nearly a minute to time out and cache
    # a fallback icon).
    try {
        Invoke-WebRequest -Uri "$($env:NW_TEST_SERVER)/icons/github.com/icon.png" -UseBasicParsing -TimeoutSec 120 | Out-Null
    } catch {}
    $plain = cargo run --quiet --package nw-testkit --example seed 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host '::error::Failed to create test account on the server.'; exit 1 }
    $kept = cargo run --quiet --package nw-testkit --example seed -- --passkey 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host '::error::Failed to create passkey test account on the server.'; exit 1 }
    $made = cargo run --quiet --package nw-testkit --example seed -- --two-factor --guarded 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host '::error::Failed to create 2FA test account on the server.'; exit 1 }
    $ErrorActionPreference = 'Stop'
} finally {
    Pop-Location
}
$account = ($made -join "`n") | ConvertFrom-Json
$plain = ($plain -join "`n") | ConvertFrom-Json
$kept = ($kept -join "`n") | ConvertFrom-Json
$env:NW_TEST_PLAIN_EMAIL = $plain.email
$env:NW_TEST_PLAIN_PASSWORD = $plain.password
$env:NW_TEST_PASSKEY_EMAIL = $kept.email
$env:NW_TEST_PASSKEY_PASSWORD = $kept.password
$env:NW_TEST_EMAIL = $account.email
$env:NW_TEST_PASSWORD = $account.password
$env:NW_TEST_CODE = $account.code

& (Join-Path $PSScriptRoot 'tests\Live.ps1') -Platform $Platform -Configuration $Configuration
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Run Windows Hello, startup and update tests if a stand-in test build exists (automated tests
# cannot answer real Windows Hello prompts, safely touch the real user Run key, or update for real).
if (Test-Path (Join-Path $PSScriptRoot "$Platform\$Configuration-standins\NativeWarden\NativeWarden.exe")) {
    & (Join-Path $PSScriptRoot 'tests\Hello.ps1') -Platform $Platform -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & (Join-Path $PSScriptRoot 'tests\Startup.ps1') -Platform $Platform -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & (Join-Path $PSScriptRoot 'tests\Update.ps1') -Platform $Platform -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host 'Skipping Windows Hello, Startup and Update tests: no stand-in build found.'
}

# Run auto-type tests last because they create additional logins in the test account.
& (Join-Path $PSScriptRoot 'tests\Typing.ps1') -Platform $Platform -Configuration $Configuration
exit $LASTEXITCODE
