# Builds Windows distribution artifacts for the app and standalone `nw` CLI:
#
#   Zip        Portable app folder (requires the Windows App Runtime on the target machine)
#   Installer  Per-user Inno Setup installer (fetches the Windows App Runtime if missing)
#   Package    Unsigned MSIX package for sideloading or Microsoft Store submission
#   Cli        Standalone `nw.exe` zip archive
#
#   .\package.ps1 -Platform x64                    # build all four into .\dist
#   .\package.ps1 -Platform ARM64 -Make Zip        # build only the portable zip
#
# Every app artifact already bundles `nw.exe`; Cli is for users who want the CLI only.
#
# Zip and Installer package the already-built Release output so you ship the exact binary
# you tested (build it first; see windows/README.md). Package builds an MSIX directly via MSBuild.
#
# Installer requires Inno Setup 6 (https://jrsoftware.org/isinfo.php) on PATH or in its
# default install directory.
#
# Package is unsigned. Pass -PackageName, -Publisher, and -PublisherDisplayName from
# Partner Center ("Product identity") for Store submissions; defaults produce a local
# development package. Sideloading requires signing with a trusted cert matching -Publisher.
# Require named parameters to prevent accidental positional arguments.
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Zip', 'Installer', 'Package', 'Cli')][string[]]$Make = @('Zip', 'Installer', 'Package', 'Cli'),
    [string]$OutDir = (Join-Path $PSScriptRoot 'dist'),
    [string]$PackageName = 'NativeWarden.Development',
    [string]$Publisher = 'CN=NativeWarden Development',
    [string]$PublisherDisplayName = 'the nativewarden contributors'
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'version.ps1')
. (Join-Path $PSScriptRoot 'runtime.ps1')
$version = Get-NwVersion
$arch = $Platform.ToLowerInvariant()
$name = "NativeWarden-$($version.Text)-windows-$arch"
$scratch = Join-Path $PSScriptRoot "build\package\$Platform"

New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
if (Test-Path $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
New-Item -ItemType Directory -Force $scratch | Out-Null

# Stage the Release output directory without debug/linker artifacts, plus LICENSE.txt.
function New-Folder {
    $built = Join-Path $PSScriptRoot "$Platform\Release\NativeWarden"
    if (-not (Test-Path (Join-Path $built 'NativeWarden.exe'))) {
        throw "No Release build found for $Platform. Build it first: msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=$Platform"
    }
    $folder = Join-Path $scratch 'NativeWarden'
    New-Item -ItemType Directory -Force $folder | Out-Null
    $left = '.pdb', '.lib', '.exp', '.log', '.ilk'
    foreach ($file in Get-ChildItem $built -Recurse -File) {
        if ($left -contains $file.Extension.ToLowerInvariant()) { continue }
        $to = Join-Path $folder $file.FullName.Substring($built.Length + 1)
        New-Item -ItemType Directory -Force (Split-Path -Parent $to) | Out-Null
        Copy-Item -LiteralPath $file.FullName -Destination $to
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\LICENSE') -Destination (Join-Path $folder 'LICENSE.txt')
    $folder
}

function Find-Program([string]$Called, [string[]]$Places) {
    $onPath = Get-Command $Called -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    foreach ($place in $Places) {
        if ($place -and (Test-Path $place)) { return $place }
    }
    $null
}

$made = @()
$folder = $null
if ($Make -contains 'Zip' -or $Make -contains 'Installer') {
    $folder = New-Folder
}

if ($Make -contains 'Zip') {
    $zip = Join-Path $OutDir "$name.zip"
    if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
    # Zip with a top-level NativeWarden/ directory using forward slashes (Compress-Archive
    # writes backslashes, which non-Windows unzippers treat as literal filename characters).
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in Get-ChildItem $folder -Recurse -File | Sort-Object FullName) {
            $inZip = 'NativeWarden/' + ($file.FullName.Substring($folder.Length + 1) -replace '\\', '/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $inZip, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    } finally {
        $archive.Dispose()
    }
    $made += $zip
}

if ($Make -contains 'Cli') {
    # Reuse the nw.exe built alongside the app if present, otherwise build it now.
    $program = Join-Path $PSScriptRoot "build\cli\$Platform\Release\nw.exe"
    if (-not (Test-Path $program)) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build-cli.ps1') `
            -Platform $Platform -Configuration Release -OutDir (Split-Path -Parent $program)
        if ($LASTEXITCODE -ne 0) { throw 'Failed to build nw.exe.' }
    }
    $zip = Join-Path $OutDir "nw-$($version.Text)-windows-$arch.zip"
    if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        $level = [IO.Compression.CompressionLevel]::Optimal
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $program, 'nw.exe', $level) | Out-Null
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $PSScriptRoot '..\LICENSE'), 'LICENSE.txt', $level) | Out-Null
    } finally {
        $archive.Dispose()
    }
    $made += $zip
}

if ($Make -contains 'Installer') {
    $compiler = Find-Program 'ISCC.exe' @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'))
    if (-not $compiler) {
        throw 'Inno Setup 6 (ISCC.exe) was not found. Install it from https://jrsoftware.org/isinfo.php, or skip the installer with -Make Zip, Package.'
    }
    # Verify that installer\runtime.psd1 specifies a Windows App Runtime installer matching
    # the SDK major/minor version and meeting the app's minimum runtime version.
    $runtime = Get-NwRuntime
    $fetched = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'installer\runtime.psd1')
    $release = [version]$fetched.Release
    if ($release.Major -ne $runtime.Major -or $release.Minor -ne $runtime.Minor -or
        (New-Object Version $release.Major, $release.Minor, $release.Build, 0) -lt $runtime.MinVersion) {
        throw "installer\runtime.psd1 specifies Windows App Runtime $($fetched.Release), which is incompatible with the app's required runtime ($($runtime.MinVersion))."
    }
    $digest = $fetched.Sha256[$arch]
    if ($digest -notmatch '^[0-9a-f]{64}$') { throw "installer\runtime.psd1 is missing a valid SHA-256 digest for $arch." }
    $url = "https://aka.ms/windowsappsdk/$($runtime.Major).$($runtime.Minor)/$($fetched.Release)/windowsappruntimeinstall-$arch.exe"
    $isccArgs = @(
        '/Qp',
        "/DAppVersion=$($version.Text)",
        "/DArch=$arch",
        "/DSourceDir=$folder",
        "/DOutputDir=$OutDir",
        "/DOutputName=$name-setup",
        "/DRuntimePackage=$($runtime.Package)",
        "/DRuntimeMinVersion=$($runtime.MinVersion)",
        "/DRuntimeRelease=$($fetched.Release)",
        "/DRuntimeUrl=$url",
        "/DRuntimeSha256=$digest"
    )
    # Include the official Simplified Chinese wizard translation when bundled with Inno Setup.
    $zhIsl = Join-Path (Split-Path -Parent $compiler) 'Languages\ChineseSimplified.isl'
    if (Test-Path -LiteralPath $zhIsl) { $isccArgs += '/DHasZhHans=1' }
    $isccArgs += (Join-Path $PSScriptRoot 'installer\NativeWarden.iss')
    & $compiler @isccArgs
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed to build the installer (exit code $LASTEXITCODE)." }
    $made += Join-Path $OutDir "$name-setup.exe"
}

if ($Make -contains 'Package') {
    # Stamp Package.appxmanifest with the package identity and 4-part version (Store reserves
    # the fourth revision digit as 0).
    $manifest = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'NativeWarden\Package.appxmanifest'))
    $escape = { param($text) [Security.SecurityElement]::Escape($text) }
    $identity = '<Identity Name="{0}" Publisher="{1}" Version="{2}" />' -f (& $escape $PackageName), (& $escape $Publisher), $version.Package
    $written = [regex]::Replace($manifest, '<Identity [^>]*/>', { $identity }, 'Singleline')
    $written = [regex]::Replace($written, '<PublisherDisplayName>[^<]*</PublisherDisplayName>',
        { '<PublisherDisplayName>' + (& $escape $PublisherDisplayName) + '</PublisherDisplayName>' })
    if ($written -notlike "*$identity*") { throw 'Package.appxmanifest is missing an <Identity .../> element.' }
    $manifestFile = Join-Path $scratch 'Package.appxmanifest'
    [IO.File]::WriteAllText($manifestFile, $written, (New-Object Text.UTF8Encoding $false))

    # Use the host-native 64-bit MSBuild (see msbuild.ps1).
    $msbuild = & (Join-Path $PSScriptRoot 'msbuild.ps1')
    if (-not $msbuild) { throw 'MSBuild was not found. Install Visual Studio with C++ desktop tools.' }

    $packages = Join-Path $scratch 'msix\'
    Push-Location $PSScriptRoot
    try {
        & $msbuild NativeWarden.slnx -p:Configuration=Release "-p:Platform=$Platform" -p:NwPackaged=true `
            "-p:NwAppxManifest=$manifestFile" -p:GenerateAppxPackageOnBuild=true -p:AppxPackageSigningEnabled=false `
            -p:AppxBundle=Never -p:UapAppxPackageBuildMode=SideloadOnly "-p:AppxPackageDir=$packages" `
            -m -nologo -v:minimal
        if ($LASTEXITCODE -ne 0) { throw "MSIX package build failed (exit code $LASTEXITCODE)." }
    } finally {
        Pop-Location
    }
    # Ignore Microsoft's Windows App Runtime dependency packages under Dependencies\.
    $built = @(Get-ChildItem $packages -Recurse -Filter '*.msix' | Where-Object { $_.FullName -notlike '*\Dependencies\*' })
    if ($built.Count -ne 1) {
        throw "Expected 1 MSIX package under $packages, found $($built.Count): $(($built | ForEach-Object { $_.FullName.Substring($packages.Length) }) -join ', ')."
    }
    $package = Join-Path $OutDir "$name.msix"
    Copy-Item -LiteralPath $built[0].FullName -Destination $package -Force
    $made += $package
    if ($version.Major -eq 0) {
        Write-Warning "Microsoft Store rejects packages with major version 0 (this package is $($version.Package)). It can still be sideloaded."
    }
}

foreach ($file in $made) {
    if (-not (Test-Path $file)) { throw "Expected artifact not found: $file" }
    $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    '{0}  {1}  {2:N1} MB' -f $digest, (Split-Path -Leaf $file), ((Get-Item -LiteralPath $file).Length / 1MB)
}
