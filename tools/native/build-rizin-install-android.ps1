param(
    [ValidateSet("arm64-v8a", "armeabi-v7a", "x86", "x86_64")]
    [string]$Abi = "arm64-v8a",
    [string]$CrossFile = "tools/toolchains/rizin-cross-aarch64.ini",
    [string]$Prefix = ""
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$VsShell = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\Launch-VsDevShell.ps1"
& $VsShell -Arch amd64 -HostArch amd64
if ($LASTEXITCODE -ne 0) { throw "Failed to initialize MSVC shell" }

Set-Location $Root
# Compatibility for historical CLI invocations that named a built-in template without its directory.
if ($CrossFile -in @("rizin-cross-aarch64.ini", "rizin-cross-armv7a.ini", "rizin-cross-i686.ini", "rizin-cross-x86_64.ini") -and
    -not (Test-Path -LiteralPath (Join-Path $Root $CrossFile))) {
    $CrossFile = Join-Path "tools/toolchains" $CrossFile
}
if (!$Prefix) { $Prefix = Join-Path $Root "rizin-install\$Abi" }
$BuildDir = Join-Path $Root "rizin-build\$Abi-install"
$MesonPrefix = $Prefix.Replace("\", "/")
if ($MesonPrefix -match "^([A-Za-z]):/(.*)$") {
    $MesonPrefix = "/$($Matches[1].ToLower())/$($Matches[2])"
}

foreach ($Destination in @($BuildDir, $Prefix)) {
    if (Test-Path -LiteralPath $Destination) {
        throw "Refusing to replace existing path: $Destination. Move it aside before rebuilding."
    }
}
New-Item -ItemType Directory -Path $BuildDir | Out-Null
New-Item -ItemType Directory -Path $Prefix | Out-Null

Write-Host "[build-rizin-install] prefix=$MesonPrefix"
meson setup $BuildDir "..\rizin-src" `
    --cross-file $CrossFile `
    --native-file tools/toolchains/rizin-native.ini `
    --prefix $MesonPrefix `
    --default-library shared `
    -Dblob=true `
    -Dstatic_runtime=false `
    -Duse_sys_capstone=disabled `
    -Ddebugger=true `
    -Denable_tests=false `
    -Denable_rz_test=false
if ($LASTEXITCODE -ne 0) { throw "Rizin meson setup failed" }

meson compile -C $BuildDir
if ($LASTEXITCODE -ne 0) { throw "Rizin compile failed" }

meson install -C $BuildDir
if ($LASTEXITCODE -ne 0) { throw "Rizin install failed" }

$Config = Join-Path $Prefix "lib\cmake\Rizin\RizinConfig.cmake"
if (!(Test-Path $Config)) { throw "RizinConfig.cmake was not installed at $Config" }
Write-Host "Rizin Android install SDK ready: $Prefix"
