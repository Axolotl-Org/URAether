param(
    [switch]$ForceDownloadAether,
    [switch]$SkipUrNetwork,
    [switch]$SkipGeoData,
    [switch]$UrNetworkFromSource,
    [switch]$NoDownload,
    [string]$OutputName = "URAether-windows-x64.exe"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$guiDir = Join-Path $repoRoot "gui"
$tauriDir = Join-Path $guiDir "src-tauri"
$binDir = Join-Path $repoRoot "bin"
$distDir = Join-Path $repoRoot "dist"

New-Item -ItemType Directory -Force -Path $binDir, $distDir | Out-Null

# 1. Fetch unmodified upstream CluvexStudio/Aether release binary
$aetherExe = Join-Path $binDir "aether.exe"
if (-not $NoDownload -and ($ForceDownloadAether -or -not (Test-Path $aetherExe))) {
    Write-Host "[*] Pulling latest upstream CluvexStudio/Aether binary..."
    $global:LASTEXITCODE = 0
    & (Join-Path $PSScriptRoot "setup-aether.ps1") -OutDir $binDir
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "Failed to fetch upstream aether.exe" }
}
if (-not (Test-Path $aetherExe)) {
    if ($NoDownload) {
        throw "Missing $aetherExe (pre-download it into bin/ before running with -NoDownload)"
    }
    throw "Missing $aetherExe"
}

# 2. Fetch (or build) upstream URNetwork SOCKS5 proxy binary
$urnetExe = Join-Path $binDir "urnetwork-proxy-socks.exe"
if (-not $NoDownload -and -not $SkipUrNetwork -and -not (Test-Path $urnetExe)) {
    $setupScript = Join-Path $PSScriptRoot "setup-urnetwork.ps1"
    if ($UrNetworkFromSource) {
        Write-Host "[*] Building urnetwork-proxy-socks.exe from source..."
        $global:LASTEXITCODE = 0
        & $setupScript -FromSource -OutDir $binDir
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "Failed to build urnetwork-proxy-socks.exe from source" }
    } else {
        Write-Host "[*] Fetching urnetwork-proxy-socks.exe from latest release..."
        try {
            $global:LASTEXITCODE = 0
            & $setupScript -OutDir $binDir
            if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "Release download failed" }
        } catch {
            Write-Warning "Prebuilt download unavailable ($_); falling back to -FromSource..."
            $global:LASTEXITCODE = 0
            & $setupScript -FromSource -OutDir $binDir
            if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "Failed to build urnetwork-proxy-socks.exe from source" }
        }
    }
}

# 2.5 Fetch GeoIP / GeoSite data files (Loyalsoldier/v2ray-rules-dat)
$geoipDat = Join-Path $binDir "geoip.dat"
$geositeDat = Join-Path $binDir "geosite.dat"
if (-not $NoDownload -and -not $SkipGeoData -and (-not (Test-Path $geoipDat) -or -not (Test-Path $geositeDat))) {
    Write-Host "[*] Fetching geoip.dat and geosite.dat..."
    try {
        $global:LASTEXITCODE = 0
        & (Join-Path $PSScriptRoot "setup-geodata.ps1") -OutDir $binDir
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "GeoData download failed" }
    } catch {
        Write-Warning "GeoData download unavailable ($_); continuing with built-in fallback"
    }
}

# 3. Build GUI frontend
Write-Host "[*] Building GUI frontend..."
Push-Location $guiDir
try {
    if (-not (Test-Path (Join-Path $guiDir "node_modules"))) {
        npm ci
        if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "GUI frontend build failed" }
} finally {
    Pop-Location
}

# 4. Build standalone single-file Tauri executable with embedded upstream binaries
Write-Host "[*] Building single-file URAether GUI with bundled upstream binaries..."
$env:URAETHER_EMBED_BINS = "1"
$env:URAETHER_BUNDLE_AETHER = $aetherExe
if (Test-Path $urnetExe) {
    $env:URAETHER_BUNDLE_URNETWORK = $urnetExe
    Write-Host "[*] Embedding upstream aether.exe + urnetwork-proxy-socks.exe"
} else {
    Remove-Item Env:URAETHER_BUNDLE_URNETWORK -ErrorAction SilentlyContinue
    Write-Warning "urnetwork-proxy-socks.exe not found; embedding aether.exe only"
}
if (Test-Path $geoipDat) {
    $env:URAETHER_BUNDLE_GEOIP = $geoipDat
    Write-Host "[*] Embedding geoip.dat"
} else {
    Remove-Item Env:URAETHER_BUNDLE_GEOIP -ErrorAction SilentlyContinue
}
if (Test-Path $geositeDat) {
    $env:URAETHER_BUNDLE_GEOSITE = $geositeDat
    Write-Host "[*] Embedding geosite.dat"
} else {
    Remove-Item Env:URAETHER_BUNDLE_GEOSITE -ErrorAction SilentlyContinue
}

Push-Location $tauriDir
try {
    cargo build --release --features tauri/custom-protocol
    if ($LASTEXITCODE -ne 0) { throw "Single-file GUI release build failed" }
} finally {
    Pop-Location
    Remove-Item Env:URAETHER_EMBED_BINS -ErrorAction SilentlyContinue
    Remove-Item Env:URAETHER_BUNDLE_AETHER -ErrorAction SilentlyContinue
    Remove-Item Env:URAETHER_BUNDLE_URNETWORK -ErrorAction SilentlyContinue
    Remove-Item Env:URAETHER_BUNDLE_GEOIP -ErrorAction SilentlyContinue
    Remove-Item Env:URAETHER_BUNDLE_GEOSITE -ErrorAction SilentlyContinue
}

$builtExe = Join-Path $tauriDir "target\release\uraether-gui.exe"
if (-not (Test-Path $builtExe)) {
    throw "Expected output binary not found: $builtExe"
}

$outExe = Join-Path $distDir $OutputName
Copy-Item -Force $builtExe $outExe
$sizeMb = [math]::Round((Get-Item $outExe).Length / 1MB, 2)
$hash = (Get-FileHash -Algorithm SHA256 $outExe).Hash.ToLower()
$shaFile = "$outExe.sha256"
"$hash  $OutputName" | Set-Content -Path $shaFile -Encoding ascii

Write-Host "[+] Single-file executable ready: $outExe ($sizeMb MB)"
Write-Host "[+] SHA-256: $hash"
Write-Host "[+] Checksum file: $shaFile"
