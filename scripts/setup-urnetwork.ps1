param(
    [switch]$FromSource,
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot "bin"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$targetBin = Join-Path $OutDir "urnetwork-proxy-socks.exe"

if ($FromSource) {
    Write-Host "[*] Building urnetwork-proxy-socks from source (requires Go)..."
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        throw "Go is not installed or not in PATH."
    }
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("urnet-build-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $repos = @("connect", "proxy", "glog", "quic-go", "userwireguard", "gvisor")
        foreach ($r in $repos) {
            Write-Host "[*] Cloning github.com/urnetwork/$r ..."
            git clone --depth 1 "https://github.com/urnetwork/$r.git" (Join-Path $tmp $r)
            if ($LASTEXITCODE -ne 0) { throw "Failed to clone urnetwork/$r" }
        }
        Push-Location (Join-Path $tmp "proxy\socks")
        try {
            go build -o $targetBin .
            if ($LASTEXITCODE -ne 0) { throw "go build failed" }
        } finally {
            Pop-Location
        }
        Write-Host "[+] Built $targetBin"
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
    exit 0
}

Write-Host "[*] Querying latest release of urnetwork/build ..."
$headers = @{ "User-Agent" = "URAether-setup" }
$token = if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) { $env:GITHUB_TOKEN } else { $env:GH_TOKEN }
if (-not [string]::IsNullOrWhiteSpace($token)) {
    $headers["Authorization"] = "Bearer $token"
}
$release = Invoke-RestMethod -Headers $headers "https://api.github.com/repos/urnetwork/build/releases/latest"
$asset = $release.assets | Where-Object { $_.name -match "^urnetwork-proxy-socks-.*\.tar\.gz$" } | Select-Object -First 1
if (-not $asset) {
    throw "Could not find urnetwork-proxy-socks archive in release $($release.tag_name). Re-run with -FromSource."
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("urnet-dl-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
try {
    $archive = Join-Path $tmpDir $asset.name
    Write-Host "[*] Downloading $($asset.name) ($([math]::Round($asset.size / 1MB, 1)) MB) ..."
    Invoke-WebRequest -Headers $headers -Uri $asset.browser_download_url -OutFile $archive

    Write-Host "[*] Extracting archive ..."
    tar -xzf $archive -C $tmpDir
    if ($LASTEXITCODE -ne 0) { throw "tar extraction failed" }

    $found = Get-ChildItem -Path $tmpDir -Recurse -File | Where-Object {
        $_.Name -match "windows" -and $_.Name -match "amd64" -and $_.Name -match "socks"
    } | Select-Object -First 1

    if (-not $found) {
        $found = Get-ChildItem -Path $tmpDir -Recurse -File -Filter "*.exe" | Select-Object -First 1
    }

    if (-not $found) {
        Write-Warning "No prebuilt Windows executable was found inside $($asset.name)."
        Write-Host "[*] Falling back to source build hint: run .\scripts\setup-urnetwork.ps1 -FromSource"
        exit 1
    }

    Copy-Item -Force $found.FullName $targetBin
    Write-Host "[+] Installed $targetBin"
} finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}
exit 0
