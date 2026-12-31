param(
    [string]$OutDir = "",
    [string]$Tag = "latest"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot "bin"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$targetBin = Join-Path $OutDir "aether.exe"
$headers = @{ "User-Agent" = "URAether-setup" }
$token = if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) { $env:GITHUB_TOKEN } else { $env:GH_TOKEN }
if (-not [string]::IsNullOrWhiteSpace($token)) {
    $headers["Authorization"] = "Bearer $token"
}
$apiUrl = if ($Tag -eq "latest") {
    "https://api.github.com/repos/CluvexStudio/Aether/releases/latest"
} else {
    "https://api.github.com/repos/CluvexStudio/Aether/releases/tags/$Tag"
}

Write-Host "[*] Querying CluvexStudio/Aether release ($Tag) ..."
$release = Invoke-RestMethod -Headers $headers $apiUrl
$asset = $release.assets | Where-Object { $_.name -eq "aether-windows-x86_64.zip" } | Select-Object -First 1
if (-not $asset) {
    throw "Could not find aether-windows-x86_64.zip in release $($release.tag_name)"
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aether-dl-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
try {
    $zipPath = Join-Path $tmpDir $asset.name
    Write-Host "[*] Downloading $($asset.name) ($([math]::Round($asset.size / 1MB, 1)) MB) from $($release.tag_name) ..."
    Invoke-WebRequest -Headers $headers -Uri $asset.browser_download_url -OutFile $zipPath

    Write-Host "[*] Extracting archive ..."
    Expand-Archive -Path $zipPath -DestinationPath $tmpDir -Force
    $found = Get-ChildItem -Path $tmpDir -Recurse -File -Filter "aether.exe" | Select-Object -First 1
    if (-not $found) {
        throw "aether.exe not found inside $($asset.name)"
    }

    Copy-Item -Force $found.FullName $targetBin
    $sizeMb = [math]::Round((Get-Item $targetBin).Length / 1MB, 2)
    Write-Host "[+] Installed upstream aether $($release.tag_name): $targetBin ($sizeMb MB)"
} finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}
exit 0
