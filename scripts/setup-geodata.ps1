param(
    [string]$OutDir = "",
    [string]$GeoIpUrl = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    [string]$GeoSiteUrl = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot "bin"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$headers = @{ "User-Agent" = "URAether-setup" }

function Download-Dat([string]$Url, [string]$DestName) {
    $dest = Join-Path $OutDir $DestName
    $tmp = "$dest.tmp"
    Write-Host "[*] Downloading $DestName from $Url ..."
    Invoke-WebRequest -Headers $headers -Uri $Url -OutFile $tmp
    $item = Get-Item $tmp
    if ($item.Length -le 0) {
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
        throw "Downloaded $DestName is empty"
    }
    Move-Item -Force $tmp $dest
    $sizeMb = [math]::Round((Get-Item $dest).Length / 1MB, 2)
    Write-Host "[+] Installed ${DestName}: $dest ($sizeMb MB)"
}

Download-Dat -Url $GeoIpUrl -DestName "geoip.dat"
Download-Dat -Url $GeoSiteUrl -DestName "geosite.dat"
exit 0
