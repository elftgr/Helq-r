# HELQ-R'ı bu bilgisayarda çalıştırıp telefondan HTTPS ile açılabilir hale getirir.
# Kullanım: proje klasöründe PowerShell açın ve  .\telefon-baslat.ps1  yazın.
# Gerekenler: .NET 8 SDK ve cloudflared (bir kez:  winget install --id Cloudflare.cloudflared )

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    Write-Host "cloudflared bulunamadı. Önce şunu çalıştırın, sonra PowerShell'i kapatıp açın:" -ForegroundColor Yellow
    Write-Host "  winget install --id Cloudflare.cloudflared" -ForegroundColor Cyan
    exit 1
}

Write-Host "1/3 HELQ-R sunucusu başlatılıyor..." -ForegroundColor Cyan
$api = Start-Process dotnet -ArgumentList @("run", "--project", "src/QRGuard.Api", "-c", "Release", "--", "--no-browser", "--urls", "http://localhost:5050") -PassThru -WindowStyle Minimized

$ready = $false
for ($i = 0; $i -lt 90; $i++) {
    Start-Sleep -Seconds 2
    try { Invoke-WebRequest "http://localhost:5050/api/health" -UseBasicParsing -TimeoutSec 2 | Out-Null; $ready = $true; break } catch { }
}
if (-not $ready) { Write-Host "Sunucu açılmadı. 'dotnet run --project src/QRGuard.Api' ile hatayı görün." -ForegroundColor Red; exit 1 }

Write-Host "2/3 Güvenli (HTTPS) bağlantı açılıyor..." -ForegroundColor Cyan
$log = Join-Path $env:TEMP "helqr-tunnel.log"
Remove-Item $log -ErrorAction SilentlyContinue
$tunnel = Start-Process cloudflared -ArgumentList @("tunnel", "--no-autoupdate", "--url", "http://localhost:5050", "--logfile", $log) -PassThru -WindowStyle Minimized

$url = $null
for ($i = 0; $i -lt 60 -and -not $url; $i++) {
    Start-Sleep -Seconds 1
    if (Test-Path $log) {
        $m = Select-String -Path $log -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" | Select-Object -First 1
        if ($m) { $url = $m.Matches[0].Value }
    }
}
if (-not $url) { Write-Host "HTTPS adresi alınamadı. İnternet bağlantısını (ya da telefonun hotspot'unu) deneyin." -ForegroundColor Red; Stop-Process $api.Id -ErrorAction SilentlyContinue; exit 1 }

Write-Host "3/3 Hazır!" -ForegroundColor Green
Write-Host ""
Write-Host "  Telefon adresi: $url" -ForegroundColor Green
Write-Host ""
Write-Host "Açılan sayfadaki QR kodu telefonun kamerasıyla okutun."
Start-Process "http://localhost:5050/baglan.html?u=$([uri]::EscapeDataString($url + '/'))"

Write-Host "Kapatmak için Enter'a basın (sunucu ve bağlantı birlikte kapanır)."
[void][Console]::ReadLine()
Stop-Process $tunnel.Id -ErrorAction SilentlyContinue
Stop-Process $api.Id -ErrorAction SilentlyContinue
Get-Process QRGuard.Api -ErrorAction SilentlyContinue | Stop-Process -ErrorAction SilentlyContinue
