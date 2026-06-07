# Ejecuta IP_Local COMO ADMINISTRADOR (necesario para el MITM de la Fase 2).
# Se auto-eleva si no estás en una consola de administrador.

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "Solicitando permisos de administrador…"
    Start-Process -FilePath "pwsh" -Verb RunAs -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`""
    exit
}

# Ya somos admin: configurar PATH para mingw-w64 y Npcap.
$mingw = "C:\Users\aj.montalvo\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin"
if (Test-Path $mingw) { $env:PATH = "$mingw;$env:PATH" }
$npcap = "C:\Windows\System32\Npcap"
if (Test-Path $npcap) { $env:PATH = "$npcap;$env:PATH" }

Set-Location $PSScriptRoot
Write-Host "Compilando y ejecutando IP_Local (admin)…" -ForegroundColor Green
cargo run --release @args
