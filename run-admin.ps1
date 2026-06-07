# Ejecuta IP_Local COMO ADMINISTRADOR (necesario para el MITM de la Fase 2).
# Se auto-eleva si no estás en una consola de administrador.

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "Solicitando permisos de administrador…"
    Start-Process -FilePath "pwsh" -Verb RunAs -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`""
    exit
}

function Find-MingwBin {
    if (Get-Command dlltool.exe -ErrorAction SilentlyContinue) { return $null }
    $base = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages"
    if (Test-Path $base) {
        $bin = Get-ChildItem $base -Directory -Filter "BrechtSanders.WinLibs*" -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "mingw64\bin" } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($bin) { return $bin }
    }
    return $null
}

# Ya somos admin: configurar PATH para mingw-w64 y Npcap.
$mingw = Find-MingwBin
if ($mingw) { $env:PATH = "$mingw;$env:PATH" }
$npcap = "$env:WINDIR\System32\Npcap"
if (Test-Path $npcap) { $env:PATH = "$npcap;$env:PATH" }

Set-Location $PSScriptRoot
Write-Host "Compilando y ejecutando IP_Local (admin)…" -ForegroundColor Green
cargo run --release @args
