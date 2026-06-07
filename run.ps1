# Compila y ejecuta IP_Local.
# Localiza mingw-w64 (WinLibs) y Npcap y los añade al PATH para el toolchain GNU.

function Find-MingwBin {
    # 1) Si ya está en el PATH, no hace falta nada.
    if (Get-Command dlltool.exe -ErrorAction SilentlyContinue) { return $null }
    # 2) Buscar la instalación de WinLibs hecha con winget (cualquier usuario/variante).
    $base = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages"
    if (Test-Path $base) {
        $bin = Get-ChildItem $base -Directory -Filter "BrechtSanders.WinLibs*" -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "mingw64\bin" } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($bin) { return $bin }
    }
    return $null
}

$mingw = Find-MingwBin
if ($mingw) {
    $env:PATH = "$mingw;$env:PATH"
} elseif (-not (Get-Command dlltool.exe -ErrorAction SilentlyContinue)) {
    Write-Warning "No se encontró mingw-w64. Instálalo con: winget install BrechtSanders.WinLibs.POSIX.UCRT --scope user"
}

# Npcap: sus DLLs (wpcap.dll/Packet.dll) viven en System32\Npcap, fuera del PATH.
$npcap = "$env:WINDIR\System32\Npcap"
if (Test-Path $npcap) { $env:PATH = "$npcap;$env:PATH" }

Set-Location $PSScriptRoot
cargo run --release @args
