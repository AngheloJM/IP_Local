# Compila y ejecuta IP_Local.
# Añade mingw-w64 (WinLibs) al PATH para que el toolchain GNU encuentre dlltool/gcc.

$mingw = "C:\Users\aj.montalvo\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin"
if (Test-Path $mingw) {
    $env:PATH = "$mingw;$env:PATH"
} else {
    Write-Warning "No se encontró mingw-w64 en $mingw. Ajusta la ruta en run.ps1."
}

# Npcap: sus DLLs (wpcap.dll/Packet.dll) viven en System32\Npcap, fuera del PATH.
$npcap = "C:\Windows\System32\Npcap"
if (Test-Path $npcap) { $env:PATH = "$npcap;$env:PATH" }

Set-Location $PSScriptRoot
cargo run --release @args
