$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$cargoBin = "$env:USERPROFILE\.cargo\bin"
$mingwBin = "$env:LOCALAPPDATA\Programs\winlibs\mingw64\bin"
function Ok($m) { Write-Host "[OK]   $m" -ForegroundColor Green }
function Do_($m) { Write-Host "[...]  $m" -ForegroundColor Yellow }

# 1. Rust (rustup, cible GNU)
if (Test-Path "$cargoBin\cargo.exe") { Ok "Rust deja installe" }
else {
    Do_ "Installation de Rust (dans ton profil, sans admin)"
    $p = "$env:TEMP\rustup-init.exe"
    Invoke-WebRequest https://win.rustup.rs/x86_64 -OutFile $p -UseBasicParsing
    & $p -y --default-host x86_64-pc-windows-gnu --default-toolchain stable --profile minimal
    if ($LASTEXITCODE) { throw "echec rustup" }
}
$env:Path = "$cargoBin;$mingwBin;$env:Path"
& rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal | Out-Null
& rustup default stable-x86_64-pc-windows-gnu | Out-Null
Ok "Toolchain GNU active : $(rustc --version)"

# 2. MinGW portable (dlltool)
if (Test-Path "$mingwBin\dlltool.exe") { Ok "MinGW deja installe" }
else {
    Do_ "Telechargement de MinGW portable (~250 Mo)"
    $r = Invoke-RestMethod https://api.github.com/repos/brechtsanders/winlibs_mingw/releases/latest
    $a = $r.assets | Where-Object { $_.name -match 'x86_64.*ucrt.*\.zip$' -and $_.name -notmatch 'llvm' } | Select-Object -First 1
    $z = "$env:TEMP\mingw.zip"
    Invoke-WebRequest $a.browser_download_url -OutFile $z -UseBasicParsing
    Expand-Archive $z "$env:LOCALAPPDATA\Programs\winlibs" -Force
    Remove-Item $z
    Ok "MinGW installe"
}

# 3. PATH utilisateur (pour les prochaines consoles)
$up = [Environment]::GetEnvironmentVariable('Path', 'User')
foreach ($d in $cargoBin, $mingwBin) { if ($up -notlike "*$d*") { $up = "$d;$up" } }
[Environment]::SetEnvironmentVariable('Path', $up, 'User')
Ok "PATH utilisateur a jour"

# 4. Compilation
Do_ "Compilation de RDX"
Push-Location $root
cmd /c "cargo build --release 2>&1"
$code = $LASTEXITCODE
Pop-Location
if ($code) { throw "echec de compilation" }
Stop-Process -Name rdx -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Copy-Item "$root\target\release\rdx.exe" "$root\rdx.exe" -Force
Ok "rdx.exe pret : $root\rdx.exe"

# 5. Infos utiles pour la box
$ip = (Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1)
Write-Host ""
Write-Host "IP locale de ce PC : $($ip.IPv4Address.IPAddress)   (passerelle/box : $($ip.IPv4DefaultGateway.NextHop))"
Write-Host "Etape suivante : voir docs\RESEAU.md"
