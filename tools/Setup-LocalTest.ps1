# Test local : host + viewer sur la même machine (identités séparées)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$exe = "$root\target\release\rdx.exe"
$t = "$root\target\localtest"
Remove-Item -Recurse -Force $t -ErrorAction SilentlyContinue
$env:RDX_DIR = "$t\viewer"; $vk = (& $exe init)[-1]
$env:RDX_DIR = "$t\host";   $hk = (& $exe init)[-1]
$out = & $exe setup-host $vk "127.0.0.1:47800"
$secret = ($out | Select-String 'saisie manuelle : (\w+)').Matches[0].Groups[1].Value
$env:RDX_DIR = "$t\viewer"; & $exe setup-viewer $hk 47800 | Out-Null
"Secret TOTP de test : $secret"
