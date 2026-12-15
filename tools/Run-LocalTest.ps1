# Lance host + viewer en local et affiche les logs après N secondes
param([int]$Seconds = 25)
$root = Split-Path $PSScriptRoot
$exe = "$root\target\release\rdx.exe"; $t = "$root\target\localtest"
$secret = (Get-Content "$t\secret.txt" -ErrorAction SilentlyContinue)
$code = & "$PSScriptRoot\Totp.ps1" $secret
Set-Content "$t\code.txt" "$code"
$env:RDX_DIR = "$t\host"
$h = Start-Process $exe -ArgumentList "host 0" -RedirectStandardOutput "$t\host.log" -RedirectStandardError "$t\host.err" -PassThru -WindowStyle Hidden
$env:RDX_DIR = "$t\viewer"
$v = Start-Process $exe -ArgumentList "view --windowed" -RedirectStandardInput "$t\code.txt" -RedirectStandardOutput "$t\viewer.log" -RedirectStandardError "$t\viewer.err" -PassThru
Start-Sleep $Seconds
"--- viewer"; Get-Content "$t\viewer.log", "$t\viewer.err"
"--- host"; Get-Content "$t\host.log", "$t\host.err"
"viewer alive: $(!$v.HasExited)"
Stop-Process -Id $h.Id, $v.Id -ErrorAction SilentlyContinue
