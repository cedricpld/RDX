param([string]$Secret)
# Calcule le code TOTP courant (test uniquement)
$alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bits = ''
foreach ($c in $Secret.ToCharArray()) { $bits += [Convert]::ToString($alpha.IndexOf($c), 2).PadLeft(5, '0') }
$key = for ($i = 0; $i + 8 -le $bits.Length; $i += 8) { [Convert]::ToByte($bits.Substring($i, 8), 2) }
$ctr = [BitConverter]::GetBytes([int64][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() / 30)); [Array]::Reverse($ctr)
$h = (New-Object Security.Cryptography.HMACSHA1(,[byte[]]$key)).ComputeHash($ctr)
$o = $h[19] -band 0xF
$v = (([int]$h[$o] -band 0x7F) -shl 24) -bor ([int]$h[$o+1] -shl 16) -bor ([int]$h[$o+2] -shl 8) -bor [int]$h[$o+3]
($v % 1000000).ToString('000000')
