# Test UDP sortant + type de NAT (STUN). Sans admin.
function Invoke-Stun($server, $port, $udp) {
    $ip = [System.Net.Dns]::GetHostAddresses($server) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
    $ep = New-Object System.Net.IPEndPoint($ip, $port)
    $req = New-Object byte[] 20
    $req[0]=0; $req[1]=1; $req[4]=0x21; $req[5]=0x12; $req[6]=0xA4; $req[7]=0x42
    (New-Object Random).NextBytes([byte[]]($tid = New-Object byte[] 12)); [Array]::Copy($tid,0,$req,8,12)
    $udp.Send($req, 20, $ep) | Out-Null
    try { $r = $udp.Receive([ref]$ep) } catch { return $null }
    $i = 20
    while ($i + 4 -le $r.Length) {
        $t = $r[$i]*256 + $r[$i+1]; $l = $r[$i+2]*256 + $r[$i+3]
        if ($t -eq 0x0020) {
            $p = ($r[$i+6] * 256 + $r[$i+7]) -bxor 0x2112
            $a = (0..3 | ForEach-Object { $r[$i+8+$_] -bxor $req[4+$_] }) -join '.'
            return "$a`:$p"
        }
        $i += 4 + $l + ((4 - $l % 4) % 4)
    }
    return $null
}
$udp = New-Object System.Net.Sockets.UdpClient(0)
$udp.Client.ReceiveTimeout = 3000
$servers = @(@('stun.l.google.com',19302), @('stun1.l.google.com',19302), @('stun.cloudflare.com',3478))
$res = @()
foreach ($s in $servers) {
    $m = Invoke-Stun $s[0] $s[1] $udp
    "{0}:{1} -> {2}" -f $s[0], $s[1], $(if ($m) { $m } else { 'PAS DE REPONSE (UDP bloque ?)' })
    if ($m) { $res += $m }
}
if ($res.Count -eq 0) { "RESULTAT: UDP sortant BLOQUE" }
elseif (($res | Select-Object -Unique).Count -eq 1) { "RESULTAT: UDP OK, NAT 'cone' (hole punching probable)" }
else { "RESULTAT: UDP OK mais NAT SYMETRIQUE (hole punching difficile -> relais)" }
