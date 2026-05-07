# UAC
$uac = Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System" | Select EnableLUA

# Firewall
$firewall = Get-NetFirewallProfile | Select Name, Enabled

# BitLocker
$bitlocker = Get-BitLockerVolume | Select MountPoint, ProtectionStatus

$result = @{
    uac = $uac
    firewall = $firewall
    bitlocker = $bitlocker
}

$result | ConvertTo-Json -Depth 5 | Out-File "coleta.json"