param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('get', 'enable', 'disable', 'restore')]
  [string]$Action,
  [string]$Server = '',
  [string]$Bypass = ''
)

$ErrorActionPreference = 'Stop'
$regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class WinINetHelper {
  [DllImport("wininet.dll", SetLastError = true)]
  public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
  public static void Refresh() {
    InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
    InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
  }
}
"@

if ($Action -eq 'get') {
  $item = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
  $out = @{
    enable = [bool]($item.ProxyEnable -eq 1)
    server = [string]($item.ProxyServer)
    bypass = [string]($item.ProxyOverride)
  }
  $out | ConvertTo-Json -Compress
} elseif ($Action -eq 'enable') {
  Set-ItemProperty -Path $regPath -Name ProxyEnable -Type DWord -Value 1
  Set-ItemProperty -Path $regPath -Name ProxyServer -Type String -Value $Server
  if ($Bypass) {
    Set-ItemProperty -Path $regPath -Name ProxyOverride -Type String -Value $Bypass
  }
  [WinINetHelper]::Refresh()
  'ok'
} elseif ($Action -eq 'disable') {
  Set-ItemProperty -Path $regPath -Name ProxyEnable -Type DWord -Value 0
  [WinINetHelper]::Refresh()
  'ok'
} elseif ($Action -eq 'restore') {
  $enableVal = if ($Server -eq '__DISABLED__') { 0 } else { 1 }
  Set-ItemProperty -Path $regPath -Name ProxyEnable -Type DWord -Value $enableVal
  if ($Server -and $Server -ne '__DISABLED__' -and $Server -ne '__KEEP__') {
    Set-ItemProperty -Path $regPath -Name ProxyServer -Type String -Value $Server
  }
  if ($Bypass -and $Bypass -ne '__KEEP__') {
    Set-ItemProperty -Path $regPath -Name ProxyOverride -Type String -Value $Bypass
  }
  [WinINetHelper]::Refresh()
  'ok'
}
