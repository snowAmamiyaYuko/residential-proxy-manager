param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('get', 'enable', 'disable', 'restore')]
  [string]$Action,
  [string]$Enable = '',
  [string]$Server = '',
  [string]$Bypass = '',
  [switch]$ClearServer,
  [switch]$ClearBypass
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
  $hasServer = $null -ne $item -and ($item.PSObject.Properties.Name -contains 'ProxyServer')
  $hasBypass = $null -ne $item -and ($item.PSObject.Properties.Name -contains 'ProxyOverride')
  $out = @{
    enable = [bool]($null -ne $item -and $item.ProxyEnable -eq 1)
    server = if ($hasServer) { [string]($item.ProxyServer) } else { '' }
    bypass = if ($hasBypass) { [string]($item.ProxyOverride) } else { '' }
    hasServer = [bool]$hasServer
    hasBypass = [bool]$hasBypass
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
  $enableVal = if ($Enable -eq '1') { 1 } else { 0 }
  Set-ItemProperty -Path $regPath -Name ProxyEnable -Type DWord -Value $enableVal
  if ($ClearServer) {
    Remove-ItemProperty -Path $regPath -Name ProxyServer -ErrorAction SilentlyContinue
  } elseif ($Server -ne '__KEEP__') {
    Set-ItemProperty -Path $regPath -Name ProxyServer -Type String -Value $Server
  }
  if ($ClearBypass) {
    Remove-ItemProperty -Path $regPath -Name ProxyOverride -ErrorAction SilentlyContinue
  } elseif ($Bypass -ne '__KEEP__') {
    Set-ItemProperty -Path $regPath -Name ProxyOverride -Type String -Value $Bypass
  }
  [WinINetHelper]::Refresh()
  'ok'
}
