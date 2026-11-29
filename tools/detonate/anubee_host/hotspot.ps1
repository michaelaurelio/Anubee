# Start/stop the Windows Mobile Hotspot, sharing from the unplugged "Ethernet" port (so it leads nowhere).
param([string]$Action = "start")
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($op, $type) { $t = $asTask.MakeGenericMethod($type).Invoke($null, @($op)); $t.Wait(-1) | Out-Null; $t.Result }
$ni = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
$src = $ni::GetConnectionProfiles() | Where-Object { $_.ProfileName -eq 'Ethernet' }
# the shared profile must not reach the internet: one "uplink: <level>" line per matching profile
function Get-UplinkLevel { param($p) @($p) | ForEach-Object { "uplink: $($_.GetNetworkConnectivityLevel())" } }
if ($Action -eq 'uplink') { if ($src) { Get-UplinkLevel $src } else { "uplink: noprofile" }; exit }
$m = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime]::CreateFromConnectionProfile($src)
$rt = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]
if ($Action -eq 'stop') { $r = Await ($m.StopTetheringAsync()) $rt } else { $r = Await ($m.StartTetheringAsync()) $rt }
"$Action : $($r.Status) $($r.AdditionalErrorMessage)"
"state: $($m.TetheringOperationalState)"
Start-Sleep 3
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.137.*' } | ForEach-Object { "$($_.InterfaceAlias) $($_.IPAddress)" }
