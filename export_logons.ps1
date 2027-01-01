#Requires -RunAsAdministrator

$csv = Join-Path $PSScriptRoot "logons.csv"
$events = Get-WinEvent -FilterHashTable @{LogName="Security"; Id=4624,4625,4720,4732} -MaxEvents 5000 

$rows = foreach ($e in $events) {
  $p = $e.Properties 
  $user = $p[0].Value
  if ($e.Id -eq 4624 -or $e.Id -eq 4625) { $user = $p[5].Value }
  if ($e.Id -eq 4732) { $user = $p[1].Value }
  $group = ""
  if ($e.Id -eq 4732) { $group = $p[2].Value }
  $ip = ""
  if ($e.Id -eq 4624) { $ip = $p[18].Value }
  if ($e.Id -eq 4625) {$ip = $p[19].Value }
  [pscustomobject]@{ Time = $e.TimeCreated.ToString("s"); Id = $e.Id; User = $user; Group = $group;IP = $ip }
  }

  $rows | Export-Csv $csv -NoTypeInformation
  echo "Saved $($rows.Count) events to $csv"
  python (Join-Path $PSScriptRoot "identity_log_analyzer.py")
