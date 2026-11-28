# check_app.ps1 CSV BIN: the firmware BIN fits app0 of the partition table
# CSV (build.bat etc., 2026-11). Prints the use; exit 1 when it does not fit.
param([string]$Csv, [string]$Bin, [string]$Layout)
$ErrorActionPreference = 'Stop'
$line = Get-Content -LiteralPath $Csv | Where-Object { $_ -match '^app0\s*,' } | Select-Object -First 1
if (-not $line) { Write-Host "No app0 in $Csv."; exit 1 }
$s = (($line -split ',')[4]).Trim()
$a0 = [Convert]::ToInt64($s.Substring(2), 16)
$fw = (Get-Item -LiteralPath $Bin).Length
if ($fw -gt $a0) { Write-Host ("The firmware ({0} bytes) does not fit app0 of layout {1} ({2} bytes)." -f $fw, $Layout, $a0); exit 1 }
Write-Host ("Layout {0}: the firmware takes {1} of {2} bytes of app0 ({3}%)." -f $Layout, $fw, $a0, [int]($fw * 100 / $a0))
exit 0
