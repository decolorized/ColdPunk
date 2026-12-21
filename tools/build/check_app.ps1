# check_app.ps1 CSV BIN: the firmware BIN fits app0 of the partition table
# CSV (build.bat etc., 2026-11). Prints the use; exit 1 when it does not fit.
# 2026-12-21 (0.3.52): also the image's app description (esp_app_desc_t right after the
# first segment header, src/hal/app_desc_esp32.c) must carry
# MW_FIRMWARE_VERSION of src/config/app_config.h as its version - what the
# web flasher and esptool show as the firmware on the board.
param([string]$Csv, [string]$Bin, [string]$Layout)
$ErrorActionPreference = 'Stop'
$line = Get-Content -LiteralPath $Csv | Where-Object { $_ -match '^app0\s*,' } | Select-Object -First 1
if (-not $line) { Write-Host "No app0 in $Csv."; exit 1 }
$s = (($line -split ',')[4]).Trim()
$a0 = [Convert]::ToInt64($s.Substring(2), 16)
$fw = (Get-Item -LiteralPath $Bin).Length
if ($fw -gt $a0) { Write-Host ("The firmware ({0} bytes) does not fit app0 of layout {1} ({2} bytes)." -f $fw, $Layout, $a0); exit 1 }
Write-Host ("Layout {0}: the firmware takes {1} of {2} bytes of app0 ({3}%)." -f $Layout, $fw, $a0, [int]($fw * 100 / $a0))

# The version in the image (offset 0x20: magic 0xABCD5432, 0x30: version[32]).
$cfg = Join-Path $PSScriptRoot '..\..\src\config\app_config.h'
$want = $null
foreach ($l in Get-Content -LiteralPath $cfg) {
    if ($l -match '^\s*#define\s+MW_FIRMWARE_VERSION\s+"([^"]*)"') { $want = $Matches[1]; break }
}
if (-not $want) { Write-Host "No MW_FIRMWARE_VERSION in $cfg."; exit 1 }
$fs = [System.IO.File]::OpenRead($Bin)
try {
    $head = New-Object byte[] 0x50
    $n = $fs.Read($head, 0, $head.Length)
} finally { $fs.Close() }
if ($n -lt 0x50 -or [BitConverter]::ToUInt32($head, 0x20) -ne 0xABCD5432) {
    Write-Host "No app description at the start of $Bin."; exit 1
}
$end = 0x30
while ($end -lt 0x50 -and $head[$end] -ne 0) { $end++ }
$got = [System.Text.Encoding]::ASCII.GetString($head, 0x30, $end - 0x30)
if ($got -ne $want) {
    Write-Host ("The image says version ""{0}"", app_config.h says ""{1}"" (src\hal\app_desc_esp32.c not linked first?)." -f $got, $want)
    exit 1
}
Write-Host ("Version in the image: {0}" -f $got)
exit 0
