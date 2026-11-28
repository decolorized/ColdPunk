# ColdPunk flash layout checks (2026-11) for the Windows scripts of a
# firmware folder (flash.bat, secure\flash.bat, secure-first-flash.bat): the
# same rules as layout.sh (see there and docs/flash_layouts.md).
#
#   layout.ps1 -Action probe -Esptool EXE [-Port COM5] [-Before no-reset] -App FILE
#       reads the flash size (flash-id) and the table at 0x8000 of a chip in
#       the normal download mode, then decides as -Mode full
#   layout.ps1 -Action ask -Mode app|full -App FILE
#       a secured chip: the flash size and the table are typed from
#       Settings -> About on the device
# Exit code 0: go on; 1: refused or cancelled (the reason is printed).
param([string]$Action, [string]$Esptool, [string]$Port, [string]$Before = 'no-reset',
      [string]$Mode = 'full', [string]$App)
$ErrorActionPreference = 'Stop'

function Fail([string]$m) { Write-Host $m; exit 1 }

$Layouts = @{}
foreach ($l in Get-Content -LiteralPath (Join-Path $PSScriptRoot 'layouts.txt')) {
  if ($l.StartsWith('#') -or $l.Trim() -eq '') { continue }
  $f = $l -split '\s+'
  if ($f.Count -lt 9) { continue }
  $h = { param($v) if ($v -eq '-') { $null } else { [Convert]::ToInt64($v.Substring(2), 16) } }
  $Layouts[$f[0]] = @{ name = $f[0]; mb = [int]$f[1]; ab = [int]$f[2];
    a0o = (& $h $f[3]); a0s = (& $h $f[4]); a1o = (& $h $f[5]); a1s = (& $h $f[6]);
    so = (& $h $f[7]); ss = (& $h $f[8]) }
}
$lt = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'layout.txt') | Where-Object { $_ -match '^LAYOUT=' } | Select-Object -First 1
if (-not $lt) { Fail 'layout.txt missing from this folder' }
$New = $Layouts[($lt -replace '^LAYOUT=', '').Trim()]
if (-not $New) { Fail 'layout.txt names no known layout' }

# The table in a 0xC00 byte dump: CUR = name, 'blank' or 'unknown'; StOff/StSize.
function Identify([byte[]]$b) {
  $r = @{ cur = 'unknown'; so = $null; ss = $null }
  if ($b[0] -eq 0xFF -and $b[1] -eq 0xFF) { $r.cur = 'blank'; return $r }
  $parts = @()
  for ($e = 0; $e + 32 -le $b.Length; $e += 32) {
    if ($b[$e] -ne 0xAA -or $b[$e + 1] -ne 0x50) { break }
    $lbl = ''
    for ($k = 12; $k -lt 28; $k++) { if ($b[$e + $k] -eq 0) { break }; $lbl += [char]$b[$e + $k] }
    $parts += ('{0} {1} {2}' -f $lbl, [BitConverter]::ToUInt32($b, $e + 4), [BitConverter]::ToUInt32($b, $e + 8))
    if ($lbl -eq 'storage') { $r.so = [int64][BitConverter]::ToUInt32($b, $e + 4); $r.ss = [int64][BitConverter]::ToUInt32($b, $e + 8) }
  }
  foreach ($L in $Layouts.Values) {
    $want = @('nvs 36864 20480', 'otadata 57344 8192', ('app0 {0} {1}' -f $L.a0o, $L.a0s), ('storage {0} {1}' -f $L.so, $L.ss))
    if ($L.a1o -ne $null) { $want += ('app1 {0} {1}' -f $L.a1o, $L.a1s) }
    if ((($parts | Sort-Object) -join '|') -eq (($want | Sort-Object) -join '|')) { $r.cur = $L.name; break }
  }
  return $r
}

function Confirm([string]$m) {
  Write-Host ''
  Write-Host $m
  $a = Read-Host 'Type YES to go on'
  if ($a -cne 'YES') { Fail 'Cancelled, nothing was written.' }
}

function Overlap($a, $an, $b, $bn) { return ($a -lt $b + $bn) -and ($b -lt $a + $an) }

function Decide([string]$mode, [int]$board, $cur, [string]$app) {
  $size = (Get-Item -LiteralPath $app).Length
  $abtxt = ''; if ($New.ab -eq 1) { $abtxt = ', two firmware slots' }
  Write-Host ("Board: {0} MB flash. This folder: layout {1} ({2} MB{3}). On the board: table {4}." -f $board, $New.name, $New.mb, $abtxt, $cur.cur)
  if ($New.mb -gt $board) {
    $s = '4ab'; if ($board -ge 8) { $s = '8ab' }
    Fail ("This firmware is built for {0} MB, the board has {1} MB: it would not start. Build the layout for {1} MB (e.g. build.bat release {2})." -f $New.mb, $board, $s)
  }
  if ($New.mb -lt $board) {
    $s = '8ab'; if ($board -ge 16) { $s = '16' }
    Fail ("This firmware is built for {0} MB, the board has {1} MB. Not written: on this board build the {1} MB layout ({2}); it also moves wallets of a smaller layout." -f $New.mb, $board, $s)
  }
  if ($size -gt $New.a0s) { Fail ("The firmware ({0} bytes) does not fit app0 of layout {1}." -f $size, $New.name) }
  if ($mode -eq 'app') {
    $C = $Layouts[$cur.cur]
    if (-not $C) { Fail "The table on the board is not a known layout: write it with 'full'." }
    if ($size -gt $C.a0s) { Fail ("The firmware ({0} bytes) does not fit app0 of the board's table {1}: use 'full'." -f $size, $C.name) }
    if ($C.name -ne $New.name) { Write-Host ("Note: the table on the board stays {0} (this folder: {1}). 'full' writes the new one." -f $C.name, $New.name) }
    return
  }
  if ($cur.cur -eq 'blank') { Write-Host 'Empty board: everything is written.'; return }
  if ($cur.cur -eq $New.name) { return }
  if ($cur.so -eq $null) {
    Confirm "The table on the board is unknown and has no 'storage' partition.`nWhatever the board holds outside NVS may be overwritten."
    return
  }
  if ($cur.so -eq $New.so) {
    if ($New.ss -lt $cur.ss) { Fail ("Layout {0} has a SMALLER storage than the board's table {1} at the same place: the wallets would not mount. Not written." -f $New.name, $cur.cur) }
    Confirm ("The partition table changes: {0} -> {1}. The wallets stay where they are`n(the storage keeps its place; it only grows). If the power fails while`nwriting, flash again by cable." -f $cur.cur, $New.name)
    return
  }
  if (Overlap $cur.so $cur.ss $New.so $New.ss) { Fail ("Layout {0} puts its storage over the wallets of the board's table {1}. Not written: flash layout {1}, or move the seeds to paper and erase the board consciously." -f $New.name, $cur.cur) }
  if (Overlap $cur.so $cur.ss 65536 $size) { Fail ("The firmware would be written over the wallets of the board's table {0}. Not written." -f $cur.cur) }
  Confirm ("The partition table changes: {0} -> {1} and the storage moves.`nThe firmware copies the wallets to the new place at its first start and`nchecks them (if they fit this layout's accounts; otherwise it stops and`nformats nothing). Have the seeds of every wallet on paper." -f $cur.cur, $New.name)
}

function AskBoard() {
  $b = Read-Host 'Flash size of the board in MB (Settings -> About: "flash N MB"; 16, 8 or 4)'
  if ($b -notin @('16', '8', '4')) { Fail "Unknown flash size '$b'." }
  return [int]$b
}

switch ($Action) {
  'probe' {
    # Native tools write notes to stderr: not an error here.
    $ErrorActionPreference = 'Continue'
    if (Test-Path -LiteralPath $Esptool) { $Esptool = (Resolve-Path -LiteralPath $Esptool).Path }
    $pa = @(); if ($Port) { $pa = @('--port', $Port) }
    $out = & $Esptool --chip esp32s3 @pa --before $Before --after no-reset flash-id 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Fail 'Cannot talk to the board (port? BOOT button?).' }
    $board = 0
    if ($out -match 'Detected flash size:\s*(\d+)\s*MB') { $board = [int]$Matches[1] }
    else { Write-Host 'esptool did not report the flash size.'; $board = AskBoard }
    $tmp = [IO.Path]::GetTempFileName()
    & $Esptool --chip esp32s3 @pa --before no-reset --after no-reset read-flash 0x8000 0xC00 $tmp *> $null
    if ($LASTEXITCODE -ne 0) { Remove-Item $tmp; Fail 'Cannot read the partition table.' }
    $bytes = [IO.File]::ReadAllBytes($tmp); Remove-Item $tmp
    Decide 'full' $board (Identify $bytes) $App
  }
  'ask' {
    $board = AskBoard
    $t = Read-Host 'Partition table on the device (Settings -> About: "table ..."; Enter: 8, as 0.3.6 and older)'
    if ($t -eq '') { $t = '8' }
    $C = $Layouts[$t]
    if (-not $C) { Fail "Unknown table '$t' (16, 8ab, 8, 4ab or 4)." }
    Decide $Mode $board @{ cur = $C.name; so = $C.so; ss = $C.ss } $App
  }
  default { Fail 'layout.ps1: -Action probe or ask' }
}
exit 0
