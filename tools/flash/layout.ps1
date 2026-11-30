# ColdPunk flash layout checks (2026-11) for the Windows scripts of a
# firmware folder (flash.bat, secure\flash.bat, secure-first-flash.bat): the
# same rules as layout.sh (see there and docs/flash_layouts.md).
#
#   layout.ps1 -Action probe -Esptool EXE [-Port COM5] [-Before no-reset] [-Baud N]
#              [-Kind plain|first] -App FILE
#       a chip that is not secured: its security state, flash size, table,
#       the firmware it runs and its storage, then decides as -Mode full
#       (-Kind first: for secure-first-flash, which locks the chip after)
#   layout.ps1 -Action secure -Esptool EXE [-Port COM5] [-Before no-reset]
#       a secured chip (secure\flash.bat): its eFuses must fit the images
#   layout.ps1 -Action ask -Mode app|full -App FILE
#       a secured chip: the flash size, the table and the version are typed
#       from Settings -> About on the device
#   layout.ps1 -Action dump -Esptool EXE -Port COM5 [-Backups DIR] [-Note N]
#       configure.bat: the full backup of the board taken (asked; it restarts)
#   layout.ps1 -Action detect -Esptool EXE [-Port COM5]
#       configure.bat: every serial port (or this one) is asked for an
#       ESP32-S3; one line "BOARD|port|secure|mb|table|state|version|board|ab|
#       storage-empty|account-slots" for each board found (it restarts afterwards)
# Exit code 0: go on; 1: refused or cancelled (the reason is printed).
#
# 2026-11-28 (docs/sd_update.md, "Before flashing by cable"): before anything
# is written, the security state (get-security-info), the slot the board
# starts (otadata), the firmware in it (its info: version, board, security
# epoch) and whether the storage holds wallets. A secured chip takes no
# plain firmware; another board, an older version or a lower epoch needs
# YES; a table change over an EMPTY storage is allowed. Nothing is written
# here, and nothing of the wallets is copied to this computer.
param([string]$Action, [string]$Esptool, [string]$Port, [string]$Before = 'no-reset',
      [string]$Mode = 'full', [string]$App, [string]$Baud = '921600', [string]$Kind = 'plain',
      [string]$Backups = '', [string]$Note = '')
if (-not $Backups) { $Backups = Join-Path $PSScriptRoot '..\..\backups' }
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
$New = $null
function Load-New {
  $lt = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'layout.txt') -ErrorAction SilentlyContinue |
    Where-Object { $_ -match '^LAYOUT=' } | Select-Object -First 1
  if (-not $lt) { Fail 'layout.txt missing from this folder' }
  $script:New = $Layouts[($lt -replace '^LAYOUT=', '').Trim()]
  if (-not $script:New) { Fail 'layout.txt names no known layout' }
}

# The table in a 0xC00 byte dump: cur = name, 'blank' or 'unknown'; so/ss
# (storage), a0/a1 (the app offsets).
function Identify([byte[]]$b) {
  $r = @{ cur = 'unknown'; so = $null; ss = $null; a0 = $null; a1 = $null }
  if ($b[0] -eq 0xFF -and $b[1] -eq 0xFF) { $r.cur = 'blank'; return $r }
  $parts = @()
  for ($e = 0; $e + 32 -le $b.Length; $e += 32) {
    if ($b[$e] -ne 0xAA -or $b[$e + 1] -ne 0x50) { break }
    $lbl = ''
    for ($k = 12; $k -lt 28; $k++) { if ($b[$e + $k] -eq 0) { break }; $lbl += [char]$b[$e + $k] }
    $o = [int64][BitConverter]::ToUInt32($b, $e + 4); $z = [int64][BitConverter]::ToUInt32($b, $e + 8)
    $parts += ('{0} {1} {2}' -f $lbl, $o, $z)
    if ($lbl -eq 'storage') { $r.so = $o; $r.ss = $z }
    if ($lbl -eq 'app0') { $r.a0 = $o }
    if ($lbl -eq 'app1') { $r.a1 = $o }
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

# 2026-11-28: for what can cost data or cannot be undone - twice a random
# code shown here must be typed back.
function ConfirmCode([string]$m) {
  Write-Host ''
  Write-Host $m
  foreach ($round in 1, 2) {
    $code = [string](Get-Random -Minimum 1000 -Maximum 10000)
    $a = Read-Host ("This can cost data or cannot be undone. Type the code {0} to go on ({1} of 2)" -f $code, $round)
    if ($a.Trim() -ne $code) { Fail 'Wrong code: cancelled, nothing was written.' }
  }
}

function Overlap($a, $an, $b, $bn) { return ($a -lt $b + $bn) -and ($b -lt $a + $an) }

# $StEmpty: the storage on the board is erased (read in Running): no wallets.
$StEmpty = $false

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
    ConfirmCode "The table on the board is unknown and has no 'storage' partition.`nWhatever the board holds outside NVS may be overwritten."
    return
  }
  if ($cur.so -eq $New.so) {
    if ($New.ss -lt $cur.ss -and -not $StEmpty) { Fail ("Layout {0} has a SMALLER storage than the board's table {1} at the same place: the wallets would not mount. Not written." -f $New.name, $cur.cur) }
    Confirm ("The partition table changes: {0} -> {1}. The wallets stay where they are`n(the storage keeps its place; it only grows). If the power fails while`nwriting, flash again by cable." -f $cur.cur, $New.name)
    return
  }
  $ovS = Overlap $cur.so $cur.ss $New.so $New.ss
  $ovA = Overlap $cur.so $cur.ss 65536 $size
  if ($ovS -or $ovA) {
    if ($StEmpty) {
      Confirm ("The partition table changes: {0} -> {1}, and the new layout puts its`nstorage or the firmware where the board's storage is. That storage is`nEMPTY on this board (its first sectors are erased): no wallets are lost." -f $cur.cur, $New.name)
      return
    }
    if ($ovS) { Fail ("Layout {0} puts its storage over the wallets of the board's table {1}. Not written: flash layout {1}, or move the seeds to paper and erase the board consciously." -f $New.name, $cur.cur) }
    Fail ("The firmware would be written over the wallets of the board's table {0}. Not written." -f $cur.cur)
  }
  ConfirmCode ("The partition table changes: {0} -> {1} and the storage moves.`nThe firmware copies the wallets to the new place at its first start and`nchecks them (if they fit this layout's accounts; otherwise it stops and`nformats nothing). Have the seeds of every wallet on paper." -f $cur.cur, $New.name)
}

function AskBoard() {
  $b = Read-Host 'Flash size of the board in MB (Settings -> About: "flash N MB"; 16, 8 or 4)'
  if ($b -notin @('16', '8', '4')) { Fail "Unknown flash size '$b'." }
  return [int]$b
}

# ---- 2026-11-28: the chip and what it runs ---------------------------------------
# Native tools write notes to stderr: not an error here (PowerShell 5.1).
function Tool([string[]]$a) {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  $pa = @('--chip', 'esp32s3'); if ($script:Port) { $pa += @('--port', $script:Port) }
  $o = & $script:Esptool @pa @a 2>&1 | Out-String
  $ok = ($LASTEXITCODE -eq 0)
  $ErrorActionPreference = $old
  return @{ ok = $ok; out = $o }
}

# The security state from the ROM (works on a locked chip too). $null when
# nothing answers; afterwards the chip waits in the download mode.
function SecInfo([string]$before, [int]$attempts) {
  $r = Tool @('--no-stub', '--connect-attempts', "$attempts", '--before', $before, '--after', 'no-reset', 'get-security-info')
  if (-not $r.ok) { return $null }
  $script:Before = 'no-reset'
  $fl = 0
  if ($r.out -match 'Flags:\s*0x([0-9a-fA-F]+)') { $fl = [Convert]::ToInt64($Matches[1], 16) }
  $s = @{ sb = (($fl -band 1) -ne 0); sdm = (($fl -band 4) -ne 0); fe = ($r.out -match 'Flash Encryption: Enabled'); digests = 0; xts = 0 }
  foreach ($k in 0..2) {
    if ($r.out -match ('BLOCK_KEY\d - SECURE_BOOT_DIGEST' + $k) -and (($fl -shr (3 + $k)) -band 1) -eq 0) { $s.digests++ }
  }
  $s.xts = ([regex]::Matches($r.out, 'BLOCK_KEY\d - XTS_AES')).Count
  return $s
}

# Bytes of the flash (stub read), $null on failure.
function ReadFlash([int64]$off, [int64]$len) {
  $tmp = [IO.Path]::GetTempFileName()
  $r = Tool @('--baud', $script:Baud, '--before', 'no-reset', '--after', 'no-reset', 'read-flash', ('0x{0:X}' -f $off), ('0x{0:X}' -f $len), $tmp)
  $b = $null
  if ($r.ok) { $b = [IO.File]::ReadAllBytes($tmp) }
  Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
  if ($b -eq $null) { return $null }
  return ,$b     # the comma: one byte[], not a pipeline of bytes
}

$InfoMagic = [byte[]](0x43, 0x50, 0x46, 0x57, 0x49, 0x4E, 0x46, 0x4F, 0xA5, 0xEC, 0x3B, 0xD8, 0x71, 0x9E, 0x0F, 0xC2)
function Str([byte[]]$b, [int]$o, [int]$n) {
  $s = ''
  for ($i = 0; $i -lt $n; $i++) { $v = $b[$o + $i]; if ($v -eq 0) { break }; if ($v -gt 32 -and $v -lt 127) { $s += [char]$v } else { $s += '_' } }
  if ($s -eq '') { return '-' }; return $s
}
# The firmware info (mw_fw_info_t, src/wallet/fw_update.h) in a byte array:
# n (how many), ok, epoch, mb, ab, users (0: before 2026-11-28), ver, board.
function InfoScan([byte[]]$b) {
  $r = @{ n = 0; ok = $false; epoch = 0; mb = 0; ab = 0; users = 0; ver = '-'; board = '-' }
  $i = 0; $first = -1
  while ($true) {
    $i = [Array]::IndexOf($b, [byte]0x43, $i)
    if ($i -lt 0 -or $i + 16 -gt $b.Length) { break }
    $hit = $true
    for ($k = 1; $k -lt 16; $k++) { if ($b[$i + $k] -ne $InfoMagic[$k]) { $hit = $false; break } }
    if ($hit) { $r.n++; if ($first -lt 0) { $first = $i }; $i += 16 } else { $i++ }
  }
  if ($first -ge 0 -and $first + 80 -le $b.Length) {
    $o = $first
    $r.ok = ([BitConverter]::ToUInt32($b, $o + 16) -eq 1) -and ([BitConverter]::ToUInt32($b, $o + 76) -eq 0x444E4546)
    $r.epoch = [int64][BitConverter]::ToUInt32($b, $o + 20)
    $r.mb = $b[$o + 24]; $r.ab = $b[$o + 25]; $r.users = [int]$b[$o + 27]
    $r.ver = Str $b ($o + 28) 16; $r.board = Str $b ($o + 44) 32
  }
  return $r
}

function VNum([string]$v) {
  if ($v -match '^(\d+)\.(\d+)\.(\d+)$' -and [int]$Matches[2] -lt 256 -and [int]$Matches[3] -lt 256) {
    return [int64]$Matches[1] * 65536 + [int]$Matches[2] * 256 + [int]$Matches[3]
  }
  return 0
}

function AllFF([byte[]]$b) { foreach ($x in $b) { if ($x -ne 0xFF) { return $false } }; return $true }

# What a plain chip runs, after Identify: state info|noinfo|noimage|blank|unknown,
# slot, info, and $StEmpty.
function Running($cur) {
  $run = @{ state = 'unknown'; slot = 0; info = $null }
  $script:StEmpty = $false
  if ($cur.cur -eq 'blank') { $run.state = 'blank'; $script:StEmpty = $true; return $run }
  if ($cur.a0 -eq $null) { return $run }
  if ($cur.so -ne $null) {
    $st = ReadFlash $cur.so 0x2000
    if ($st -and (AllFF $st)) { $script:StEmpty = $true }
  }
  $off = $cur.a0
  if ($cur.a1 -ne $null) {
    $od = ReadFlash 0xE000 0x2000
    if ($od) {
      # Two entries: ota_seq u32 ... ota_state u32 at 28; the highest valid seq
      # starts, slot (seq-1) % 2; states 3 (invalid) and 4 (aborted) do not
      # count; the CRC is not checked here.
      $best = [int64]0
      foreach ($e in 0, 4096) {
        $q = [int64][BitConverter]::ToUInt32($od, $e); $sx = [BitConverter]::ToUInt32($od, $e + 28)
        if ($q -ne 0xFFFFFFFF -and $q -gt $best -and $sx -ne 3 -and $sx -ne 4) { $best = $q }
      }
      if ($best -gt 0) { $run.slot = [int](($best - 1) % 2) }
      if ($run.slot -eq 1) { $off = $cur.a1 }
    }
  }
  $run.state = 'noimage'
  $hd = ReadFlash $off 0x1000
  if ($hd -and $hd[0] -eq 0xE9 -and $hd[12] -eq 9) {
    $run.state = 'noinfo'
    # The first segment is the flash rodata (DROM): the info is a const there.
    $la = [int64][BitConverter]::ToUInt32($hd, 24); $ln = [int64][BitConverter]::ToUInt32($hd, 28)
    if ($la -ge 0x3C000000 -and $la -lt 0x3E000000 -and $ln -gt 0 -and $ln -le 0x400000) {
      Write-Host ("Reading the firmware on the board ({0} KB of its constants) to see what it is..." -f [int]($ln / 1024))
      $seg = ReadFlash ($off + 32) $ln
      if ($seg) {
        $run.info = InfoScan $seg
        if ($run.info.n -eq 1 -and $run.info.ok) { $run.state = 'info' }
      }
    }
  }
  return $run
}

# This folder against the board: prints both; returns @(warnings for YES,
# dangers for two codes).
# The account slots of a firmware from before the users byte (the default
# of app_config.h for that table).
function UsersOld([string]$t) { switch ($t) { '4ab' { 2 } '4' { 12 } default { 24 } } }

function Judge($nw, $run, $cur) {
  $w = ''; $wd = ''
  $newOk = ($nw.n -eq 1 -and $nw.ok)
  if ($newOk) {
    $us = ''; if ($nw.users -gt 0) { $us = ", $($nw.users) account slots" }
    Write-Host ("This folder: ColdPunk {0} for {1} (security epoch {2}{3})." -f $nw.ver, $nw.board, $nw.epoch, $us)
  }
  else { Write-Host "This folder's firmware has no version info (an older build): nothing to compare." }
  switch ($run.state) {
    'blank'   { Write-Host 'On the board: nothing (erased flash).' }
    'noimage' { Write-Host ("On the board: no valid firmware in slot {0}." -f ($run.slot + 1)) }
    'unknown' { Write-Host 'On the board: not a ColdPunk partition table; its firmware is not examined.' }
    'noinfo'  { Write-Host 'On the board: a firmware without version info (ColdPunk 0.3.6 or older, or another firmware).' }
    'info'    {
      $us = ''; if ($run.info.users -gt 0) { $us = ", $($run.info.users) account slots" }
      Write-Host ("On the board: ColdPunk {0} for {1} (security epoch {2}{3}, slot {4})." -f $run.info.ver, $run.info.board, $run.info.epoch, $us, ($run.slot + 1))
    }
  }
  if ($StEmpty) { Write-Host 'Storage on the board: empty (no wallets).' }
  elseif ($cur.so -ne $null) { Write-Host 'Storage on the board: in use (wallets); it is not written.' }
  if ($run.state -eq 'info' -and $newOk) {
    $ri = $run.info
    if ($ri.board -ne $nw.board) {
      $w += "`n  * OTHER BOARD: the board runs the firmware for $($ri.board), this folder is`n    for $($nw.board). With the wrong pins the screen or the buttons may stay`n    dead: the wallets could not be unlocked until the right firmware is`n    flashed again (they stay in the storage)."
    }
    $nv = VNum $nw.ver; $rv = VNum $ri.ver
    if ($nv -gt 0 -and $rv -gt 0 -and $nv -lt $rv) {
      $wd += "`n  * OLDER FIRMWARE: $($ri.ver) -> $($nw.ver). An older firmware may not read the`n    wallets and settings the newer one wrote (it can refuse them or offer to`n    start over). Have the seed of every wallet on paper."
    } elseif ($nv -gt 0 -and $nv -eq $rv) { Write-Host ("Same version {0}: it is written again." -f $nw.ver) }
    if ($nw.epoch -lt $ri.epoch) {
      $w += "`n  * SECURITY EPOCH GOES BACK ($($ri.epoch) -> $($nw.epoch)): this firmware lacks`n    security fixes of the one on the board."
    }
    # Fewer account slots than the firmware on the board: two codes.
    if ($ri.users -gt 0 -and $nw.users -gt 0 -and $nw.users -lt $ri.users) {
      $wd += "`n  * FEWER ACCOUNT SLOTS THAN IN THE FIRMWARE ON THE BOARD: the board's firmware`n    has $($ri.users) account slots, this one $($nw.users). After the start the device`n    deletes only slots it checks again and finds surely empty (its own decoy`n    mark, an unused container). An account, or a slot it cannot check, is`n    never deleted: the device then keeps more than $($nw.users) slots and takes no`n    new account until there are fewer. Accounts beyond $($nw.users) keep working."
      if ($nw.users -le 3) { $wd += "`n    With $($nw.users) slots a flash dump can show how many accounts there are." }
    } elseif ($ri.users -eq 0 -and $nw.users -gt 0 -and $cur.cur -and $nw.users -lt (UsersOld $cur.cur)) {
      $w += "`n  * FEWER ACCOUNT SLOTS (probably): the board's firmware does not record its`n    slot count (it is older); for table $($cur.cur) that is $(UsersOld $cur.cur), this one has`n    $($nw.users). Only surely empty slots are deleted after the start."
    } elseif ($ri.users -gt 0 -and $nw.users -gt $ri.users) {
      Write-Host ("Account slots: {0} -> {1} (decoys are added at the first start)." -f $ri.users, $nw.users)
    }
    if ($ri.ab -eq 1 -and $New.ab -eq 0) {
      $w += "`n  * ONE SLOT: the board has two firmware slots now, this layout has one.`n    Afterwards there is no update from the SD card and nothing to fall back`n    to when an update fails: every update by cable."
    }
  }
  if ($run.slot -eq 1) { Write-Host 'Note: the board runs slot 2 (an SD update); afterwards it starts slot 1 with this firmware.' }
  return @($w, $wd)
}

function OneSlot([string]$extra) {
  if ($New.ab -ne 0) { return }
  Write-Host ("NOTE: layout {0} has ONE firmware slot: no update from the SD card" -f $New.name)
  Write-Host '      (it is DANGEROUS there: the firmware would overwrite itself, and a'
  Write-Host '      power cut would leave nothing that starts). Updates only by cable.'
  if ($extra) { Write-Host "      $extra" }
}

# The board on one port for configure (nothing written; the chip restarts
# afterwards): $null when no ESP32-S3 answers.
# 2026-11-28: the whole flash into $Backups before anything is written -
# asked, Enter = yes. With flash encryption it is ciphertext (still the exact
# copy to write back); in Secure Download Mode the ROM reads nothing. The
# dump holds the wallets sealed with this chip's eFuse key: useless without
# the chip, but keep it like the device. A failed dump stops.
$ChipMac = ''
function FlashId() {
  $r = Tool @('--before', $script:Before, '--after', 'no-reset', 'flash-id')
  $script:Before = 'no-reset'
  $mb = 0
  if ($r.ok -and $r.out -match 'Detected flash size:\s*(\d+)\s*MB') { $mb = [int]$Matches[1] }
  if ($r.out -match '(?m)^MAC:\s*([0-9a-fA-F:]+)') { $script:ChipMac = $Matches[1] -replace ':', '' }
  return @{ ok = $r.ok; mb = $mb }
}
# 2026-11-30: one piece of the backup into $tmp; ok only when esptool says so
# and the file has exactly $len bytes. why: esptool's last error line.
function ReadPiece([int64]$off, [int64]$len, [string]$before, [string]$tmp) {
  Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
  $r = Tool @('--baud', $script:Baud, '--before', $before, '--after', 'no-reset', 'read-flash', ('0x{0:X}' -f $off), ('0x{0:X}' -f $len), $tmp)
  if ($r.ok -and (Test-Path -LiteralPath $tmp) -and (Get-Item -LiteralPath $tmp).Length -eq $len) { return @{ ok = $true; why = '' } }
  $why = $r.out -split "`r?`n" | Where-Object { $_ -match 'error|fatal|failed' } | Select-Object -Last 1
  if (-not $why) { $why = 'esptool failed' }
  return @{ ok = $false; why = $why.Trim() }
}

# 2026-11-30: the backup is read in 512 KB pieces, not in one read-flash of
# 16 MB. Over the native USB (USB-Serial/JTAG) the read broke off at the same
# place of the flash every time ("No more data to read from the serial port",
# about 0xDA000, at any baud - the baud does nothing on USB-Serial/JTAG; also
# right after a reset): something at that place, not a timer. So a piece that
# does not read is split (64 KB, then 4 KB sectors); a sector that still does
# not read after a fresh start is SKIPPED: 0xFF in the copy, its range printed
# and kept in FILE.holes.txt, and the file is named ...-INCOMPLETE.bin. When
# the board answers nothing at all any more, the user puts it into the
# download mode by hand (BOOT + RESET) and it goes on from there.
$DumpBad = $false; $DumpWhy = ''; $DumpHoles = $null; $DumpFs = $null; $DumpTmp = ''
# One range into $DumpTmp: after a failure the next read resets the chip first.
function Grab([int64]$off, [int64]$len) {
  $b = 'no-reset'; if ($script:DumpBad) { $b = 'default-reset' }
  $r = ReadPiece $off $len $b $script:DumpTmp
  if (-not $r.ok -and $b -eq 'no-reset') { $r = ReadPiece $off $len 'default-reset' $script:DumpTmp }
  $script:DumpBad = -not $r.ok; $script:DumpWhy = $r.why
  return $r.ok
}
function Put() { $b = [IO.File]::ReadAllBytes($script:DumpTmp); $script:DumpFs.Write($b, 0, $b.Length) }
# $false: the board stopped answering and the user stopped.
function DumpRange([int64]$off, [int64]$len) {
  if (Grab $off $len) { Put; return $true }
  if ($len -gt 0x1000) {
    $sub = [int64]0x1000; if ($len -gt 0x10000) { $sub = [int64]0x10000 }
    Write-Host ''
    Write-Host ("  0x{0:X}..0x{1:X} does not read ({2}): in {3} KB steps" -f $off, ($off + $len - 1), $script:DumpWhy, ($sub / 1024))
    for ($o = $off; $o -lt $off + $len; $o += $sub) {
      if (-not (DumpRange $o ([Math]::Min($sub, $off + $len - $o)))) { return $false }
    }
    return $true
  }
  # One sector that does not read: does the board still answer at all?
  while (-not (Grab 0 0x1000)) {
    Write-Host ''
    $a = Read-Host '  The board does not answer any more. Hold BOOT, press and release RESET, release BOOT, then Enter to go on (n: stop)'
    if ($a -match '^(n|no)$') { return $false }
  }
  if (Grab $off $len) { Put; return $true }
  Write-Host ("  SKIPPED 0x{0:X}..0x{1:X} (4 KB): it does not read ({2}); 0xFF in the copy" -f $off, ($off + $len - 1), $script:DumpWhy)
  $ff = New-Object byte[] $len
  for ($i = 0; $i -lt $len; $i++) { $ff[$i] = 0xFF }
  $script:DumpFs.Write($ff, 0, $ff.Length)
  $script:DumpHoles.Add(('0x{0:X6} 0x{1:X}' -f $off, $len))
  return $true
}

function Dump($si, [int]$mb, [string]$note) {
  if ($si.sdm) { Write-Host 'No backup possible: the chip is in Secure Download Mode (its flash cannot be read).'; return }
  if ($mb -le 0) { return }
  $a = Read-Host ("Save a full backup of the board first ({0} MB, about {1} min)? [Y/n]" -f $mb, ([int]($mb / 4) + 1))
  if ($a -match '^(n|no)$') { Write-Host 'No backup.'; return }
  if (-not (Test-Path -LiteralPath $Backups)) { New-Item -ItemType Directory -Path $Backups | Out-Null }
  $mac = if ($ChipMac) { $ChipMac } else { 'board' }
  $n = 'coldpunk-{0}-{1}-{2}mb' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $mac, $mb
  if ($note) { $n += "-$note" }
  $f = Join-Path (Resolve-Path -LiteralPath $Backups).Path ($n + '.bin')
  Write-Host "Reading the whole flash into $f ..."
  $total = [int64]$mb * 1048576; $piece = [int64]0x80000
  $part = $f + '.part'; $script:DumpTmp = $f + '.piece'
  $script:DumpHoles = New-Object System.Collections.Generic.List[string]
  $script:DumpBad = $false
  $ok = $true; $t0 = Get-Date
  $script:DumpFs = [IO.File]::Open($part, [IO.FileMode]::Create, [IO.FileAccess]::Write)
  try {
    for ($off = [int64]0; $off -lt $total; $off += $piece) {
      $len = [Math]::Min($piece, $total - $off)
      $sec = ((Get-Date) - $t0).TotalSeconds
      $eta = ''; if ($off -gt 0) { $eta = ', about {0} min left' -f [int][Math]::Ceiling($sec * ($total - $off) / $off / 60) }
      Write-Host -NoNewline ("`r  {0,3}%  0x{1:X7} of 0x{2:X7}{3}      " -f [int]($off * 100 / $total), $off, $total, $eta)
      if (-not (DumpRange $off $len)) { $ok = $false; break }
    }
  } finally {
    $script:DumpFs.Close()
    Remove-Item -LiteralPath $script:DumpTmp -ErrorAction SilentlyContinue
  }
  Write-Host ''
  if (-not $ok) { Remove-Item -LiteralPath $part -ErrorAction SilentlyContinue; Fail 'The backup failed (nothing was written): run again, or answer n.' }
  $s = [int]((Get-Date) - $t0).TotalSeconds
  Write-Host ("  100%  read in {0} min {1} s" -f [int][Math]::Floor($s / 60), ($s % 60))
  $holes = $script:DumpHoles
  if ($holes.Count -gt 0) { $f = Join-Path (Split-Path -Parent $f) ($n + '-INCOMPLETE.bin') }
  Move-Item -LiteralPath $part -Destination $f -Force
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower()
  [IO.File]::WriteAllText($f + '.sha256', ("{0}  {1}`n" -f $h, (Split-Path -Leaf $f)))
  Write-Host "Backup: $f"
  Write-Host "  SHA-256 $h"
  Write-Host "  It holds the wallets sealed with this chip's key: keep it like the device."
  if ($holes.Count -gt 0) {
    [IO.File]::WriteAllText($f + '.holes.txt', ("# offset length: sectors that did not read, 0xFF in the copy`n" + ($holes -join "`n") + "`n"))
    Write-Host ''
    Write-Host ("WARNING: {0} sector(s) of 4 KB did not read and are 0xFF in this copy" -f $holes.Count)
    Write-Host ("  (listed in {0}.holes.txt):" -f (Split-Path -Leaf $f))
    foreach ($x in $holes) { Write-Host "    $x" }
    # The table: from the copy itself (configure has not read it).
    $tb = $null
    if (-not ($holes | Where-Object { $_ -like '0x008000 *' })) {
      $all = [IO.File]::ReadAllBytes($f); $pt = New-Object byte[] 0xC00
      [Array]::Copy($all, 0x8000, $pt, 0, 0xC00); $tb = Identify $pt; $all = $null
    }
    $inSt = $false
    if ($tb -and $tb.so -ne $null) {
      if ($tb.a0 -ne $null) { Write-Host ("  The firmware (app0) is at 0x{0:X}, the storage (wallets) at 0x{1:X}..0x{2:X}." -f $tb.a0, $tb.so, ($tb.so + $tb.ss - 1)) }
      foreach ($x in $holes) { $o = [Convert]::ToInt64(($x -split ' ')[0].Substring(2), 16); if ($o -lt $tb.so + $tb.ss -and $o + 0x1000 -gt $tb.so) { $inSt = $true } }
      if ($inSt) { Write-Host '  Some are in the STORAGE (the wallets): this copy does not hold all of them.' }
      else { Write-Host '  None is in the storage: the wallets are whole in this copy.' }
    }
    Write-Host '  Do not write this copy back as a whole: the skipped sectors would become 0xFF.'
    if ($Action -ne 'dump') {
      $c = Read-Host 'Go on without a complete backup? [y/N]'
      if ($c -notmatch '^(y|yes)$') { Fail 'Stopped: nothing was written to the board. The incomplete copy is kept.' }
    }
    return
  }
  if ($si.fe) {
    Write-Host '  Back onto this same board, by cable (as it is: encrypted):'
    Write-Host "  esptool --chip esp32s3 write-flash --force 0x0 `"$f`""
  } else {
    Write-Host '  Back onto this same board, by cable:'
    Write-Host "  esptool --chip esp32s3 write-flash 0x0 `"$f`""
  }
}
function Now($si, [int]$mb, $cur, $run) {
  $t = 'plain'; if ($si.sb -or $si.fe) { $t = 'secure (OTP)' }
  $l = switch ($cur.cur) { '16' { '16 (two slots)' } '8ab' { '8 (two slots)' } '4ab' { '4 (two slots)' } '8' { '8-1slot' } '4' { '4-1slot' } default { $cur.cur } }
  $v = ''
  if ($run -and $run.state -eq 'info') {
    $v = ", ColdPunk $($run.info.ver) for $($run.info.board)"
    if ($run.info.users -gt 0) { $v += ", $($run.info.users) account slots" }
  }
  Write-Host ("The board now: {0} MB, {1}, table {2}{3}." -f $mb, $t, $l, $v)
}

function Detect-Board([string]$p) {
  $script:Port = $p; $script:Before = 'default-reset'
  $si = SecInfo 'default-reset' 1
  if (-not $si) { return $null }
  $d = @{ port = $p; secure = ($si.sb -or $si.fe -or $si.sdm); mb = 0; cur = '?'; run = $null; stEmpty = $false }
  if (-not $d.secure) {
    $r = Tool @('--before', 'no-reset', '--after', 'no-reset', 'flash-id')
    if ($r.ok -and $r.out -match 'Detected flash size:\s*(\d+)\s*MB') { $d.mb = [int]$Matches[1] }
    $pt = ReadFlash 0x8000 0xC00
    if ($pt) {
      $cur = Identify $pt
      $d.cur = $cur.cur
      $d.run = Running $cur
      $d.stEmpty = $StEmpty
    }
  }
  $null = Tool @('--before', 'no-reset', '--after', 'hard-reset', 'chip-id')
  return $d
}

if (Test-Path -LiteralPath $Esptool) { $Esptool = (Resolve-Path -LiteralPath $Esptool).Path }

switch ($Action) {
  'probe' {
    Load-New
    $si = SecInfo $Before 3
    if (-not $si) { Fail 'Cannot talk to the board (port? hold BOOT and press RESET).' }
    if ($Kind -eq 'first') {
      if ($si.sb -or $si.fe -or $si.sdm) { Fail 'This chip is already secured (secure boot, flash encryption or Secure Download Mode is on): use flash.bat of a secure build folder, or the SD card update.' }
    } else {
      if ($si.sb -or $si.fe) {
        $sb = 'off'; if ($si.sb) { $sb = 'on' }; $fe = 'off'; if ($si.fe) { $fe = 'on' }
        Fail ("This chip is SECURED (secure boot {0}, flash encryption {1}).`nA plain firmware would not start on it: the bootloader takes only images`nsigned with your key, and the chip decrypts everything it reads, so a plain`nimage is garbage to it - the device would stay dark. Nothing was written.`nUse the folder of a secure build (secure\flash.bat) or the SD card update." -f $sb, $fe)
      }
      if ($si.sdm) { Fail "The chip is in Secure Download Mode: its flash cannot be read, so it cannot`nbe checked that the wallets stay. Nothing was written." }
    }
    $fi = FlashId
    if (-not $fi.ok) { Fail 'Cannot talk to the board (port? BOOT button?).' }
    $board = $fi.mb
    if (-not $board) { Write-Host 'esptool did not report the flash size.'; $board = AskBoard }
    $bytes = ReadFlash 0x8000 0xC00
    if (-not $bytes) { Fail 'Cannot read the partition table.' }
    $cur = Identify $bytes
    $run = Running $cur
    Now $si $board $cur $run
    $dn = 'before-flash'; if ($Kind -eq 'first') { $dn = 'before-secure' }
    Dump $si $board $dn
    $nw = InfoScan ([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $App).Path))
    $jw = Judge $nw $run $cur
    Decide 'full' $board $cur $App
    if ($jw[1]) {
      $m = "DANGER:" + $jw[1]; if ($jw[0]) { $m += "`n`nWARNING:" + $jw[0] }
      ConfirmCode $m
    } elseif ($jw[0]) { Confirm ("WARNING:" + $jw[0]) }
    if ($Kind -eq 'first' -and $New.ab -eq 0) {
      ConfirmCode ("DANGEROUS COMBINATION: layout {0} has ONE firmware slot, and this locks`nthe chip. There is no update from the SD card and no way back when an`nupdate fails: every update only by cable with this folder's keys, and a`ncut while writing leaves the device dark until it is flashed again.`nA two-slot layout (configure: 16, 8 or 4) avoids that." -f $New.name)
    } else { OneSlot '' }
  }
  'secure' {
    $si = SecInfo $Before 3
    if (-not $si) { Fail 'Cannot talk to the board (port? hold BOOT and press RESET).' }
    if (-not $si.sb) { Fail "Secure boot is OFF on this chip: it is not a secured ColdPunk. These`nimages are encrypted for a secured chip and would not start here. Nothing`nwas written. First time: secure-first-flash.bat (burns eFuses, OTP);`nor the flash.bat of a plain build." }
    if (-not $si.fe) { Fail "Flash encryption is OFF on this chip (secure boot is on): these images are`nencrypted and would not start. Nothing was written." }
    if ($si.digests -lt 1) { Fail "No secure boot key digest that is not revoked: the chip would start no`nsigned image. Nothing was written." }
    $sdm = ''; if ($si.sdm) { $sdm = ', Secure Download Mode (flash not readable)' }
    Write-Host ("Chip: secure boot on, flash encryption on, {0} signing key digest(s){1}." -f $si.digests, $sdm)
    # 2026-11-28: a backup first, where the ROM still reads the flash.
    $mb = 0
    if (-not $si.sdm) { $fi = FlashId; $mb = $fi.mb }
    Dump $si $mb 'before-flash'
  }
  'ask' {
    Load-New
    $board = AskBoard
    $t = Read-Host 'Partition table on the device (Settings -> About: "table ..."; Enter: 8, as 0.3.6 and older)'
    if ($t -eq '') { $t = '8' }
    $C = $Layouts[$t]
    if (-not $C) { Fail "Unknown table '$t' (16, 8ab, 8, 4ab or 4)." }
    Decide $Mode $board @{ cur = $C.name; so = $C.so; ss = $C.ss } $App
    OneSlot 'On a secured chip a cut while writing leaves it dark until flashed again.'
    # The encrypted flash cannot be read: the version is typed from the device.
    $nw = InfoScan ([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $App).Path))
    if ($nw.n -eq 1 -and $nw.ok) {
      $us = ''; if ($nw.users -gt 0) { $us = ", $($nw.users) account slots" }
      Write-Host ("This folder: ColdPunk {0} for {1} (security epoch {2}{3}); Settings -> About must name the same board." -f $nw.ver, $nw.board, $nw.epoch, $us)
      $rv = Read-Host 'Firmware version on the device (Settings -> About; Enter: skip the check)'
      if ($rv) {
        $r = VNum $rv
        if ($r -eq 0) { Fail "'$rv' is not a version like 0.3.7." }
        if ((VNum $nw.ver) -lt $r) {
          ConfirmCode ("DANGER: OLDER FIRMWARE: {0} -> {1}. An older firmware may not read`nthe wallets and settings the newer one wrote (it can refuse them or offer`nto start over), and it lacks the newer one's fixes. Have the seed of every`nwallet on paper." -f $rv, $nw.ver)
        }
      }
      # 2026-11-28: the account slots, typed from the device as well (About
      # shows "slots N" since this version; Enter: an older one, not shown).
      if ($nw.users -gt 0) {
        $ru = Read-Host 'Account slots on the device (Settings -> About, "slots N"; Enter: not shown)'
        $rn = 0
        if (-not $ru) { Write-Host 'Not compared: the device decides (it keeps every slot it cannot check).' }
        elseif (-not [int]::TryParse($ru, [ref]$rn)) { Fail "'$ru' is not a number." }
        elseif ($nw.users -lt $rn) {
          ConfirmCode ("DANGER: FEWER ACCOUNT SLOTS THAN IN THE FIRMWARE ON THE DEVICE: the`ndevice's firmware has {0} account slots, this one {1}. After the start`nthe device deletes only slots it checks again and finds surely empty (its`nown decoy mark, an unused container). An account, or a slot it cannot`ncheck, is never deleted: the device then keeps more than {1} slots and`ntakes no new account until there are fewer." -f $rn, $nw.users)
        } elseif ($nw.users -gt $rn) {
          Write-Host ("Account slots: {0} -> {1} (decoys are added at the first start)." -f $rn, $nw.users)
        }
      }
    }
  }
  'detect' {
    if ($Port) { $ports = @($Port) }
    else { $ports = @([System.IO.Ports.SerialPort]::GetPortNames() | Sort-Object -Unique) }
    if ($ports.Count -eq 0) { Write-Host '  no serial ports' }
    foreach ($p in $ports) {
      Write-Host "  $p ..."
      $d = Detect-Board $p
      if (-not $d) { continue }
      $st = '-'; $ver = '-'; $bn = '-'; $ab = '-'; $us = 0
      if ($d.run) {
        $st = $d.run.state
        if ($st -eq 'info') { $ver = $d.run.info.ver; $bn = $d.run.info.board; $ab = $d.run.info.ab; $us = $d.run.info.users }
      }
      $sec = 0; if ($d.secure) { $sec = 1 }
      $se = 0; if ($d.stEmpty) { $se = 1 }
      'BOARD|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}' -f $d.port, $sec, $d.mb, $d.cur, $st, $ver, $bn, $ab, $se, $us
    }
  }
  'dump' {
    $si = SecInfo 'default-reset' 2
    if (-not $si) { Write-Host '  (the board did not answer again: no backup)'; exit 0 }
    $mb = 0
    if (-not $si.sdm) { $fi = FlashId; $mb = $fi.mb }
    $dn = 'before-configure'; if ($Note) { $dn = $Note }
    Dump $si $mb $dn
    $null = Tool @('--before', 'no-reset', '--after', 'hard-reset', 'chip-id')
  }
  'typechange' {
    # secure-first-flash.bat, after SECURE: the type of the firmware changes.
    ConfirmCode "THE FIRMWARE TYPE CHANGES: plain -> secure (OTP eFuses, for good).`nOn its next start the bootloader encrypts the bootloader, the table and`nthe firmware IN PLACE (up to a minute, dark screen). A power cut then can`nleave the device unable to start until it is flashed again by cable with`nthese keys; the wallets in the storage are not encrypted and stay. A plain`nfirmware never starts on it again."
  }
  default { Fail 'layout.ps1: -Action probe, secure, ask, detect or typechange' }
}
exit 0
