# configure.ps1: the board, flash layout and firmware type for the build
# scripts (2026-11-28); called by configure.bat, which describes it.
#   configure.ps1                                  asks
#   configure.ps1 -Board B -Layout L -Type T [-Kind K] [-Users N] [-Links hid,sd,camera,audio]
#   configure.ps1 -Show
#   configure.ps1 [-Port COM5] -Esptool <esptool.exe> [-NoDetect]
# 2026-11-28: when asking, the board is looked for on every COM port (or
# -Port) by tools\flash\layout.ps1 -Action detect (read only; each board
# found restarts): its flash, partition table, the ColdPunk it runs and
# whether its storage holds wallets. The defaults follow it: that board and
# the TWO-SLOT layout for its flash, unless that would cover the wallets of
# a one-slot table on the board.
param([string]$Board = '', [string]$Layout = '', [string]$Type = '', [string]$Kind = '', [string]$Users = '', [string]$Links = '',
      [switch]$Show, [switch]$NoDetect, [string]$Port = '', [string]$Esptool = '')
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Conf = Join-Path $Root 'coldpunk.conf'
$Bc = Join-Path $Root 'board_config.h'
$DefRe = '^\s*(//)?\s*#define\s+MW_BOARD_([A-Za-z0-9_]+)(.*)$'

function Fail([string]$m) { Write-Host "configure: $m"; exit 1 }

# 0.3.28 (docs/efuse_counter.md): ESP-IDF anti-rollback uses eFuse
# SECURE_VERSION, which holds the wrong-password counter: never turned on.
foreach ($f in (Get-ChildItem (Join-Path $Root 'tools\bootloader') -Filter 'sdkconfig*' -File -ErrorAction SilentlyContinue)) {
    if (Select-String -Path $f.FullName -Pattern '^\s*CONFIG_(BOOTLOADER_)?APP_ANTI_ROLLBACK\s*=\s*y' -Quiet) {
        Fail "$($f.FullName) turns on anti-rollback (CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK). It shares eFuse SECURE_VERSION with the wrong-password counter (tools/docs/efuse_counter.md): remove that line."
    }
}

# The names configure shows (two slots are the plain sizes) <-> the layout
# names of the build scripts (sketch.yaml, layouts.txt, firmware folders).
function Layout-In([string]$v) {
    switch ($v) {
        '16' { '16' } '8' { '8ab' } '8ab' { '8ab' } '4' { '4ab' } '4ab' { '4ab' }
        '8-1slot' { '8' } '8-1' { '8' } '4-1slot' { '4' } '4-1' { '4' } default { '' }
    }
}
# The most account slots a layout holds and the default of a build
# (app_config.h), 2026-11-28; 0.3.79: default 16 on 16 and 8 MB.
function Users-Max([string]$l) { switch ($l) { '4ab' { 2 } '4' { 12 } default { 24 } } }
function Users-Def([string]$l) { [Math]::Min(16, (Users-Max $l)) }
function Layout-Out([string]$v) {
    switch ($v) { '8ab' { '8' } '4ab' { '4' } '8' { '8-1slot' } '4' { '4-1slot' } default { $v } }
}

# 2026-11-28: the wallet's links with the PC (lib.sh cp_links_norm).
$LinksDefault = 'hid,sd,camera,audio'
$LinkNames = @('serial', 'hid', 'sd', 'camera', 'audio', 'ble')
function Links-Norm([string]$l) {
    $p = @($l.ToLower() -split '[,+ ]' | Where-Object { $_ -ne '' } | ForEach-Object { if ($_ -eq 'qr') { 'camera' } else { $_ } })
    foreach ($x in $p) { if ($LinkNames -notcontains $x) { return $null } }
    return (($LinkNames | Where-Object { $p -contains $_ }) -join ',')
}

function Read-Conf {
    $c = @{ BOARD = ''; LAYOUT = ''; TYPE = ''; KIND = ''; USERS = ''; LINKS = ''; AUDIO_ASKED = '' }
    if (Test-Path -LiteralPath $Conf) {
        foreach ($l in (Get-Content -LiteralPath $Conf)) {
            if ($l -match '^(BOARD|LAYOUT|TYPE|KIND|USERS|LINKS|AUDIO_ASKED)=(.*)$' -and -not $c[$Matches[1]]) {
                $c[$Matches[1]] = $Matches[2].Trim()
            }
        }
    }
    if ($c.LAYOUT -notin @('16', '8ab', '8', '4ab', '4')) { $c.LAYOUT = '' }
    if ($c.TYPE -notin @('plain', 'secure')) { $c.TYPE = '' }
    if ($c.KIND -eq 'hid') { $c.KIND = 'release' }   # the old kind: the default links
    if ($c.KIND -notin @('release', 'debug')) { $c.KIND = '' }
    if ($c.LINKS) { $n = Links-Norm $c.LINKS; if ($n) { $c.LINKS = $n } else { $c.LINKS = '' } }
    # 0.3.38: written before audio existed: the old default meant the default.
    if ($c.LINKS -eq 'hid,sd,camera' -and $c.AUDIO_ASKED -ne '1') { $c.LINKS = $LinksDefault }
    return $c
}

# The boards of the selector in board_config.h: Name, File (boards\...), Comment, Desc.
function Get-Boards {
    $list = New-Object System.Collections.ArrayList
    $files = @{}
    $want = ''
    foreach ($l in [IO.File]::ReadAllLines($Bc)) {
        if ($l -match $DefRe) {
            $n = $Matches[2]; $rest = $Matches[3]
            $cmt = ''
            $i = $rest.IndexOf('//')
            if ($i -ge 0) { $cmt = $rest.Substring($i + 2).Trim() }
            if (-not ($list | Where-Object { $_.Name -eq $n })) {
                [void]$list.Add([pscustomobject]@{ Name = $n; File = ''; Comment = $cmt; Desc = '' })
            }
        } elseif ($l -match 'defined\(MW_BOARD_([A-Za-z0-9_]+)\)') {
            $want = $Matches[1]
        } elseif ($want -and $l -match '#\s*include\s+"boards/([^"]+)"') {
            $files[$want] = $Matches[1]; $want = ''
        }
    }
    foreach ($b in $list) {
        if ($files.ContainsKey($b.Name)) {
            $b.File = $files[$b.Name]
            $h = Join-Path $Root ('boards\' + $b.File)
            if (Test-Path -LiteralPath $h) {
                $m = Select-String -LiteralPath $h -Pattern '^#define\s+BOARD_NAME\s+"([^"]*)"' | Select-Object -First 1
                if ($m) { $b.Desc = $m.Matches[0].Groups[1].Value }
            }
        }
    }
    return $list
}

function Get-CurrentBoard {
    foreach ($l in [IO.File]::ReadAllLines($Bc)) {
        if ($l -match '^\s*#define\s+MW_BOARD_([A-Za-z0-9_]+)') { return $Matches[1] }
    }
    return ''
}

# board_config.h with only $name uncommented (a backup next to it); keeps the
# line endings of the file.
function Set-Board([string]$name) {
    $text = [IO.File]::ReadAllText($Bc)
    $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $out = New-Object System.Collections.ArrayList
    foreach ($l in ($text -split "`r?`n")) {
        if ($l -match $DefRe) {
            $line = $l -replace '^\s*(//)?\s*', ''
            if ($Matches[2] -eq $name) { [void]$out.Add($line) } else { [void]$out.Add('// ' + $line) }
        } else { [void]$out.Add($l) }
    }
    $new = $out -join $nl
    if ($new -ceq $text) { return }
    Copy-Item -LiteralPath $Bc -Destination "$Bc.bak" -Force
    [IO.File]::WriteAllText($Bc, $new, (New-Object System.Text.UTF8Encoding($false)))
}

function Write-Conf([string]$b, [string]$l, [string]$t, [string]$k, [string]$u = '', [string]$ln = '') {
    $boards = Get-Boards
    if (-not ($boards | Where-Object { $_.Name -eq $b })) { Fail "unknown board '$b' (configure.bat --show)" }
    $shown = $l
    $l = Layout-In $l
    if (-not $l) { Fail "unknown layout '$shown' (16, 8, 4, 8-1slot, 4-1slot)" }
    if ($t -notin @('plain', 'secure')) { Fail "unknown type '$t' (plain or secure)" }
    if ($k -eq 'hid') { $k = 'release' }
    if ($k -notin @('release', 'debug')) { Fail "unknown build '$k' (release or debug)" }
    $links = $LinksDefault
    if ($ln.Trim(', ')) {
        $links = Links-Norm $ln
        if (-not $links) { Fail "unknown links '$ln' (a list of serial, hid, sd, camera, audio, ble; e.g. hid,sd,camera,audio)" }
    }
    $umax = Users-Max $l
    if (-not $u) { $u = "$(Users-Def $l)" }
    $un = 0
    if (-not [int]::TryParse($u, [ref]$un) -or $un -lt 1 -or $un -gt $umax) { Fail "layout $shown holds 1 to $umax account slots, not '$u'" }
    Set-Board $b
    # LOGO= (2026-11-30, src\ui\logo_select.h) is not asked: a value written
    # into coldpunk.conf by hand is kept, else auto.
    $logo = 'auto'
    if (Test-Path -LiteralPath $Conf) {
        $old = Get-Content -LiteralPath $Conf | Where-Object { $_ -match '^LOGO=' } | Select-Object -First 1
        if ($old) {
            $v = ($old -replace '^LOGO=', '').Trim().ToLower()
            if (@('auto', 'raw', 'lz4', 'svg', 'none') -contains $v) { $logo = $v }
        }
    }
    $lines = @('# Written by configure.sh / configure.bat. The board itself is the',
               '# uncommented #define of board_config.h; BOARD here is for reference.',
               "BOARD=$b", "LAYOUT=$l", "TYPE=$t", "KIND=$k", "USERS=$un", "LINKS=$links",
               '# 0.3.38: LINKS above already had the audio choice (y/n)', 'AUDIO_ASKED=1',
               '# 0.3.39: LINKS above already had the Bluetooth choice (y/n, default n)', 'BLE_ASKED=1',
               '# Monero logo: auto (raw sticker if the slot has room, else lz4, else svg), raw, lz4, svg, none',
               "LOGO=$logo")
    [IO.File]::WriteAllText($Conf, (($lines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ''
    Write-Host "Saved: board $b, layout $(Layout-Out $l) (build scripts: $l), type $t, build $k, links $links."
    Board-LinksNote $b $links
    if ((($links -split ',') -contains 'ble') -and $l -eq '4ab') {
        Write-Host "WARNING: 'ble' adds about 150-250 KB to the firmware; the 4 MB two-slot layout"
        Write-Host '         may have no room for it. If the build says the slot is too small,'
        Write-Host '         configure again without ble.'
    }
    if ($l -in @('8', '4')) {
        Write-Host "WARNING: UNSAFE - ONE OTA (firmware) slot ($(Layout-Out $l)): an update from the SD card"
        Write-Host '         is possible only at your own risk - it overwrites the running firmware,'
        Write-Host '         and a power cut then leaves nothing that starts (cable flash only, no way'
        Write-Host '         back; the device asks twice). Once locked (secure), a failed update leaves'
        Write-Host "         the device dark until flashed again. Two slots: $(Layout-Out ($l + 'ab'))."
    }
    Write-Host ''
    Write-Host 'Next:'
    if (-not (Test-Path -LiteralPath (Join-Path $Root 'keys\secure_boot_signing_key.pem')) -and -not $env:COLDPUNK_KEYS) {
        Write-Host '  make-keys.bat          once: the signing key (SD update) and the flash encryption key'
    }
    if ($t -eq 'secure') {
        Write-Host '  build-update.bat       firmware + SD file (= build-secure.bat)'
        Write-Host '  first time: firmware\<folder>\secure-first-flash.bat   (burns eFuses, IRREVERSIBLE)'
    } else {
        Write-Host '  build-update.bat       firmware + SD file (= build.bat with keys\)'
        Write-Host '  first time: firmware\<folder>\flash.bat   (by cable)'
    }
    Write-Host '  later: firmware\<folder>\write-sd.bat [E:], then on the device'
    Write-Host '         Settings -> Update firmware from SD'
}

# 2026-11-28: sd / camera on a board without the card slot / camera, and a
# build with no usable link (it would not compile).
function Board-LinksNote([string]$b, [string]$links) {
    $f = (Get-Boards | Where-Object { $_.Name -eq $b } | Select-Object -First 1).File
    if (-not $f) { return }
    $p = Join-Path $Root "boards\$f"
    if (-not (Test-Path -LiteralPath $p)) { return }
    $t = [IO.File]::ReadAllText($p)
    $sd = $t -match '(?m)^#define\s+HAS_SD\s+1'
    $cam = $t -match '(?m)^#define\s+HAS_CAMERA\s+1'
    $au = $t -match '(?m)^#define\s+HAS_AUDIO\s+1'
    $on = $links -split ','
    $q = ($links -eq $LinksDefault)
    $use = ($on -contains 'serial') -or ($on -contains 'hid') -or ($on -contains 'ble')
    if ($on -contains 'sd') { if ($sd) { $use = $true } elseif (-not $q) { Write-Host "NOTE: board $b has no microSD slot: 'sd' does nothing there." } }
    if ($on -contains 'camera') { if ($cam) { $use = $true } elseif (-not $q) { Write-Host "NOTE: board $b has no camera: 'camera' does nothing there." } }
    if ($on -contains 'audio') { if ($au) { $use = $true } elseif (-not $q) { Write-Host "NOTE: board $b has no audio codec: 'audio' does nothing there." } }
    if (-not $use) { Write-Host "WARNING: board $b gets no working link with these: the build stops (add hid or serial)." }
}

function Ask([string]$prompt, [string]$def) {
    $a = Read-Host "$prompt [$def]"
    if ($a) { return $a.Trim() } else { return $def }
}

$c = Read-Conf
if ($Show) {
    Write-Host "Board:  $(Get-CurrentBoard) (board_config.h)"
    Write-Host ("Layout: " + $(if ($c.LAYOUT) { "$(Layout-Out $c.LAYOUT) (build scripts: $($c.LAYOUT))" } else { '16 (default)' }))
    Write-Host ("Type:   " + $(if ($c.TYPE) { $c.TYPE } else { 'plain (default)' }))
    Write-Host ("Build:  " + $(if ($c.KIND) { $c.KIND } else { 'release (default)' }))
    Write-Host ("Links:  " + $(if ($c.LINKS) { $c.LINKS } else { "$LinksDefault (default)" }))
    Write-Host ("Slots:  " + $(if ($c.USERS) { $c.USERS } else { '16, on 4 MB the layout maximum (default)' }))
    Write-Host ''
    Write-Host 'Boards in board_config.h:'
    foreach ($b in (Get-Boards)) {
        $d = if ($b.Desc) { $b.Desc } else { $b.File }
        Write-Host ("  {0,-18} {1}" -f $b.Name, $d)
    }
    exit 0
}

if ($Board -or $Layout -or $Type) {
    if (-not ($Board -and $Layout -and $Type)) { Fail 'give -Board, -Layout and -Type (and -Kind), or nothing to be asked' }
    if (-not $Kind) { $Kind = 'release' }
    Write-Conf $Board $Layout $Type $Kind $Users $Links
    exit 0
}

# ---- 2026-11-28: the board on USB --------------------------------------------------
# layouts.txt: storage and app0 of each layout (Change-Safe).
$Lay = @{}
foreach ($l in Get-Content -LiteralPath (Join-Path $Root 'tools\flash\layouts.txt')) {
    if ($l.StartsWith('#') -or $l.Trim() -eq '') { continue }
    $f = $l -split '\s+'
    if ($f.Count -lt 9) { continue }
    $Lay[$f[0]] = @{ a0o = [Convert]::ToInt64($f[3].Substring(2), 16); a0s = [Convert]::ToInt64($f[4].Substring(2), 16);
                     so = [Convert]::ToInt64($f[7].Substring(2), 16); ss = [Convert]::ToInt64($f[8].Substring(2), 16) }
}
function Overlap($a, $an, $b, $bn) { return ($a -lt $b + $bn) -and ($b -lt $a + $an) }
# Does the table $new (build script names) keep the wallets of the table $cur?
# The rule of flash.bat (layout.ps1 Decide), with all of app0.
function Change-Safe([string]$cur, [string]$new) {
    if ($cur -eq $new) { return $true }
    $C = $Lay[$cur]; $N = $Lay[$new]
    if (-not $C -or -not $N) { return $true }
    if ($C.so -eq $N.so) { return ($N.ss -ge $C.ss) }
    if (Overlap $C.so $C.ss $N.so $N.ss) { return $false }
    if (Overlap $C.so $C.ss $N.a0o $N.a0s) { return $false }
    return $true
}

function Table-Name([string]$t) {
    switch ($t) { '16' { '16 (two slots)' } '8ab' { '8 (two slots)' } '4ab' { '4 (two slots)' }
                  '8' { '8-1slot' } '4' { '4-1slot' } 'blank' { 'erased' } 'unknown' { 'not ColdPunk' } default { $t } }
}

# Every COM port (or -Port) through layout.ps1 -Action detect; the board taken
# (asked when there are several) or $null.
function Detect-All {
    if (-not $Esptool -or -not (Test-Path -LiteralPath $Esptool)) {
        Write-Host '(no esptool: the board is not looked for)'
        return $null
    }
    $lp = Join-Path $Root 'tools\flash\layout.ps1'
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $lp, '-Action', 'detect', '-Esptool', $Esptool)
    if ($Port) { $a += @('-Port', $Port) }
    Write-Host 'Looking for the board on the COM ports (read only, nothing is written;'
    Write-Host 'each board found restarts)...'
    $found = @()
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & powershell.exe @a 2>&1 | ForEach-Object {
        $line = "$_"
        if ($line.StartsWith('BOARD|')) {
            $p = $line.Split('|')
            $d = @{ port = $p[1]; secure = ($p[2] -eq '1'); mb = 0; cur = ''; state = $p[5]; ver = $p[6]; board = $p[7]; stEmpty = ($p[9] -eq '1'); users = 0 }
            $un2 = 0; if ($p.Count -gt 10 -and [int]::TryParse($p[10], [ref]$un2)) { $d.users = $un2 }
            $n = 0; if ([int]::TryParse($p[3], [ref]$n)) { $d.mb = $n }
            if ($Lay.ContainsKey($p[4])) { $d.cur = $p[4] }
            if ($d.secure) {
                Write-Host ("  {0}: ESP32-S3, SECURED (secure boot / flash encryption): flash and firmware not readable" -f $d.port)
            } else {
                $r = switch ($d.state) { 'info' { "ColdPunk $($d.ver) for $($d.board)" } 'noinfo' { 'firmware without version info (ColdPunk 0.3.6 or older?)' } 'blank' { 'nothing' } default { '-' } }
                $s = if ($d.stEmpty) { 'empty' } else { 'wallets' }
                if (-not $d.cur) { $s = '-' }
                Write-Host ("  {0}: ESP32-S3, {1} MB flash, table {2}, runs {3}, storage {4}" -f $d.port, $p[3], (Table-Name $p[4]), $r, $s)
            }
            $found += $d
        } elseif ($line.Trim()) { Write-Host $line }
    }
    $ErrorActionPreference = $old
    if ($found.Count -eq 0) {
        Write-Host 'No ESP32-S3 answered (not plugged in? busy port? Without a USB-UART bridge:'
        Write-Host 'hold BOOT, plug it in, release BOOT; then configure.bat again).'
        Write-Host ''
        return $null
    }
    $pick = 1
    if ($found.Count -gt 1) {
        for ($i = 0; $i -lt $found.Count; $i++) { Write-Host ("   {0}  {1}" -f ($i + 1), $found[$i].port) }
        $x = Ask 'Which board' '1'
        if (-not [int]::TryParse($x, [ref]$pick) -or $pick -lt 1 -or $pick -gt $found.Count) { $pick = 1 }
    }
    $sel = $found[$pick - 1]
    Write-Host ''
    return $sel
}

# The default layout: TWO slots for the flash of the board (or of
# coldpunk.conf), unless that would cover the wallets on the board.
function Layout-Default($c, $det) {
    $def = if ($c.LAYOUT) { Layout-Out $c.LAYOUT } else { '16' }
    if ($def -eq '8-1slot') { $def = '8' } elseif ($def -eq '4-1slot') { $def = '4' }
    if ($det -and $det.mb) { switch ($det.mb) { 16 { $def = '16' } 8 { $def = '8' } 4 { $def = '4' } } }
    if ($det -and $det.cur) {
        $cn = Layout-Out $det.cur
        if (-not (Change-Safe $det.cur (Layout-In $def))) {
            if ($det.stEmpty) {
                Write-Host "   The board has table $cn with an EMPTY storage: layout $def can replace it."
            } else {
                Write-Host "   WARNING: the board has the one-slot table $cn WITH WALLETS. The two-slot"
                Write-Host "   layout $def would put its storage over them (flash.bat refuses it), so the"
                Write-Host "   default stays $cn. For two slots: seeds on paper, erase the board"
                Write-Host "   (esptool erase-flash), then flash $def and restore the wallets from the seeds."
                $def = $cn
            }
        } elseif ((Layout-In $def) -ne $det.cur) {
            Write-Host "   The board has table $cn; layout $def keeps its wallets."
        }
    }
    if (-not ($det -and $det.mb)) { Write-Host '   (no board read: the size of its flash chip decides; flash.bat checks it again)' }
    return $def
}

$det = $null
if (-not $NoDetect) { $det = Detect-All }

# ---- interactive -----------------------------------------------------------------
$cur = Get-CurrentBoard
$boards = @(Get-Boards)
if ($det -and $det.board -ne '-') {
    $hit = $boards | Where-Object { $_.Desc -eq $det.board } | Select-Object -First 1
    if ($hit) {
        if ($hit.Name -ne $cur) { Write-Host "The board runs the firmware for $($det.board): proposed $($hit.Name)." }
        $cur = $hit.Name
    } else { Write-Host "The board runs the firmware for $($det.board) - no such board in board_config.h." }
}
Write-Host '1. Board'
for ($i = 0; $i -lt $boards.Count; $i++) {
    $b = $boards[$i]
    $mark = if ($b.Name -eq $cur) { '*' } else { ' ' }
    $d = if ($b.Desc) { $b.Desc } else { $b.File }
    Write-Host (" {0} {1,2}  {2,-18} {3}" -f $mark, ($i + 1), $b.Name, $d)
}
$a = Ask 'Number or name' $cur
$n = 0
if ([int]::TryParse($a, [ref]$n)) {
    if ($n -lt 1 -or $n -gt $boards.Count) { Fail "no board $a" }
    $board = $boards[$n - 1].Name
} else { $board = $a }

Write-Host ''
Write-Host '2. Flash layout (the size of the flash chip; two slots = SD update)'
Write-Host '   16         16 MB, two firmware slots (SD update)'
Write-Host '   8           8 MB, two firmware slots (SD update)'
Write-Host '   4           4 MB, two firmware slots (SD update)'
Write-Host '   8-1slot     8 MB, ONE OTA slot - UNSAFE: SD update only at your own risk (it overwrites'
Write-Host '               the running firmware; a power cut then and nothing starts)'
Write-Host '   4-1slot     4 MB, ONE OTA slot - UNSAFE: the same'
$def = Layout-Default $c $det
$layout = Ask 'Layout' $def
# 2026-11-29 (owner): one OTA slot only with YES (anything else: two slots).
if ((Layout-In $layout) -in @('8', '4')) {
    Write-Host '   UNSAFE: ONE OTA slot. An SD update writes OVER the running firmware: a power'
    Write-Host '   cut then and nothing starts (cable flash only, no way back). At your own risk.'
    $two = ($layout -replace '-1slot$', '') -replace '-1$', ''
    $a = Read-Host "   Type YES to keep $layout (anything else: $two)"
    if ($a -ceq 'YES') { Write-Host "   $layout, at your own risk." }
    else { $layout = $two; Write-Host "   Layout $layout (two slots)." }
}
if ($det -and $det.mb) {
    $m = switch -Regex (Layout-In $layout) { '^16$' { 16 } '^8' { 8 } default { 4 } }
    if ($m -ne $det.mb) { Write-Host "WARNING: the board has $($det.mb) MB, the layout is for $m MB: flash.bat will refuse it." }
    $li = Layout-In $layout
    if ($det.cur -and $li -and -not $det.stEmpty -and -not (Change-Safe $det.cur $li)) {
        Write-Host "WARNING: layout $layout covers the wallets of the board's table $(Layout-Out $det.cur):"
        Write-Host '         flash.bat will refuse it. Seeds on paper and an erased board first.'
    }
}

Write-Host ''
$umax = Users-Max (Layout-In $layout)
Write-Host "3. Account slots (1..$umax): every slot is an account or a decoy of the same size,"
Write-Host '   so a flash dump does not tell how many accounts there are. Fewer slots:'
Write-Host "   more room for each account's key images. 1: one account, no decoys."
$udef = Users-Def (Layout-In $layout)
$cu = 0
if ($c.USERS -and [int]::TryParse($c.USERS, [ref]$cu) -and $cu -ge 1 -and $cu -le $umax) { $udef = $cu }
if ($det -and $det.users -gt 0 -and $det.users -le $umax) {
    $udef = $det.users
    Write-Host "   (the board has $($det.users) now)"
}
$users = Ask 'Account slots' "$udef"
$un = 0
if (-not [int]::TryParse($users, [ref]$un)) { Fail "account slots '$users': a number 1..$umax" }
if ($un -lt 1 -or $un -gt $umax) { Fail "account slots ${un}: layout $layout holds 1..$umax" }
# 2026-11-28: fewer slots than the firmware on the board has - said plainly
# and asked; anything but YES keeps the count of the board (or the most
# this layout holds).
if ($det -and $det.users -gt 0 -and $un -lt $det.users) {
    $keep = [Math]::Min($det.users, $umax)
    Write-Host ''
    Write-Host 'WARNING: FEWER ACCOUNT SLOTS THAN IN THE FIRMWARE ON THE BOARD'
    Write-Host "   The board runs a firmware with $($det.users) account slots; this one would have $un."
    Write-Host '   After the flash the device deletes only slots it checks again and finds'
    Write-Host '   surely empty (its own decoy mark, an unused container). An account, or a'
    Write-Host '   slot it cannot check, is never deleted: then the device keeps more slots'
    Write-Host "   than $un, and no new account fits until there are fewer."
    Write-Host "   If the board holds more than $un accounts, the extra ones keep working."
    if ($un -le 3) { Write-Host "   With $un slots a flash dump can show how many accounts there are." }
    if ($un -eq $keep) {
        Write-Host "   Layout $layout holds at most $umax slots; flash.bat asks again (two codes)."
    } else {
        $a = Read-Host "   Type YES for $un slots (anything else: $keep)"
        if ($a -ceq 'YES') { Write-Host "   $un slots: flash.bat asks again (two codes)." }
        else { $un = $keep; Write-Host "   $un slots." }
    }
    $users = "$un"
} elseif ($det -and $det.users -eq 0 -and ($det.state -eq 'info' -or $det.state -eq 'noinfo') -and $det.cur) {
    $ou = Users-Max $det.cur
    if ($un -lt $ou) {
        Write-Host 'WARNING: the firmware on the board does not record its slot count (it is older);'
        Write-Host "         for its table that is $ou slots, this one has $un. Only surely empty"
        Write-Host '         slots are deleted after the flash; accounts stay.'
    }
}

Write-Host ''
Write-Host '4. Firmware type'
Write-Host '   plain    usual firmware, nothing burned into the chip'
Write-Host '   secure   Secure Boot + flash encryption: burns eFuses, IRREVERSIBLE'
$tdef = if ($c.TYPE) { $c.TYPE } else { 'plain' }
if ($det -and $det.secure) {
    $tdef = 'secure'
    Write-Host "   (the board on $($det.port) is secured: only a secure build starts on it)"
}
$type = Ask 'Type' $tdef
if ($det -and $det.secure -and $type -ne 'secure') { Write-Host 'WARNING: the board is secured: a plain firmware will not start on it (flash.bat refuses).' }
if ($type -eq 'secure' -and $c.TYPE -ne 'secure') {
    Write-Host 'NOTE: lose keys\ and a secured device can never be updated again. Keep two offline copies.'
}
Write-Host ''
Write-Host '5. Build'
Write-Host '   release  the usual one'
Write-Host '   debug    with the core log'
$kind = Ask 'Build' $(if ($c.KIND) { $c.KIND } else { 'release' })
if ($kind -eq 'hid') { $kind = 'release' }

Write-Host ''
Write-Host '6. Links with the PC (each on or off; at least one)'
Write-Host '   serial   mwlink over a USB COM port (tools\mwlink --serial)'
Write-Host '   hid      USB HID, for MoneroPunkSigner (no COM port)'
Write-Host '   sd       files on the microSD card'
Write-Host '   camera   animated QR with the camera (Feather offline signing)'
Write-Host '   audio    sound exchange, speaker + microphone (boards with a codec)'
Write-Host '   ble      Bluetooth LE: exchange with the PC without a cable and without'
Write-Host '            pairing (6-digit code on both screens). A radio: off unless you'
Write-Host '            want it.'
$cur = if ($c.LINKS) { $c.LINKS } else { $LinksDefault }
$on = @()
foreach ($x in $LinkNames) {
    $d = if (($cur -split ',') -contains $x) { 'y' } else { 'n' }
    $a = Ask "   $x (y/n)" $d
    if ($a -match '^(y|yes|1)$') { $on += $x }
    elseif ($a -notmatch '^(n|no|0)$') { Fail 'answer y or n' }
}
if ($on.Count -eq 0) { Fail 'no link at all: the wallet could not exchange anything with the PC' }
Write-Conf $board $layout $type $kind $users ($on -join ',')
exit 0
