# configure.ps1: the board, flash layout and firmware type for the build
# scripts (2026-11-28); called by configure.bat, which describes it.
#   configure.ps1                                  asks
#   configure.ps1 -Board B -Layout L -Type T [-Kind K]
#   configure.ps1 -Show
#   configure.ps1 -Detect [-Port COM5] -Esptool <esptool.exe>
param([string]$Board = '', [string]$Layout = '', [string]$Type = '', [string]$Kind = '',
      [switch]$Show, [switch]$Detect, [string]$Port = '', [string]$Esptool = '')
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Conf = Join-Path $Root 'coldpunk.conf'
$Bc = Join-Path $Root 'board_config.h'
$DefRe = '^\s*(//)?\s*#define\s+MW_BOARD_([A-Za-z0-9_]+)(.*)$'

function Fail([string]$m) { Write-Host "configure: $m"; exit 1 }

function Read-Conf {
    $c = @{ BOARD = ''; LAYOUT = ''; TYPE = ''; KIND = '' }
    if (Test-Path -LiteralPath $Conf) {
        foreach ($l in (Get-Content -LiteralPath $Conf)) {
            if ($l -match '^(BOARD|LAYOUT|TYPE|KIND)=(.*)$' -and -not $c[$Matches[1]]) {
                $c[$Matches[1]] = $Matches[2].Trim()
            }
        }
    }
    if ($c.LAYOUT -notin @('16', '8ab', '8', '4ab', '4')) { $c.LAYOUT = '' }
    if ($c.TYPE -notin @('plain', 'secure')) { $c.TYPE = '' }
    if ($c.KIND -notin @('release', 'debug', 'hid')) { $c.KIND = '' }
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

function Write-Conf([string]$b, [string]$l, [string]$t, [string]$k) {
    $boards = Get-Boards
    if (-not ($boards | Where-Object { $_.Name -eq $b })) { Fail "unknown board '$b' (configure.bat --show)" }
    if ($l -notin @('16', '8ab', '8', '4ab', '4')) { Fail "unknown layout '$l' (16, 8ab, 8, 4ab, 4)" }
    if ($t -notin @('plain', 'secure')) { Fail "unknown type '$t' (plain or secure)" }
    if ($k -notin @('release', 'debug', 'hid')) { Fail "unknown build '$k' (release, debug, hid)" }
    Set-Board $b
    $lines = @('# Written by configure.sh / configure.bat. The board itself is the',
               '# uncommented #define of board_config.h; BOARD here is for reference.',
               "BOARD=$b", "LAYOUT=$l", "TYPE=$t", "KIND=$k")
    [IO.File]::WriteAllText($Conf, (($lines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ''
    Write-Host "Saved: board $b, layout $l, type $t, build $k (coldpunk.conf, board_config.h)."
    if ($l -in @('8', '4')) { Write-Host "NOTE: layout $l has one firmware slot: no update from the SD card." }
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

function Ask([string]$prompt, [string]$def) {
    $a = Read-Host "$prompt [$def]"
    if ($a) { return $a.Trim() } else { return $def }
}

$c = Read-Conf
if ($Show) {
    Write-Host "Board:  $(Get-CurrentBoard) (board_config.h)"
    Write-Host ("Layout: " + $(if ($c.LAYOUT) { $c.LAYOUT } else { '16 (default)' }))
    Write-Host ("Type:   " + $(if ($c.TYPE) { $c.TYPE } else { 'plain (default)' }))
    Write-Host ("Build:  " + $(if ($c.KIND) { $c.KIND } else { 'release (default)' }))
    Write-Host ''
    Write-Host 'Boards in board_config.h:'
    foreach ($b in (Get-Boards)) {
        $d = if ($b.Desc) { $b.Desc } else { $b.File }
        $x = if ($b.Comment) { "  ($($b.Comment))" } else { '' }
        Write-Host ("  {0,-22} {1}{2}" -f $b.Name, $d, $x)
    }
    exit 0
}

if ($Board -or $Layout -or $Type) {
    if (-not ($Board -and $Layout -and $Type)) { Fail 'give -Board, -Layout and -Type (and -Kind), or nothing to be asked' }
    if (-not $Kind) { $Kind = 'release' }
    Write-Conf $Board $Layout $Type $Kind
    exit 0
}

$detected = 0
if ($Detect) {
    if (-not $Esptool -or -not (Test-Path -LiteralPath $Esptool)) { Fail 'no esptool' }
    Write-Host 'Reading the flash chip (hold BOOT and press RESET if it does not connect)...'
    $args2 = @('--chip', 'esp32s3')
    if ($Port) { $args2 += @('--port', $Port) }
    $args2 += 'flash-id'
    # stderr of a native program is an error record in Windows PowerShell 5.1:
    # with 'Stop' the first line would end the script.
    $ErrorActionPreference = 'Continue'
    $out = (& $Esptool @args2 2>&1 | Out-String)
    $ErrorActionPreference = 'Stop'
    if ($out -match '[Ff]lash size:\s*(\d+)MB') {
        $detected = [int]$Matches[1]
        Write-Host "The board has $detected MB of flash."
    } else {
        Write-Host 'Could not read the flash size:'
        Write-Host (($out -split "`r?`n" | Select-Object -Last 5) -join "`n")
    }
}

# ---- interactive -----------------------------------------------------------------
$cur = Get-CurrentBoard
$boards = @(Get-Boards)
Write-Host '1. Board'
for ($i = 0; $i -lt $boards.Count; $i++) {
    $b = $boards[$i]
    $mark = if ($b.Name -eq $cur) { '*' } else { ' ' }
    $d = if ($b.Desc) { $b.Desc } else { $b.File }
    $x = if ($b.Comment) { "  ($($b.Comment))" } else { '' }
    Write-Host (" {0} {1,2}  {2,-22} {3}{4}" -f $mark, ($i + 1), $b.Name, $d, $x)
}
$a = Ask 'Number or name' $cur
$n = 0
if ([int]::TryParse($a, [ref]$n)) {
    if ($n -lt 1 -or $n -gt $boards.Count) { Fail "no board $a" }
    $board = $boards[$n - 1].Name
} else { $board = $a }

Write-Host ''
Write-Host '2. Flash layout (the size of the flash chip; two slots = SD update)'
Write-Host '   16   16 MB, two firmware slots      8ab  8 MB, two slots'
Write-Host '   8     8 MB, one slot                4ab  4 MB, two slots'
Write-Host '   4     4 MB, one slot'
$def = if ($c.LAYOUT) { $c.LAYOUT } else { '16' }
switch ($detected) { 16 { $def = '16' } 8 { $def = '8ab' } 4 { $def = '4ab' } }
if (-not $detected) { Write-Host '   (configure.bat --detect [COMx] reads the size from a board on USB)' }
$layout = Ask 'Layout' $def
if ($detected) {
    $m = switch -Regex ($layout) { '^16$' { 16 } '^8' { 8 } default { 4 } }
    if ($m -ne $detected) { Write-Host "NOTE: the board has $detected MB, the layout is for $m MB." }
}

Write-Host ''
Write-Host '3. Firmware type'
Write-Host '   plain    usual firmware; the chip stays as it is (flashing by cable keeps working)'
Write-Host '   secure   Secure Boot V2 + flash encryption: the first flash burns eFuses'
Write-Host '            (one-time, IRREVERSIBLE); then only firmware signed with keys\ runs'
$type = Ask 'Type' $(if ($c.TYPE) { $c.TYPE } else { 'plain' })
if ($type -eq 'secure' -and $c.TYPE -ne 'secure') {
    Write-Host 'NOTE: lose keys\ and a secured device can never be updated again. Keep two offline copies.'
}
Write-Host ''
$kind = Ask '4. Build (release, debug, hid)' $(if ($c.KIND) { $c.KIND } else { 'release' })
Write-Conf $board $layout $type $kind
exit 0
