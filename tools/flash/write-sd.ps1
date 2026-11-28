# write-sd.ps1 [-Card E:]: copies the firmware update of this folder to an
# SD card (2026-11-28, docs\sd_update.md). Called by write-sd.bat.
# Checks the file against SHA256SUMS.txt, copies it to <card>\update\, reads
# the copy back and compares it, and prints the SHA-256 the device shows
# before the update (groups of 4, as on its screen). Without -Card a single
# removable drive is taken; with several the script asks.
param([string]$Card = '')
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

function Fail([string]$m) { Write-Host "write-sd: $m"; exit 1 }

$pkgs = @(Get-ChildItem -LiteralPath 'sd' -Filter 'coldpunk-*.bin' -File -ErrorAction SilentlyContinue)
if ($pkgs.Count -eq 0) { Fail 'no sd\coldpunk-*.bin here (build with keys\: build-update.bat)' }
if ($pkgs.Count -gt 1) { Fail 'more than one file in sd\' }
$pkg = $pkgs[0]
$rel = 'sd/' + $pkg.Name

# The folder itself first: the file must be the one the build wrote.
$want = $null
foreach ($l in (Get-Content -LiteralPath 'SHA256SUMS.txt' -ErrorAction SilentlyContinue)) {
    if ($l -match '^([0-9a-fA-F]{64})  (.+)$' -and $Matches[2] -eq $rel) { $want = $Matches[1].ToLower() }
}
if (-not $want) { Fail "$rel is not in SHA256SUMS.txt" }
$have = (Get-FileHash -LiteralPath $pkg.FullName -Algorithm SHA256).Hash.ToLower()
if ($have -ne $want) { Fail "$rel does not match SHA256SUMS.txt (damaged?)" }

if (-not $Card) {
    $vols = @(Get-Volume | Where-Object { $_.DriveType -eq 'Removable' -and $_.DriveLetter } |
              Sort-Object DriveLetter)
    if ($vols.Count -eq 0) { Fail 'no removable drive found: put the card in, or give it: write-sd.bat E:' }
    if ($vols.Count -eq 1) {
        $Card = "$($vols[0].DriveLetter):"
    } else {
        Write-Host 'Removable drives:'
        foreach ($v in $vols) {
            Write-Host ("  {0}:  {1,-12} {2,6:N1} GB  {3}" -f $v.DriveLetter, $v.FileSystemLabel, ($v.Size / 1GB), $v.FileSystem)
        }
        $a = Read-Host 'Drive letter of the card'
        if (-not $a) { Write-Host 'Nothing written.'; exit 1 }
        $Card = $a.Trim().TrimEnd(':', '\') + ':'
    }
}
$Card = $Card.TrimEnd('\')
if ($Card -match '^[A-Za-z]$') { $Card = "${Card}:" }
if (-not (Test-Path -LiteralPath "$Card\")) { Fail "$Card is not there" }
$a = Read-Host ("Card {0}: write {1} ({2} bytes) to {0}\update\? [y/N]" -f $Card, $pkg.Name, $pkg.Length)
if ($a -notmatch '^(y|yes)$') { Write-Host 'Nothing written.'; exit 1 }

$dir = "$Card\update"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$dst = Join-Path $dir $pkg.Name
$part = "$dst.part"
if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force }
try {
    Copy-Item -LiteralPath $pkg.FullName -Destination $part -Force
    if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force }
    Rename-Item -LiteralPath $part -NewName $pkg.Name
} catch {
    Fail "copy failed (card full or write-protected?): $($_.Exception.Message)"
}
# Read back from the card and compare.
$got = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLower()
if ($got -ne $want) {
    Remove-Item -LiteralPath $dst -Force
    Fail 'the copy on the card differs - removed. Try another card.'
}

Write-Host ''
Write-Host "Written and compared: $dst"
Write-Host 'SHA-256 (the device shows it before the update):'
$u = $want.ToUpper()
for ($r = 0; $r -lt 4; $r++) {
    $g = @(); for ($k = 0; $k -lt 4; $k++) { $g += $u.Substring(($r * 4 + $k) * 4, 4) }
    Write-Host ('  ' + ($g -join ' '))
}
Write-Host ''
Write-Host 'Eject the card ("Safely remove"), put it into the device:'
Write-Host '  Settings -> Update firmware from SD.'
exit 0
