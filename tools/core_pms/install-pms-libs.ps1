# Swaps the ESP32-S3 libraries of the Arduino esp32 core 3.3.11 for the
# ColdPunk build with PMS (memory protection) on, or puts the stock ones back.
# build.bat / build-*.bat call it by themselves before every build (0.3.46,
# tools\build\lib.bat :pms); by hand:
#
#   powershell -ExecutionPolicy Bypass -File install-pms-libs.ps1 [-Zip <archive>]
#   ... -Restore                         back to the stock libraries
#   ... -Project C:\path\to\ColdPunk     another copy of the project (its toolchain\)
#   ... -Data <arduino-cli data folder>  only that one (what lib.bat passes)
#
# Exit codes: 0 done (or nothing to do), 1 error, 3 the core is not downloaded yet.
# The stock folder is kept next to it as <name>.stock (never deleted).
param([string]$Zip = "", [switch]$Restore, [string]$Project = "", [string]$Data = "",
      [string]$Cache = "", [string]$Build = "")
$ErrorActionPreference = "Stop"
# A path like C:\x\ColdPunk\ comes through cmd as C:\x\ColdPunk" (the \" before
# the closing quote): drop quotes and trailing slashes.
function Clean([string]$p) { return $p.Trim().Trim('"').TrimEnd('\', '/') }
$Project = Clean $Project; $Data = Clean $Data; $Zip = $Zip.Trim().Trim('"')
$Cache = Clean $Cache; $Build = Clean $Build
$ZipSha = "f86a4ea92a0cbf45a8342eb29e2524235061cce7d11fa01fa9d0ca0ac5e3e849"
$Marker = "^CONFIG_ESP_SYSTEM_MEMPROT_FEATURE=y"

function IsPms([string]$d) {
    return [bool](Select-String -LiteralPath (Join-Path $d "sdkconfig") -Pattern $Marker -Quiet)
}

# Where the core's S3 libraries are: the Arduino IDE / plain arduino-cli
# layout packages\esp32\tools\esp32s3-libs\3.3.11, or the folders arduino-cli
# makes for sketch.yaml profiles (build.bat) under internal\. A folder counts
# when it holds sdkconfig and its path names esp32s3-libs and 3.3.11.
function FindLibs([string]$root) {
    $found = @()
    foreach ($sub in @("packages\esp32\tools", "internal")) {
        $base = Join-Path $root $sub
        if (-not (Test-Path -LiteralPath $base)) { continue }
        Get-ChildItem -LiteralPath $base -Recurse -Depth 3 -Filter "sdkconfig" -File -ErrorAction SilentlyContinue |
            ForEach-Object { $_.DirectoryName } |
            Where-Object { $_ -match "esp32s3-libs" -and $_ -match "3\.3\.11" -and $_ -notmatch "\.(stock|new-|pms)" } |
            ForEach-Object { $found += $_ }
    }
    return $found | Select-Object -Unique
}

if ($Data) {
    $roots = @($Data)
} else {
    if (-not $Project) { $Project = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path }
    if (-not (Test-Path -LiteralPath $Project)) { throw "project folder not found: $Project" }
    $roots = @((Join-Path $Project "toolchain\data"), "$env:LOCALAPPDATA\Arduino15",
               "$env:USERPROFILE\.arduino15") | Select-Object -Unique
}
$dirs = @()
foreach ($r in $roots) { $dirs += FindLibs $r }
if ($dirs.Count -eq 0) {
    Write-Host "PMS: the ESP32 core 3.3.11 is not downloaded yet ($($roots -join ', '))"
    exit 3
}

# Only what has to change.
$todo = @($dirs | Where-Object { if ($Restore) { IsPms $_ } else { -not (IsPms $_) } })
if ($todo.Count -eq 0) {
    if ($Restore) { Write-Host "PMS: off (stock core libraries)" } else { Write-Host "PMS: core libraries with PMS already in place" }
    exit 0
}

if (-not $Restore) {
    if (-not $Zip) {
        $Zip = Join-Path $PSScriptRoot "esp32s3-libs-3.3.11-pms.zip"
        if (-not (Test-Path -LiteralPath $Zip)) {
            # The archive is kept in parts (one file is too big to copy in one piece).
            $parts = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter "esp32s3-libs-3.3.11-pms.zip.part*" | Sort-Object Name)
            if ($parts.Count -eq 0) { throw "no esp32s3-libs-3.3.11-pms.zip (or .part files) in $PSScriptRoot" }
            $out = [System.IO.File]::Create($Zip)
            foreach ($p in $parts) { $b = [System.IO.File]::ReadAllBytes($p.FullName); $out.Write($b, 0, $b.Length) }
            $out.Close()
            Write-Host "joined $($parts.Count) parts into $Zip"
        }
    }
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $Zip).Hash.ToLower()
    if ($h -ne $ZipSha) { throw "archive checksum mismatch: $h" }
}

foreach ($d in $todo) {
    $stock = "$d.stock"
    if ($Restore) {
        if (-not (Test-Path -LiteralPath $stock)) { Write-Host "$d : no stock copy, nothing to restore"; continue }
        $pms = "$d.pms"
        if (Test-Path -LiteralPath $pms) { Remove-Item -Recurse -Force -LiteralPath $pms }
        Move-Item -LiteralPath $d $pms
        Move-Item -LiteralPath $stock $d
        Write-Host "PMS off: stock libraries back in $d"
        continue
    }
    if ((Test-Path -LiteralPath "$d.pms") -and (IsPms "$d.pms")) {      # kept by -Restore before
        if (Test-Path -LiteralPath $stock) { Remove-Item -Recurse -Force -LiteralPath $d } else { Move-Item -LiteralPath $d $stock }
        Move-Item -LiteralPath "$d.pms" $d
        Write-Host "PMS on: core libraries with PMS back in $d"
        continue
    }
    # Unpacked next to the target: Move-Item cannot move a folder to another
    # drive (build.bat maps toolchain\ to a drive letter with subst).
    $tmp = "$d.new-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
    Write-Host "PMS: unpacking the core libraries with PMS (about 230 MB)..."
    New-Item -ItemType Directory -Path $tmp | Out-Null
    # tar (Windows 10 1803+) is many times faster than Expand-Archive.
    $tar = Get-Command tar.exe -ErrorAction SilentlyContinue
    if ($tar) { & $tar.Source -xf $Zip -C $tmp; if ($LASTEXITCODE -ne 0) { throw "tar could not unpack $Zip" } }
    else { Expand-Archive -LiteralPath $Zip -DestinationPath $tmp }
    $src = Join-Path $tmp "esp32s3-libs"
    if (-not (IsPms $src)) { Remove-Item -Recurse -Force -LiteralPath $tmp; throw "the archive is not the PMS build" }
    if (-not (Test-Path -LiteralPath $stock)) {
        Move-Item -LiteralPath $d $stock
    } else {
        Remove-Item -Recurse -Force -LiteralPath $d      # an earlier PMS install; the stock copy stays
    }
    Move-Item -LiteralPath $src $d
    Remove-Item -Recurse -Force -LiteralPath $tmp
    Write-Host "PMS on: core libraries with PMS in $d (stock kept as $stock)"
}

# The core and the sketch were compiled against the other sdkconfig.h.
foreach ($c in @($Cache, $Build)) {
    if ($c -and (Test-Path -LiteralPath $c)) {
        Remove-Item -Recurse -Force -LiteralPath $c
        Write-Host "removed $c (rebuilt from scratch)"
    }
}
if (-not $Data) { Write-Host "Done. Rebuild from scratch: delete toolchain\build and toolchain\cache, or the Arduino IDE build cache." }
exit 0
