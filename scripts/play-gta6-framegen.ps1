# One-click GTA VI on trustno1-coder/VIctory-NVIDIA (foxhound base): DLSS Super Resolution and frame
# generation (DLSS's on RTX 40 and later, AMD's FSR 3 on the cards before it).
# PLAY_FRAMEGEN.cmd runs this. What it does, in order:
#   1. finds the game folder (game_dir.txt in the repository folder, else a search of every drive)
#   2. backs up the saves (7952987A in the configured data directory) and checks every file by SHA-256
#   3. gets NVIDIA's DLSS files once (scripts\get-nvidia-sdks.ps1, from github.com/NVIDIA-RTX/Streamline)
#  3b. on a card without DLSS frame generation, gets AMD's FSR 3 files once (scripts\get-amd-fsr.ps1, from
#      github.com/GPUOpen-LibrariesAndSDKs/FidelityFX-SDK): the layer uses FSR 3 there, and without those
#      files frame generation stays off ("FRAME GEN OFF: AMD FSR 3 FILES NOT FOUND" on the start's notice)
#   4. starts scripts\play-foxhound.ps1, which builds the layer the first time (a few minutes)
# Modes: 1 Series X 1440p + DLSS Quality + frame generation 2x (default)
#        2 same without frame generation
#        3 Series S + DLSS Quality + frame generation 2x (faster, softer)
#        4 Series X 1440p + DLSS Performance + frame generation 2x
param(
    [ValidateSet('1', '2', '3', '4', '5', '6')][string]$Mode = '1',
    [string]$GameDir = '',
    [switch]$Check,
    [switch]$NoBackup,
    # 启用人脸网格重定位计算，修复人物只剩眼睛、牙齿而脸部网格缺失的问题。
    [switch]$FaceMeshFix
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent

# 标题管线哈希：前者负责人脸网格重定位，后者负责热浪/折射。
# 默认启动为了性能会同时跳过两者；FaceMeshFix 只保留热浪跳过。
$FACE_MESH_RELOCATION_HASH = '02384a60fda6f2d0'
$HEAT_HAZE_HASH = '731a39171b568298'

# A game folder holds the executable and its data (a lone copy of the exe does not count).
function Test-GameDir([string]$d) {
    # -LiteralPath: folder names with [ ] (common in downloads) are not wildcard patterns.
    if (-not $d -or -not (Test-Path -LiteralPath (Join-Path $d 'game_scarlett_master.exe'))) { return $false }
    return (Test-Path -LiteralPath (Join-Path $d 'shaders.rpf')) -or (Test-Path -LiteralPath (Join-Path $d 'MicrosoftGame.config'))
}
function Find-GameDir {
    $txt = Join-Path $repo 'game_dir.txt'
    if (Test-Path -LiteralPath $txt) {
        $d = (Get-Content -LiteralPath $txt -Encoding UTF8 -TotalCount 1).Trim().Trim('"')
        if (Test-GameDir $d) { return $d }
    }
    foreach ($drive in (Get-PSDrive -PSProvider FileSystem | Where-Object { $null -ne $_.Free })) {
        $cands = @(Get-ChildItem -LiteralPath $drive.Root -Directory -ErrorAction SilentlyContinue)
        $cands += @($cands | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Directory -ErrorAction SilentlyContinue })
        foreach ($c in $cands) { if (Test-GameDir $c.FullName) { return $c.FullName } }
    }
    return $null
}

if (-not $GameDir) { $GameDir = Find-GameDir }
if (-not (Test-GameDir $GameDir)) {
    Write-Host 'Game folder not found. Put its full path on the first line of game_dir.txt in this folder.'
    exit 1
}
$gameExe = Join-Path $GameDir 'game_scarlett_master.exe'

switch ($Mode) {
    '1' { $opts = @{ FrameGen = $true }; $what = 'Series X 2560x1440, DLSS Quality, frame generation 2x' }
    '2' { $opts = @{}; $what = 'Series X 2560x1440, DLSS Quality, no frame generation' }
    '3' { $opts = @{ SeriesS = $true; FrameGen = $true }; $what = 'Series S, DLSS Quality, frame generation 2x' }
    '4' { $opts = @{ Dlss = 'performance'; FrameGen = $true }; $what = 'Series X 2560x1440, DLSS Performance, frame generation 2x' }
    '5' { $opts = @{ SeriesS = $true; Dlss = 'performance'; FrameGen = $true; Fps = 1000 }; $what = 'EXTREME: Series S, DLSS Performance, frame generation 2x, no cap, big pools, High priority' }
    '6' { $opts = @{ Dlss = 'performance'; FrameGen = $true; Fps = 1000 }; $what = 'EXTREME: Series X 2560x1440, DLSS Performance, frame generation 2x, no cap, big pools, High priority' }
}
$sl = Join-Path $repo 'nvidia-sdk\Streamline\bin\x64'
$victory = Join-Path $repo 'target\release\victory.exe'
$fx = Join-Path $repo 'amd-sdk\FidelityFX\bin'

# DLSS frame generation is RTX 40 and later; before it the layer falls back to AMD's FSR 3 (2x at most),
# which needs AMD's own DLLs. The same test the layer makes (victory-gpu, streamline::dlss_framegen_card).
function Test-DlssFrameGenCard([string]$name) {
    if (-not $name) { return $false }
    $u = $name.ToUpperInvariant()
    if ($u -match 'QUADRO') { return $false }
    if ($u -match ' ADA|BLACKWELL|RTX PRO') { return $true }
    return [bool]($u -match 'RTX\s*(40|50)\d\d(?!\d)')
}
$gpuName = (Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'NVIDIA' } | Select-Object -First 1).Name
# Which frame generation is asked for: GTA6_FG_TYPE, then what was last chosen in the F1 menu, which wins
# because play-foxhound.ps1 reads that same file over anything passed to it.
$fgType = 'auto'
if ($env:GTA6_FG_TYPE -in 'auto', 'dlss', 'fsr') { $fgType = $env:GTA6_FG_TYPE }
$menuFile = Join-Path $repo 'victory-settings.txt'
if (Test-Path -LiteralPath $menuFile) {
    foreach ($line in Get-Content -LiteralPath $menuFile) {
        if ($line -match '^\s*VICTORY_MENU_FG_TYPE\s*=\s*(\w*)' -and $Matches[1] -in 'auto', 'dlss', 'fsr') { $fgType = $Matches[1] }
    }
}
# AMD's files are wanted when FSR 3 was chosen outright, or when auto has no DLSS frame generation to use.
$needsFsr = ($fgType -eq 'fsr') -or ($fgType -eq 'auto' -and $gpuName -and -not (Test-DlssFrameGenCard $gpuName))
$hasFsr = Test-Path (Join-Path $fx 'amd_fidelityfx_framegeneration_dx12.dll')
$fsrText = if ($hasFsr) {
    "present ($fx)"
} elseif ($needsFsr) {
    'not yet (downloaded at first start: frame generation on this card needs it)'
} else {
    'not needed (this card does DLSS frame generation)'
}
$hags = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name HwSchMode -ErrorAction SilentlyContinue).HwSchMode
$isWin11 = [Environment]::OSVersion.Version.Build -ge 22000
$hagsOn = ($hags -eq 2) -or ($null -eq $hags -and $isWin11)
$hagsOff = -not $hagsOn
$hagsText = if ($hags -eq 2) {
    'on'
} elseif ($null -eq $hags -and $isWin11) {
    'default (on in Windows 11)'
} else {
    'off: frame generation needs it (Settings > Display > Graphics)'
}

if ($Check) {
    Write-Host "repo:    $repo"
    Write-Host "game:    $gameExe"
    Write-Host "mode:    $Mode ($what)"
    Write-Host "DLSS:    $(if (Test-Path (Join-Path $sl 'sl.interposer.dll')) { 'present' } else { 'not yet (downloaded at first start)' })"
    Write-Host "GPU:     $(if ($gpuName) { $gpuName } else { 'no NVIDIA card found' })"
    Write-Host "FSR 3:   $fsrText"
    Write-Host "built:   $(if (Test-Path $victory) { 'yes' } else { 'no (built at first start)' })"
    Write-Host "HAGS:    $hagsText"
    exit 0
}
if (Get-Process victory -ErrorAction SilentlyContinue) { Write-Host 'The game is already running. Close it first.'; exit 1 }

# 2. Saves backup, verified file by file.
if (-not $NoBackup) {
    # Ask the runner in the same working directory as play-foxhound so path overrides
    # and victory.toml select the same saves for backup and play.
    Push-Location $repo
    $encoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $config = if (Test-Path $victory) { & $victory config }
                  else { cargo run --quiet --locked --release -p victory -- config }
        $dataLine = $config | Select-String '^data_dir\s+: (.+)$'
        if ($LASTEXITCODE -ne 0 -or -not $dataLine) { throw 'Could not determine the save directory for backup.' }
        $src = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
            (Join-Path $dataLine.Matches[0].Groups[1].Value '7952987A'))
    } finally {
        [Console]::OutputEncoding = $encoding
        Pop-Location
    }
    if (Test-Path -LiteralPath $src) {
        $root = if (Test-Path 'D:\') { 'D:\victory-save-backups' } else { Join-Path $env:USERPROFILE 'victory-save-backups' }
        $dst = Join-Path $root ('7952987A-{0:yyyyMMdd-HHmmss}-before-nvidia' -f (Get-Date))
        New-Item -ItemType Directory -Force $root | Out-Null
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
        $files = @(Get-ChildItem -LiteralPath $src -Recurse -File -Force)
        $bad = 0
        foreach ($f in $files) {
            $t = Join-Path $dst $f.FullName.Substring($src.Length)
            try {
                if (-not (Test-Path -LiteralPath $t) -or (Get-FileHash -LiteralPath $f.FullName).Hash -ne (Get-FileHash -LiteralPath $t).Hash) { $bad++ }
            } catch { $bad++ }
        }
        if ($bad) { Write-Host "Save backup check failed ($bad of $($files.Count) files). Not starting."; exit 1 }
        Write-Host "Saves backed up and checked: $dst ($($files.Count) files)"
    }
}

# 3. NVIDIA's DLSS and frame generation files, once.
if (-not (Test-Path (Join-Path $sl 'sl.interposer.dll'))) {
    Write-Host 'Getting NVIDIA DLSS files (about 70 MB, once) ...'
    try { & (Join-Path $PSScriptRoot 'get-nvidia-sdks.ps1') }
    catch { Write-Host "Could not get them ($($_.Exception.Message)): the game runs without DLSS and frame generation." }
}
# 3b. AMD's FSR 3 files, once, where frame generation would use them: a card before RTX 40, or FSR 3 chosen
# in the F1 menu. They are AMD's own, under AMD's licence, and each is checked against the SHA-256 of the
# copy this fork was tested with (scripts\get-amd-fsr.ps1).
if ($opts.FrameGen -and $needsFsr -and -not $hasFsr) {
    if ($fgType -eq 'fsr') {
        Write-Host "FSR 3 frame generation is chosen: getting AMD's files for it (about 30 MB, once) ..."
    } else {
        Write-Host "This card has no DLSS frame generation ($gpuName): getting AMD's FSR 3 files for it (about 30 MB, once) ..."
    }
    try {
        & (Join-Path $PSScriptRoot 'get-amd-fsr.ps1')
        $hasFsr = Test-Path (Join-Path $fx 'amd_fidelityfx_framegeneration_dx12.dll')
    } catch { Write-Host "Could not get them ($($_.Exception.Message)): the game runs without frame generation." }
    if (-not $hasFsr) { Write-Host "AMD's files are still not in ${fx}: frame generation stays off. Get-AMD-FSR.cmd gets them on its own." }
}
if ($hagsOff) { Write-Host 'Hardware-accelerated GPU scheduling is off: frame generation will not work until it is on.' }

# 4. Start (play-foxhound.ps1 builds target\release\victory.exe the first time).
if (-not (Test-Path $victory)) { Write-Host 'First start: building the layer, a few minutes ...' }
Write-Host "Starting GTA VI: $what"
Write-Host 'In the game: F1 settings menu, F3 stats panel. Keep this window open while playing.'
$env:VICTORY_GAME_DIR = $GameDir
$ErrorActionPreference = 'Continue'
# foxhound reads these but play-foxhound.ps1 does not set them: AnyXboxX's worker pools for 16/24+ logical CPUs
# (measured on an RTX 4070 SUPER: heavy scenes +22-29 %) and Vice-Tay's placed order. GTA6_NO_TUNE=1: leave them out.
$cpus = [Environment]::ProcessorCount
$more = @{ VICTORY_PLACED_ORDER = '1' }
if ($cpus -ge 24) { $more.VICTORY_THIN_THREADS = '12'; $more.VICTORY_UNDER_THREADS = '8'; $more.VICTORY_LAND_THREADS = '8' }
elseif ($cpus -ge 16) { $more.VICTORY_THIN_THREADS = '12'; $more.VICTORY_UNDER_THREADS = '8'; $more.VICTORY_LAND_THREADS = '6' }
# Extreme: the landing pool sat full at 8 (x6.1-6.6 of 8 in AnyXboxX's heavy scenes), one more pipeline worker.
if (($Mode -in @('5', '6')) -and $cpus -ge 24) { $more.VICTORY_LAND_THREADS = '12'; $more.VICTORY_PIPELINE_WORKERS = '4' }
if ($env:GTA6_NO_TUNE -eq '1') { $more = @{}; Write-Host 'GTA6_NO_TUNE=1: foxhound defaults (no pool or placed-order tuning).' }
else { Write-Host ("Tuning for {0} logical CPUs: {1}" -f $cpus, (($more.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' ')) }
if ($FaceMeshFix) {
    $more.VICTORY_LEAVE_OUT = $HEAT_HAZE_HASH
    Write-Host "Face mesh relocation enabled (kept $FACE_MESH_RELOCATION_HASH; heat haze remains skipped)."
}
$opts.More = $more
# RTX 50 cards do multi frame generation: 4x there (the layer asks the driver and gives no more than it does).
# GTA6_FRAMEGEN_X=2..6 overrides. RTX 40 stays at 2x, and FSR 3 gives 2x whatever is asked.
$opts.FgType = $fgType
if ($opts.FrameGen) {
    if ($env:GTA6_FRAMEGEN_X -match '^[2-6]$') { $opts.FrameGenX = [int]$env:GTA6_FRAMEGEN_X }
    elseif ($gpuName -match 'RTX\s*50\d\d') { $opts.FrameGenX = 4 }
    $fgx = if ($opts.FrameGenX) { $opts.FrameGenX } else { 2 }
    if ($needsFsr) { $fgx = 2 }
    $fgKind = if ($needsFsr) { 'AMD FSR 3' } else { 'DLSS' }
    Write-Host ('GPU: {0}; frame generation: {1} {2}x' -f $gpuName, $fgKind, $fgx)
}
if ($Mode -in @('5', '6')) {
    # Raise the game to High priority once it is up (the submitting thread is the limit).
    $null = Start-Job -ArgumentList $repo -ScriptBlock {
        param($r)
        $end = (Get-Date).AddMinutes(15)
        while ((Get-Date) -lt $end) {
            $p = Get-Process victory -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$r*" }
            if ($p) { $p | ForEach-Object { $_.PriorityClass = 'High' }; break }
            Start-Sleep -Seconds 2
        }
    }
    Write-Host 'Extreme: the game process goes to High priority once it starts.'
}
& (Join-Path $PSScriptRoot 'play-foxhound.ps1') -Exe $gameExe -Build release @opts
