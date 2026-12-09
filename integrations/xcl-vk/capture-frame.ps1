param(
    [string]$XclSource = '$env:XCL_VK_SOURCE',
    [string]$OccamRoot = (Resolve-Path "$PSScriptRoot/../..").Path,
    [string]$LayerRoot = $OccamRoot,
    [string]$LayerManifest = "",
    [string]$WorkRoot = "$PSScriptRoot/../../.local/mixed-repro",
    [string]$GpuQueue = 'tools\gpu-queue.py'
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $WorkRoot) { throw "WorkRoot already exists: $WorkRoot" }
$work = (New-Item -ItemType Directory -Path $WorkRoot).FullName
$checkout = Join-Path $work 'xcl-vk'
& git clone --no-hardlinks --no-checkout $XclSource $checkout
if ($LASTEXITCODE) { throw 'isolated clone failed' }
& git -C $checkout checkout --detach 016ce285e440540adc9b34b9190cc3853e28d50a
if ($LASTEXITCODE) { throw 'pinned xcl revision unavailable' }
$examples = Join-Path $checkout 'crates/xcl-vk-runtime/examples'
New-Item -ItemType Directory -Force -Path $examples | Out-Null
Copy-Item -LiteralPath "$PSScriptRoot/frame-sample.rs" -Destination "$examples/occam-vk-frame.rs"
$names = @('CARGO_TARGET_DIR','OCCAM_DB','OCCAM_GRAPHICS','OCCAM_PRESENT_START','OCCAM_PRESENT_COUNT','OCCAM_CAPTURE_ID','VK_LAYER_PATH','VK_INSTANCE_LAYERS')
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
    Write-Host 'Building the isolated native sample; first build may take several minutes.'
    $env:CARGO_TARGET_DIR = Join-Path $work 'target'
    & cargo build --manifest-path "$checkout/Cargo.toml" -p xcl-vk-runtime --example occam-vk-frame --locked
    if ($LASTEXITCODE) { throw 'native sample build failed' }
    $sample = "$env:CARGO_TARGET_DIR/debug/examples/occam-vk-frame.exe"
    $env:CARGO_TARGET_DIR = Join-Path $OccamRoot 'target'
    & cargo build --manifest-path "$OccamRoot/Cargo.toml" -p occam-vk-frame-replay
    if ($LASTEXITCODE) { throw 'frame replay build failed' }
    $replay = "$env:CARGO_TARGET_DIR/debug/occam-vk-frame.exe"

    if (!$LayerManifest) { $LayerManifest = "$LayerRoot/crates/occam-vk-layer/VkLayer_occam.json" }
    $env:VK_LAYER_PATH = Split-Path -Parent (Resolve-Path $LayerManifest).Path
    $env:OCCAM_CAPTURE_ID = [guid]::NewGuid().ToString()
    $env:VK_INSTANCE_LAYERS = 'VK_LAYER_OCCAM_capture'
    $env:OCCAM_DB = Join-Path $work 'capture.sqlite'
    $env:OCCAM_GRAPHICS = '1'
    $env:OCCAM_PRESENT_START = '2'
    $env:OCCAM_PRESENT_COUNT = '2'
    & python $GpuQueue run --resource desktop-rtx5070ti --owner sg-frame-native@desktop-b92n5l6 --task occam-mixed-capture --kind other --timeout 120 --commit-gib 8 --log "$work/capture.log" -- $sample
    if ($LASTEXITCODE) { throw "capture failed; see $work/capture.log" }
    # gpu-queue returns only after the original process and its children have exited.
    Remove-Item Env:VK_LAYER_PATH,Env:VK_INSTANCE_LAYERS,Env:OCCAM_GRAPHICS,Env:OCCAM_PRESENT_START,Env:OCCAM_PRESENT_COUNT
    $database = $env:OCCAM_DB
    Remove-Item Env:OCCAM_DB
    $ids = @(& $replay --list $database)
    if ($LASTEXITCODE -or $ids.Count -ne 2) { throw 'expected two bounded original presentation captures' }
    foreach ($id in $ids) {
        & python $GpuQueue run --resource desktop-rtx5070ti --owner sg-frame-native@desktop-b92n5l6 --task "occam-vk-frame-$id" --kind other --timeout 120 --commit-gib 8 --log "$work/replay-$id.log" -- $replay $database $id
        if ($LASTEXITCODE) { throw "frame $id failed; see $work/replay-$id.log" }
    }
    Write-Host "Original process exited. Verified both mixed frames from $database"
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
}
