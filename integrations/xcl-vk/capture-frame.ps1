param(
    [string]$XclSource = 'C:\Users\kalmarv\code\xcl-vk',
    [string]$SignumRoot = (Resolve-Path "$PSScriptRoot/../..").Path,
    [string]$LayerRoot = $SignumRoot,
    [string]$LayerManifest = "",
    [string]$WorkRoot = "$PSScriptRoot/../../.local/mixed-repro",
    [string]$GpuQueue = 'C:\Users\kalmarv\modding\tools\gpu-queue.py'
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
Copy-Item -LiteralPath "$PSScriptRoot/frame-sample.rs" -Destination "$examples/signum-frame.rs"
$names = @('CARGO_TARGET_DIR','SIGNUM_DB','SIGNUM_GRAPHICS','SIGNUM_PRESENT_START','SIGNUM_PRESENT_COUNT','SIGNUM_CAPTURE_ID','VK_LAYER_PATH','VK_INSTANCE_LAYERS')
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
    Write-Host 'Building the isolated native sample; first build may take several minutes.'
    $env:CARGO_TARGET_DIR = Join-Path $work 'target'
    & cargo build --manifest-path "$checkout/Cargo.toml" -p xcl-vk-runtime --example signum-frame --locked
    if ($LASTEXITCODE) { throw 'native sample build failed' }
    $sample = "$env:CARGO_TARGET_DIR/debug/examples/signum-frame.exe"
    $env:CARGO_TARGET_DIR = Join-Path $SignumRoot 'target'
    & cargo build --manifest-path "$SignumRoot/Cargo.toml" -p signum-frame-replay
    if ($LASTEXITCODE) { throw 'frame replay build failed' }
    $replay = "$env:CARGO_TARGET_DIR/debug/signum-frame.exe"

    if (!$LayerManifest) { $LayerManifest = "$LayerRoot/crates/layer/VkLayer_signum.json" }
    $env:VK_LAYER_PATH = Split-Path -Parent (Resolve-Path $LayerManifest).Path
    $env:SIGNUM_CAPTURE_ID = [guid]::NewGuid().ToString()
    $env:VK_INSTANCE_LAYERS = 'VK_LAYER_SIGNUM_capture'
    $env:SIGNUM_DB = Join-Path $work 'capture.sqlite'
    $env:SIGNUM_GRAPHICS = '1'
    $env:SIGNUM_PRESENT_START = '2'
    $env:SIGNUM_PRESENT_COUNT = '2'
    & python $GpuQueue run --resource desktop-rtx5070ti --owner sg-frame-native@desktop-b92n5l6 --task signum-mixed-capture --kind other --timeout 120 --commit-gib 8 --log "$work/capture.log" -- $sample
    if ($LASTEXITCODE) { throw "capture failed; see $work/capture.log" }
    # gpu-queue returns only after the original process and its children have exited.
    Remove-Item Env:VK_LAYER_PATH,Env:VK_INSTANCE_LAYERS,Env:SIGNUM_GRAPHICS,Env:SIGNUM_PRESENT_START,Env:SIGNUM_PRESENT_COUNT
    $database = $env:SIGNUM_DB
    Remove-Item Env:SIGNUM_DB
    $ids = @(& $replay --list $database)
    if ($LASTEXITCODE -or $ids.Count -ne 2) { throw 'expected two bounded original presentation captures' }
    foreach ($id in $ids) {
        & python $GpuQueue run --resource desktop-rtx5070ti --owner sg-frame-native@desktop-b92n5l6 --task "signum-frame-$id" --kind other --timeout 120 --commit-gib 8 --log "$work/replay-$id.log" -- $replay $database $id
        if ($LASTEXITCODE) { throw "frame $id failed; see $work/replay-$id.log" }
    }
    Write-Host "Original process exited. Verified both mixed frames from $database"
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
}
