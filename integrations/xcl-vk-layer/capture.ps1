param(
    [Parameter(Mandatory)][string]$RuntimeTestBinary,
    [string]$WorkRoot = "$PSScriptRoot/../../.local/native-aperture-proof",
    [string]$GpuQueue = 'tools\gpu-queue.py'
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$binary = (Resolve-Path -LiteralPath $RuntimeTestBinary).Path
if (Test-Path -LiteralPath $WorkRoot) { throw "WorkRoot already exists: $WorkRoot" }
$work = (New-Item -ItemType Directory -Path $WorkRoot).FullName
$names = @('CARGO_TARGET_DIR','OCCAM_DB','OCCAM_COMPUTE_MANIFEST','OCCAM_CAPTURE_ID','VK_LAYER_PATH','VK_INSTANCE_LAYERS')
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name,'Process') }
try {
    $env:CARGO_TARGET_DIR = Join-Path $work 'target'
    Write-Host 'Building the native layer and CLI in an isolated target; first build may take several minutes.'
    & cargo build --manifest-path "$root/Cargo.toml" -p occam-vk-layer -p occam --features occam-vk-layer/journal --locked
    if ($LASTEXITCODE) { throw 'native build failed' }
    $manifest = Get-Content "$root/crates/occam-vk-layer/VkLayer_occam.json" -Raw | ConvertFrom-Json
    $manifest.layer.library_path = Join-Path $env:CARGO_TARGET_DIR 'debug/occam_vk_layer.dll'
    $manifest | ConvertTo-Json -Depth 8 | Set-Content "$work/VkLayer_occam.json"
    $env:OCCAM_DB = Join-Path $work 'capture.sqlite'
    $env:OCCAM_COMPUTE_MANIFEST = Join-Path $PSScriptRoot 'copy-xor.json'
    $env:OCCAM_CAPTURE_ID = [Guid]::NewGuid().ToString('N')
    # Ordinary drive-qualified paths: Vulkan loader search rejects verbatim \?\ paths.
    $env:VK_LAYER_PATH = $work
    $env:VK_INSTANCE_LAYERS = 'VK_LAYER_OCCAM_capture'
    & python $GpuQueue run --resource desktop-rtx5070ti --owner sg-readback@desktop-b92n5l6 `
        --task occam-native-aperture-capture --kind other --timeout 120 --commit-gib 8 `
        --log "$work/capture.log" -- $binary `
        tests::aperture_256gib_tiers_and_gpu_rw --exact --nocapture --test-threads=1
    if ($LASTEXITCODE) { throw "capture test failed: $work/capture.log" }
    $cli = Join-Path $env:CARGO_TARGET_DIR 'debug/occam.exe'
    $counts = & $cli sql $env:OCCAM_DB 'SELECT count(*) AS dispatches FROM dispatches'
    if ($LASTEXITCODE -or ($counts | ConvertFrom-Json).dispatches -ne 5) { throw 'expected five native dispatches' }
    # Replay must not inherit the capture layer or write back into its database.
    foreach ($name in @('OCCAM_DB','OCCAM_COMPUTE_MANIFEST','OCCAM_CAPTURE_ID','VK_LAYER_PATH','VK_INSTANCE_LAYERS')) {
        [Environment]::SetEnvironmentVariable($name,$null,'Process')
    }
    foreach ($id in 1..5) {
        & python $GpuQueue run --resource desktop-rtx5070ti --owner sg-readback@desktop-b92n5l6 `
            --task "occam-native-aperture-replay-$id" --kind other --timeout 120 --commit-gib 8 `
            --log "$work/replay-$id.log" -- $cli verify "$work/capture.sqlite" --dispatch $id
        if ($LASTEXITCODE) { throw "replay failed: $work/replay-$id.log" }
    }
    Write-Host "Five real native-layer dispatches verified: $work/capture.sqlite"
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$saved[$name],'Process') }
}
