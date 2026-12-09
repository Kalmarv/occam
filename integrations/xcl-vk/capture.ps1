param(
    [string]$XclSource = '$env:XCL_VK_SOURCE',
    [string]$OccamRoot = (Resolve-Path "$PSScriptRoot/../..").Path,
    [string]$WorkRoot = "$PSScriptRoot/../../.local/aperture-repro",
    [string]$GpuQueue = 'tools\gpu-queue.py'
)
$ErrorActionPreference = 'Stop'
$revision = '016ce285e440540adc9b34b9190cc3853e28d50a'
# An absent destination makes every invocation a fresh checkout, build and DB.
if (Test-Path -LiteralPath $WorkRoot) { throw "WorkRoot already exists: $WorkRoot" }
$work = New-Item -ItemType Directory -Path $WorkRoot
$workPath = $work.FullName
$checkout = Join-Path $workPath 'xcl-vk'
& git clone --no-hardlinks --no-checkout $XclSource $checkout
if ($LASTEXITCODE) { throw 'isolated clone failed' }
& git -C $checkout checkout --detach $revision
if ($LASTEXITCODE) { throw "source does not contain pinned revision $revision" }
& git -C $checkout apply --check "$PSScriptRoot/capture.patch"
if ($LASTEXITCODE) { throw 'capture patch does not apply' }
& git -C $checkout apply "$PSScriptRoot/capture.patch"
if ($LASTEXITCODE) { throw 'capture patch failed' }
$manifest = Join-Path $checkout 'crates/xcl-vk-runtime/Cargo.toml'
$probe = ((Resolve-Path "$OccamRoot/crates/occam-vk-probe").Path).Replace('\', '/')
[IO.File]::WriteAllText($manifest, ([IO.File]::ReadAllText($manifest)).Replace('OCCAM_PROBE_PATH', $probe))
$oldTarget = $env:CARGO_TARGET_DIR
$oldDb = $env:OCCAM_DB
try {
    $env:CARGO_TARGET_DIR = Join-Path $workPath 'target'
    $env:OCCAM_DB = Join-Path $workPath 'capture.sqlite'
    Write-Host 'Building the isolated runtime; first build may take several minutes.'
    $artifacts = @(& cargo test --manifest-path "$checkout/Cargo.toml" -p xcl-vk-runtime --locked --no-run --message-format=json)
    if ($LASTEXITCODE) { throw 'isolated runtime build failed' }
    $binaries = @($artifacts | ForEach-Object {
        $event = $_ | ConvertFrom-Json
        if ($event.reason -eq 'compiler-artifact' -and $event.target.name -eq 'xcl_vk_runtime' -and $event.executable) {
            $event.executable
        }
    })
    if ($binaries.Count -ne 1) { throw "expected one runtime unit-test binary, got $($binaries.Count)" }
    & python $GpuQueue run --resource desktop-rtx5070ti --owner sg-readback@desktop-b92n5l6 `
        --task occam-real-aperture-capture --kind other --timeout 120 --commit-gib 8 `
        --log "$workPath/capture.log" -- $binaries[0] `
        tests::aperture_256gib_tiers_and_gpu_rw --exact --nocapture --test-threads=1
    if ($LASTEXITCODE) { throw "GPU capture failed; see $workPath/capture.log" }
    Write-Host "Captured database: $env:OCCAM_DB"
} finally {
    $env:CARGO_TARGET_DIR = $oldTarget
    $env:OCCAM_DB = $oldDb
}
