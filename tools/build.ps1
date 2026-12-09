param([string]$Output)
$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent $PSScriptRoot
Push-Location $repository
try {
    & cargo build --release `
        -p occam `
        -p occam-vk-layer `
        -p occam-d3d-hook `
        -p occam-d3d-shim-d3d11 `
        -p occam-d3d-shim-dxgi `
        -p occam-d3d-shim-d3d12 `
        -p occam-d3d-shim-nvapi64
    if ($LASTEXITCODE) { throw 'Occam release build failed' }
    $metadata = & cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'Cannot locate Cargo target directory' }
    $release = Join-Path $metadata.target_directory 'release'
    if (!$Output) { $Output = Join-Path $metadata.target_directory 'occam' }
    $bundle = New-Item -ItemType Directory -Force -Path $Output
    $shimsDir = New-Item -ItemType Directory -Force -Path (Join-Path $bundle.FullName 'd3d-shims')
    foreach ($file in 'occam.exe','occam_vk_layer.dll','occam_d3d_hook.dll') {
        Copy-Item -LiteralPath (Join-Path $release $file) -Destination $bundle.FullName
    }
    foreach ($shim in 'd3d11.dll','dxgi.dll','d3d12.dll','nvapi64.dll') {
        $src = Join-Path $release $shim
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination $shimsDir.FullName
        }
    }
    Copy-Item -LiteralPath (Join-Path $release 'occam_d3d_hook.dll') -Destination $shimsDir.FullName
    $manifest = Get-Content -Raw crates/occam-vk-layer/VkLayer_occam.json | ConvertFrom-Json
    $manifest.layer.library_path = '.\occam_vk_layer.dll'
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -Encoding ascii (Join-Path $bundle.FullName 'VkLayer_occam.json')
    Write-Output $bundle.FullName
} finally {
    Pop-Location
}
