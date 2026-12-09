param([string]$Output)
$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent $PSScriptRoot
Push-Location $repository
try {
    & cargo build --release -p occam -p occam-vk-layer
    if ($LASTEXITCODE) { throw 'Occam release build failed' }
    $metadata = & cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'Cannot locate Cargo target directory' }
    $release = Join-Path $metadata.target_directory 'release'
    if (!$Output) { $Output = Join-Path $metadata.target_directory 'occam' }
    $bundle = New-Item -ItemType Directory -Force -Path $Output
    foreach ($file in 'occam.exe','occam_vk_layer.dll') {
        Copy-Item -LiteralPath (Join-Path $release $file) -Destination $bundle.FullName
    }
    $manifest = Get-Content -Raw crates/occam-vk-layer/VkLayer_occam.json | ConvertFrom-Json
    $manifest.layer.library_path = '.\occam_vk_layer.dll'
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -Encoding ascii (Join-Path $bundle.FullName 'VkLayer_occam.json')
    Write-Output $bundle.FullName
} finally {
    Pop-Location
}
