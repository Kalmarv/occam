param([Parameter(Mandatory=$true)][string]$Checkout)
$ErrorActionPreference = 'Stop'
$occamRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path.Replace('\','/')
$checkoutRoot = (Resolve-Path $Checkout).Path
$patch = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'capture.patch'))
$patch = $patch.Replace('OCCAM_DESCRIPTORS_CRATE', "$occamRoot/crates/occam-vk-descriptors").Replace('OCCAM_STORE_CRATE', "$occamRoot/crates/occam-vk-store")
$temporaryPatch = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
try {
    [IO.File]::WriteAllText($temporaryPatch, $patch, [Text.UTF8Encoding]::new($false))
    git -C $checkoutRoot apply --check $temporaryPatch
    if ($LASTEXITCODE -ne 0) { throw 'Descriptor integration patch does not apply cleanly' }
    git -C $checkoutRoot apply $temporaryPatch
    if ($LASTEXITCODE -ne 0) { throw 'Descriptor integration patch failed' }
} finally {
    Remove-Item -LiteralPath $temporaryPatch -Force
}
