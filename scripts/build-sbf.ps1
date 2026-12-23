$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# Folder that holds Anza platform-tools v1.59 in a "platform-tools" subfolder.
# Override with $env:SOLMANDATE_TOOLCHAIN. Default: ".toolchain" next to this repository.
$tc = if ($env:SOLMANDATE_TOOLCHAIN) { $env:SOLMANDATE_TOOLCHAIN } else { Join-Path (Split-Path -Parent $root) '.toolchain' }
$pt = "$tc\platform-tools"
if (-not (Test-Path "$pt\rust\bin\cargo.exe")) {
    throw "Anza platform-tools not found in $pt. Get v1.59 from https://github.com/anza-xyz/platform-tools/releases and set SOLMANDATE_TOOLCHAIN. You do not need this to run the tests or demo: target/deploy/solmandate.so is in the repository."
}

New-Item -ItemType Directory -Force -Path "$tc\cargo-home", "$tc\tmp", "$root\target\deploy" | Out-Null

$env:CARGO_HOME = "$tc\cargo-home"
$env:CARGO_TARGET_DIR = "$root\target"
$env:TEMP = "$tc\tmp"
$env:TMP = "$tc\tmp"
$env:RUSTC = "$pt\rust\bin\rustc.exe"
$env:PATH = "$pt\rust\bin;$pt\llvm\bin;$env:PATH"

Push-Location "$root\programs\solmandate"
try {
    & "$pt\rust\bin\cargo.exe" build --release --target sbpfv3-solana-solana
    if ($LASTEXITCODE -ne 0) { throw "cargo build sbpfv3-solana-solana failed with exit code $LASTEXITCODE" }
    $built = Get-ChildItem "$root\target\sbpfv3-solana-solana\release\*.so" | Select-Object -First 1
    if (-not $built) {
        $built = Get-ChildItem "$root\target\sbpfv3-solana-solana\release\solmandate.*" | Where-Object { $_.Extension -in '.so','.dll' } | Select-Object -First 1
    }
    if (-not $built) { throw "Compiled SBPFv3 shared object not found in target\sbpfv3-solana-solana\release" }
    $dest = "$root\target\deploy\solmandate.so"
    Copy-Item -Force $built.FullName $dest
    $hash = (Get-FileHash -Algorithm SHA256 $dest).Hash.ToLower()
    $size = (Get-Item $dest).Length
    Write-Output "BUILT_SBF=$dest"
    Write-Output "SIZE_BYTES=$size"
    Write-Output "SHA256=$hash"
} finally {
    Pop-Location
}
