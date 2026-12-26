$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '../..')
if (!$env:SOURCE_DATE_EPOCH) { $env:SOURCE_DATE_EPOCH = '1767225600' }
$env:CARGO_INCREMENTAL = '0'
# Native AWS-LC diagnostics retain the actual Cargo registry path.
if (!$env:CARGO_HOME -or ![IO.Path]::IsPathFullyQualified($env:CARGO_HOME)) {
    throw 'Set CARGO_HOME to a fixed absolute cache path outside user profiles'
}
$cargoHome = [IO.Path]::GetFullPath($env:CARGO_HOME)
if ($cargoHome.StartsWith("$env:USERPROFILE\", [StringComparison]::OrdinalIgnoreCase) -or
    $cargoHome -match '^[A-Za-z]:\\Users\\') {
    throw 'Use a neutral CARGO_HOME outside user profiles'
}
$sysroot = rustc --print sysroot
if ($LASTEXITCODE -or !$sysroot) { throw 'Cannot locate Rust sysroot' }
$env:CARGO_ENCODED_RUSTFLAGS = @(
    "--remap-path-prefix=$sysroot=/rust"
    "--remap-path-prefix=$PWD=/stpt"
    "--remap-path-prefix=$cargoHome=/cargo"
    '-Clink-arg=/Brepro'
    '-Clink-arg=/PDBALTPATH:%_PDB%'
) -join [char]31
cargo build --locked --release --target-dir target
if ($LASTEXITCODE) { exit $LASTEXITCODE }
python -B packaging/windows/check_paths.py target/release/stpt.exe
exit $LASTEXITCODE
