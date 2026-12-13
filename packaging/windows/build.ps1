$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '../..')
if (!$env:SOURCE_DATE_EPOCH) { $env:SOURCE_DATE_EPOCH = '1767225600' }
$env:CARGO_INCREMENTAL = '0'
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$env:CARGO_ENCODED_RUSTFLAGS = @(
    "--remap-path-prefix=$PWD=/stpt"
    "--remap-path-prefix=$cargoHome=/cargo"
    '-Clink-arg=/Brepro'
    '-Clink-arg=/PDBALTPATH:%_PDB%'
) -join [char]31
cargo build --locked --release --target-dir target
exit $LASTEXITCODE
