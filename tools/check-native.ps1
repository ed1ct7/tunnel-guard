# Run only the offline host. No access to Explorer, the live client or its workers.
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    $manifest = 'src-native/Cargo.toml'
    $offline = @('--locked', '--manifest-path', $manifest, '--no-default-features', '--features', 'probe')
    $tree = & cargo tree @offline --edges normal,build --prefix none
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect offline dependencies.' }
    if ($tree -match '^(tunnel-guard|tauri[\w-]*|webview2[\w-]*|wry) ') {
        throw 'Unexpected desktop or service dependency in offline host.'
    }
    $live = & cargo tree --locked --manifest-path $manifest --edges normal,build --prefix none
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect native dependencies.' }
    if ($live -match '^(tauri[\w-]*|webview2[\w-]*|wry) ') {
        throw 'Unexpected web runtime in native host.'
    }
    & cargo test @offline --release
    if ($LASTEXITCODE -ne 0) { throw 'Native tests failed.' }
    # cargo run selects the requested features even after a live build.
    & cargo run @offline --release
    if ($LASTEXITCODE -ne 0) { throw 'Hidden desktop verification failed.' }
} finally {
    Pop-Location
}
