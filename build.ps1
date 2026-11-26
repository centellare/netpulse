$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:USERPROFILE\.local\w64devkit\bin;$env:PATH"
cargo test -- --nocapture
cargo build --release
Write-Host "Ready: $PSScriptRoot\target\release\netpulse.exe"
