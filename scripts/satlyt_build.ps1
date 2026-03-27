param(
  [switch]$HostOnly,
  [switch]$BbbOnly,
  [string]$Target = "armv7-unknown-linux-gnueabihf"
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $scriptDir "..")
Push-Location $repoRoot

try {
  if (-not $BbbOnly) {
    & cargo build --release -p scrap-node --bin satlyt-node
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & cargo build --release -p scrap-node --bin satlyt-bcf-bridge
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & cargo build --release -p scrap-orchestrator --bin satlyt-controller --bin verify_relay_receipt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Output "[satlyt-build] host binaries ready in target/release"
  }

  if (-not $HostOnly) {
    & rustup target add $Target
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & cargo build --release -p scrap-node --bin satlyt-node --target $Target
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & cargo build --release -p scrap-node --bin satlyt-bcf-bridge --target $Target
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Output "[satlyt-build] BBB binary ready in target/$Target/release"
  }
}
finally {
  Pop-Location
}
