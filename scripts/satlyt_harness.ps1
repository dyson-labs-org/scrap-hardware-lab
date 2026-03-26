param(
  [ValidateSet("stage_a", "stage_b", "stage_c")]
  [string]$Stage = "stage_a",

  [ValidateSet("positive", "negative")]
  [string]$Case = "positive",

  [string]$Payload = "Payload X"
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $scriptDir "..")
$nodeBin = Join-Path $repoRoot "target\release\satlyt-node.exe"
$ctrlBin = Join-Path $repoRoot "target\release\satlyt-controller.exe"
$verifyBin = Join-Path $repoRoot "target\release\verify_relay_receipt.exe"

if (-not (Test-Path $nodeBin) -or -not (Test-Path $ctrlBin) -or -not (Test-Path $verifyBin)) {
  & (Join-Path $scriptDir "satlyt_build.ps1") -HostOnly
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$controllerConfig = "demo/config/satlyt/$Stage/controller.json"
$node01Config = "demo/config/satlyt/$Stage/node-01.json"
$node02Config = "demo/config/satlyt/$Stage/node-02.json"

$stageRoot = Join-Path $repoRoot "demo\runtime\satlyt\$Stage"
$receiptDir = Join-Path $stageRoot "controller\receipts"
New-Item -ItemType Directory -Force $receiptDir | Out-Null

$receiptOut = Join-Path $receiptDir "$Case`_latest.cbor"
if (Test-Path $receiptOut) { Remove-Item $receiptOut -Force }
$controllerLog = Join-Path $stageRoot "controller\controller_$Case.log"
New-Item -ItemType Directory -Force (Split-Path -Parent $controllerLog) | Out-Null

$node01Proc = $null
$node02Proc = $null

try {
  if ($Stage -eq "stage_a") {
    $node01LogDir = Join-Path $stageRoot "node-01"
    $node02LogDir = Join-Path $stageRoot "node-02"
    New-Item -ItemType Directory -Force $node01LogDir | Out-Null
    New-Item -ItemType Directory -Force $node02LogDir | Out-Null

    $node01Proc = Start-Process -FilePath $nodeBin -ArgumentList "--config", $node01Config -WorkingDirectory $repoRoot -RedirectStandardOutput (Join-Path $node01LogDir "node.log") -RedirectStandardError (Join-Path $node01LogDir "node.err.log") -PassThru
    if ($Case -eq "positive") {
      $node02Proc = Start-Process -FilePath $nodeBin -ArgumentList "--config", $node02Config -WorkingDirectory $repoRoot -RedirectStandardOutput (Join-Path $node02LogDir "node.log") -RedirectStandardError (Join-Path $node02LogDir "node.err.log") -PassThru
    }
    Start-Sleep -Seconds 1
  }

  $controllerArgs = @("--config", $controllerConfig, "--payload", $Payload, "--receipt-out", $receiptOut)
  if ($Case -eq "negative" -and $Stage -ne "stage_a") {
    $controllerArgs += "--tamper-wire-payload"
  }
  & $ctrlBin @controllerArgs *> $controllerLog
  $controllerStatus = $LASTEXITCODE
}
finally {
  if ($node01Proc) { Stop-Process -Id $node01Proc.Id -Force -ErrorAction SilentlyContinue }
  if ($node02Proc) { Stop-Process -Id $node02Proc.Id -Force -ErrorAction SilentlyContinue }
}

if ($Case -eq "positive") {
  if ($controllerStatus -ne 0) {
    Write-Error "[satlyt-harness] FAIL stage=$Stage case=$Case controller_status=$controllerStatus"
    Write-Error "Controller log: $controllerLog"
    exit 1
  }
  if (-not (Test-Path $receiptOut)) {
    Write-Error "[satlyt-harness] FAIL stage=$Stage case=$Case missing receipt $receiptOut"
    exit 1
  }

  $sha = [System.Security.Cryptography.SHA256]::Create()
  $payloadDigest = [System.BitConverter]::ToString(
    $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Payload))
  ).Replace("-", "").ToLowerInvariant()

  & $verifyBin $receiptOut --expected-relayer NODE-01 --expected-counterparty NODE-02 --expected-payload-digest-hex $payloadDigest
  if ($LASTEXITCODE -ne 0) {
    Write-Error "[satlyt-harness] FAIL stage=$Stage case=$Case receipt verification failed"
    exit $LASTEXITCODE
  }

  Write-Output "[satlyt-harness] PASS stage=$Stage case=$Case receipt=$receiptOut"
  exit 0
}

if ($Case -eq "negative") {
  if ($controllerStatus -eq 0) {
    Write-Error "[satlyt-harness] FAIL stage=$Stage case=$Case expected non-zero controller status"
    exit 1
  }
  if (Test-Path $receiptOut) {
    Write-Error "[satlyt-harness] FAIL stage=$Stage case=$Case unexpected receipt $receiptOut"
    exit 1
  }
  Write-Output "[satlyt-harness] PASS stage=$Stage case=$Case controller_status=$controllerStatus"
  exit 0
}
