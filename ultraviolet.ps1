# Ultraviolet - script hote Windows : start | stop | update | status | logs
#
# Portage de ./ultraviolet (bash). Meme comportement : une image, un conteneur,
# 127.0.0.1:${UV_PORT:-7777} seulement. Docker Desktop doit etre demarre.
#
# Usage :
#   powershell -ExecutionPolicy Bypass -File .\ultraviolet.ps1 start
#   powershell -ExecutionPolicy Bypass -File .\ultraviolet.ps1 start -DataDir D:\uv-data
#
# Options :
#   -DataDir <chemin>  stocke les projets dans ce dossier au lieu du volume nomme.
#                      Le choix est garde dans ultraviolet.config.json (a cote de ce script).
#   -NoBrowser         n'ouvre pas le navigateur
#   -DryRun            affiche les commandes docker sans les executer
#
# Variables d'environnement (memes noms que le script bash) :
#   UV_PORT, UV_MEMORY (6g), UV_CPUS (4), UV_IMAGE (ultraviolet:local),
#   UV_CONTAINER (ultraviolet), UV_VOLUME (ultraviolet-data), UV_DATA_DIR (= -DataDir),
#   UV_ANALYSIS_TIMEOUT_MS, UV_MAX_UPLOAD_MB

[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [ValidateSet('start', 'stop', 'update', 'status', 'logs', '')]
  [string]$Command = '',
  [string]$DataDir = '',
  [switch]$NoBrowser,
  [switch]$DryRun,
  [switch]$Help
)

$ErrorActionPreference = 'Stop'

$Image = if ($env:UV_IMAGE) { $env:UV_IMAGE } else { 'ultraviolet:local' }
$Container = if ($env:UV_CONTAINER) { $env:UV_CONTAINER } else { 'ultraviolet' }
$Volume = if ($env:UV_VOLUME) { $env:UV_VOLUME } else { 'ultraviolet-data' }
$Port = if ($env:UV_PORT) { $env:UV_PORT } else { '7777' }
$Memory = if ($env:UV_MEMORY) { $env:UV_MEMORY } else { '6g' }
$Cpus = if ($env:UV_CPUS) { $env:UV_CPUS } else { '4' }
$AnalysisTimeoutMs = $env:UV_ANALYSIS_TIMEOUT_MS
$MaxUploadMb = $env:UV_MAX_UPLOAD_MB
$OpenBrowser = -not $NoBrowser
$Url = "http://127.0.0.1:$Port/"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConfigPath = Join-Path $ScriptDir 'ultraviolet.config.json'

function Say([string]$Message) { Write-Host $Message }
function Fail([string]$Message) {
  [Console]::Error.WriteLine("ultraviolet: $Message")
  exit 1
}

# Appelle docker avec ErrorActionPreference='Continue' en portee locale.
# Windows PowerShell 5.1 transforme le stderr d'une commande native en erreur
# terminante sous 'Stop' ; on decide donc seulement par le code de sortie.
# Renvoie @{ Code; Output } (Output = stdout+stderr).
function Invoke-Native {
  param([string[]]$Arguments)
  $ErrorActionPreference = 'Continue'
  $output = & docker @Arguments 2>&1
  return @{ Code = $LASTEXITCODE; Output = $output }
}

# Lance docker, ou n'affiche la commande en mode -DryRun.
function Invoke-Docker {
  param([string[]]$Arguments, [switch]$Quiet)
  if ($DryRun) {
    Say ('docker ' + ($Arguments -join ' '))
    return ''
  }
  $r = Invoke-Native -Arguments $Arguments
  if ($Quiet) { return $r }
  if ($r.Code -ne 0) { throw "docker $($Arguments -join ' ') failed ($($r.Code)): $($r.Output)" }
  return $r.Output
}

# Docker existe-t-il, et le demon repond-il ?
function Require-Docker {
  if ($DryRun) { return }
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Fail 'Docker is not installed. Install Docker Desktop (https://docs.docker.com/desktop/setup/install/windows-install/) and run this command again.'
  }
  if ((Invoke-Native -Arguments @('info')).Code -ne 0) {
    Fail "Docker is installed but cannot be reached. Start Docker Desktop and wait until it says 'Engine running', then run this command again."
  }
}

function Get-ContainerState {
  if ($DryRun) { return 'absent' }
  $r = Invoke-Native -Arguments @('inspect', '-f', '{{.State.Status}}', $Container)
  if ($r.Code -ne 0) { return 'absent' }
  return ($r.Output | Select-Object -First 1).Trim()
}

function Test-ImageExists {
  if ($DryRun) { return $false }
  return ((Invoke-Native -Arguments @('image', 'inspect', $Image)).Code -eq 0)
}

function Test-Health {
  try {
    Invoke-RestMethod -Uri ($Url + 'api/uv/health') -TimeoutSec 2 -Method Get | Out-Null
    return $true
  } catch { return $false }
}

function Wait-Healthy {
  $deadline = (Get-Date).AddSeconds(60)
  Write-Host -NoNewline 'Waiting for the service'
  while ((Get-Date) -lt $deadline) {
    if (Test-Health) { Write-Host ' ready.'; return $true }
    if ((Get-ContainerState) -ne 'running') {
      Write-Host ''
      Say 'Container stopped unexpectedly. Last logs:'
      (Invoke-Native -Arguments @('logs', '--tail', '30', $Container)).Output | Write-Host
      return $false
    }
    Write-Host -NoNewline '.'
    Start-Sleep -Seconds 1
  }
  Write-Host ''
  Say "The service did not answer on ${Url}api/uv/health within 60s. Last logs:"
  (Invoke-Native -Arguments @('logs', '--tail', '30', $Container)).Output | Write-Host
  return $false
}

function Open-Browser {
  if (-not $OpenBrowser) { Say "Open $Url in your browser."; return }
  Start-Process $Url
}

function Build-Image {
  Say "Building $Image from $ScriptDir (this can take a few minutes the first time)..."
  if ($DryRun) { Say "docker build -t $Image $ScriptDir"; return }
  # Sortie en direct (pas de capture) : la progression reste visible pendant le build.
  $ErrorActionPreference = 'Continue'
  & docker build -t $Image $ScriptDir
  if ($LASTEXITCODE -ne 0) { Fail "docker build failed ($LASTEXITCODE). See the output above." }
}

# -DataDir : chemin donne, sinon celui de la config, sinon le volume nomme.
function Resolve-DataMount {
  $dir = $null
  if ($DataDir) { $dir = $DataDir }
  elseif ($env:UV_DATA_DIR) { $dir = $env:UV_DATA_DIR }
  if ($dir) {
    $full = [System.IO.Path]::GetFullPath($dir)
    if (-not $DryRun) { New-Item -ItemType Directory -Force -Path $full | Out-Null }
    if (-not $DryRun) {
      @{ dataDir = $full } | ConvertTo-Json | Set-Content -Path $ConfigPath -Encoding UTF8
    }
    return "${full}:/data"
  }
  if (Test-Path $ConfigPath) {
    $saved = (Get-Content $ConfigPath -Raw | ConvertFrom-Json).dataDir
    if ($saved) { return "${saved}:/data" }
  }
  return "${Volume}:/data"
}

function Cmd-Start {
  Require-Docker
  if (-not (Test-ImageExists)) { Build-Image }

  switch (Get-ContainerState) {
    'running' {
      Say 'Ultraviolet is already running.'
      Wait-Healthy | Out-Null
      Open-Browser
      return
    }
    'exited' {
      # Le volume garde les projets : on repart proprement, pas de bind obsolete.
      Invoke-Docker -Arguments @('rm', '-f', $Container) -Quiet | Out-Null
    }
  }

  $mount = Resolve-DataMount
  Say "Starting Ultraviolet on $Url (memory $Memory, cpus $Cpus, data $mount)"
  $args = @(
    'run', '-d', '--name', $Container, '--restart', 'unless-stopped',
    '--memory', $Memory, '--cpus', $Cpus,
    '-p', "127.0.0.1:${Port}:7777",
    '-v', $mount
  )
  if ($AnalysisTimeoutMs) { $args += @('-e', "UV_ANALYSIS_TIMEOUT_MS=$AnalysisTimeoutMs") }
  if ($MaxUploadMb) { $args += @('-e', "UV_MAX_UPLOAD_MB=$MaxUploadMb") }
  $args += $Image
  $run = Invoke-Docker -Arguments $args -Quiet
  if (-not $DryRun -and $run.Code -ne 0) { Fail "docker run failed: $($run.Output)" }

  if ($DryRun) { Say 'dry run: no container started, no health check.'; return }
  if (-not (Wait-Healthy)) { exit 1 }
  Open-Browser
}

function Cmd-Stop {
  Require-Docker
  if ((Get-ContainerState) -eq 'absent') { Say 'Ultraviolet is not running.'; return }
  Invoke-Docker -Arguments @('stop', $Container) -Quiet | Out-Null
  Invoke-Docker -Arguments @('rm', '-f', $Container) -Quiet | Out-Null
  Say "Ultraviolet stopped. Your projects are kept in the $Volume volume (or in your -DataDir folder)."
}

function Cmd-Update {
  Require-Docker
  $wasRunning = $false
  switch (Get-ContainerState) {
    'running' { $wasRunning = $true }
    'exited' { Invoke-Docker -Arguments @('rm', '-f', $Container) -Quiet | Out-Null }
  }
  Build-Image
  if ($wasRunning) {
    Invoke-Docker -Arguments @('rm', '-f', $Container) -Quiet | Out-Null
    Cmd-Start
  } else {
    Say "Image rebuilt. Run '.\ultraviolet.ps1 start' to use it."
  }
}

function Cmd-Status {
  Require-Docker
  $state = Get-ContainerState
  $imageState = if (Test-ImageExists) { 'present' } else { 'missing' }
  Say "image     : $Image ($imageState)"
  Say "container : $Container ($state)"
  if ($state -eq 'running') {
    (Invoke-Native -Arguments @('stats', '--no-stream', '--format', 'cpu {{.CPUPerc}}  mem {{.MemUsage}}', $Container)).Output | Write-Host
    if (Test-Health) {
      Say ('health    : ' + (Invoke-RestMethod -Uri ($Url + 'api/uv/health') -TimeoutSec 2 | ConvertTo-Json -Compress))
    } else {
      Say "health    : no answer on ${Url}api/uv/health"
    }
  }
  Say "url       : $Url"
}

function Cmd-Logs {
  Require-Docker
  if ((Get-ContainerState) -eq 'absent') {
    Fail "no container named '$Container'. Start it with: .\ultraviolet.ps1 start"
  }
  $ErrorActionPreference = 'Continue'
  & docker logs -f --tail 200 $Container
}

function Show-Usage {
  @"
Ultraviolet - local decompiler UI

Usage: .\ultraviolet.ps1 <command> [-DataDir <path>] [-NoBrowser] [-DryRun]

Commands:
  start     build the image if needed, start the container and open the browser
  stop      stop and remove the container (your projects stay in the volume)
  update    rebuild the image from this repository, restart if it was running
  status    show the container state, health and resource usage
  logs      follow the service logs

Options:
  -DataDir <path>  keep projects in this folder instead of the Docker volume
                   (remembered in ultraviolet.config.json)
  -NoBrowser       do not open the browser
  -DryRun          print the docker commands without running them

Environment: UV_PORT ($Port), UV_MEMORY ($Memory), UV_CPUS ($Cpus),
             UV_IMAGE ($Image), UV_VOLUME ($Volume), UV_DATA_DIR,
             UV_ANALYSIS_TIMEOUT_MS (analysis time limit, default 30 min),
             UV_MAX_UPLOAD_MB (max import size, default 200)
"@ | Write-Host
}

if ($Help -or -not $Command) { Show-Usage; if ($Help) { exit 0 } else { exit 1 } }

switch ($Command) {
  'start' { Cmd-Start }
  'stop' { Cmd-Stop }
  'update' { Cmd-Update }
  'status' { Cmd-Status }
  'logs' { Cmd-Logs }
}
