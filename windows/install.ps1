# Windows ノード側ブリッジ (node_agent.py) をログオン時自動起動に登録し、
# Tailscale (100.64.0.0/10) からのみ接続を許可するファイアウォール規則を追加する。
param(
    [int]$Port = 8016,
    [string]$TaskName = 'cua-hub-node'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$pythonw = Join-Path $HOME '.venv\cua-hub-mcp\Scripts\pythonw.exe'
if (-not (Test-Path $pythonw)) {
    $pythonw = Join-Path $HOME '.venv\projects\Scripts\pythonw.exe'
}
if (-not (Test-Path $pythonw)) {
    throw "venv の pythonw.exe が見つかりません (~/.venv/cua-hub-mcp または ~/.venv/projects)"
}

$secretDir = Join-Path $HOME '.cua-hub-node'
$secretFile = Join-Path $secretDir 'secret.txt'
if (-not (Test-Path $secretFile)) {
    New-Item -ItemType Directory -Path $secretDir -Force | Out-Null
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secret = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    Set-Content -Path $secretFile -Value $secret -Encoding ASCII -NoNewline
    Write-Host "シークレットを生成しました: $secretFile"
}

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $pythonw -Argument '"node_agent.py"' -WorkingDirectory $repo
$triggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$triggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
$triggers = @($triggerLogon, $triggerRepeat)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggers -Settings $settings -Principal $principal `
    -Description 'cua-hub-mcp Windows ノード側ブリッジ' -Force | Out-Null
Write-Host "タスク「$TaskName」を登録しました (ログオン時に起動)。"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$ruleName = "cua-hub-node (Tailscale から $Port)"
if ($isAdmin) {
    Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $Port `
        -RemoteAddress '100.64.0.0/10' -Action Allow -Profile Any | Out-Null
    Write-Host "ファイアウォールの規則「$ruleName」を追加しました。"
} else {
    Write-Host "管理者権限がないためファイアウォール規則は未追加です。管理者 PowerShell で次を実行してください:"
    Write-Host "  New-NetFirewallRule -DisplayName '$ruleName' -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress 100.64.0.0/10 -Action Allow -Profile Any"
}

Write-Host "今すぐ起動: Start-ScheduledTask -TaskName $TaskName"
