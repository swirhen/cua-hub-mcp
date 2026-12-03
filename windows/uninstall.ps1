param(
    [int]$Port = 8016,
    [string]$TaskName = 'cua-hub-node'
)

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "タスク「$TaskName」を削除しました。"

$ruleName = "cua-hub-node (Tailscale から $Port)"
Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Write-Host "ファイアウォール規則「$ruleName」を削除しました（権限があれば）。"
