param([string]$OutputPath = (Join-Path $PWD 'netguard-diagnostics.json'))
$ErrorActionPreference = 'Stop'
$stats = @(Get-NetAdapterStatistics)
$report = [ordered]@{
 schema = 'netguard.local.v1'
 source = 'windows_local_interface_counters'
 observedAt = [DateTimeOffset]::UtcNow.ToString('o')
 receivedBytes = [string](($stats | Measure-Object -Property ReceivedBytes -Sum).Sum)
 sentBytes = [string](($stats | Measure-Object -Property SentBytes -Sum).Sum)
 adapterCount = $stats.Count
}
$report | ConvertTo-Json -Compress | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Output 'Local aggregate report saved. No packet contents or remote identities collected.'
