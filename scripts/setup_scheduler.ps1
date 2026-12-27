param(
    [string]$Time = "09:00",
    [int]$Limit = 5,
    [switch]$Remove
)

$TaskName = "AlfaroukAgentDaily"
$ProjectDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ($Remove) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "تم حذف المهمة المجدولة: $TaskName"
    exit 0
}

$PythonExe = (Get-Command python -ErrorAction Stop).Source
$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument "-m alfarouk_agent run --limit $Limit" -WorkingDirectory $ProjectDir
$Trigger = New-ScheduledTaskTrigger -Daily -At $Time
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "✅ تم تفعيل التشغيل اليومي الساعة $Time (الاسم: $TaskName)"
Write-Host "ملاحظة: خيار StartWhenAvailable يشغل التقرير أول ما تفتح الجهاز إذا كان مطفياً وقت الموعد."
Write-Host "للحذف لاحقاً: .\scripts\setup_scheduler.ps1 -Remove"
