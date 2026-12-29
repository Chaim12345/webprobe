# Install WebProbe from dist\*-setup.exe without questions, or uninstall it, and
# check what that leaves behind.
#
# Usage: try-windows-setup.ps1 install|uninstall
param([Parameter(Mandatory)][ValidateSet("install", "uninstall")][string]$Do)
$ErrorActionPreference = "Stop"

$dir = "$env:LOCALAPPDATA\Programs\WebProbe"
$programs = "webprobe.exe", "webprobe-headless.exe", "webprobe-mcp.exe"
$shortcut = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\WebProbe.lnk"
$listed = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WebProbe"

function Invoke-Quietly($program) {
    $done = Start-Process $program -ArgumentList "/S" -Wait -PassThru
    if ($done.ExitCode -ne 0) { throw "$program ended with $($done.ExitCode)" }
}
function Assert-That($what, $holds) {
    if (-not $holds) { throw "not so: $what" }
    Write-Host "ok: $what"
}

if ($Do -eq "install") {
    $setup = @(Get-Item dist\*-setup.exe)
    Assert-That "there is one installer" ($setup.Count -eq 1)
    Invoke-Quietly $setup[0].FullName
    # Over the old one, as an update does.
    Invoke-Quietly $setup[0].FullName
    foreach ($p in $programs) { Assert-That "$p is installed" (Test-Path "$dir\$p") }
    $target = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath
    Assert-That "the Start menu opens it" ($target -eq "$dir\webprobe.exe")
    $entry = Get-ItemProperty $listed
    Assert-That "Settings > Apps lists its version" ($setup[0].Name -like "webprobe-$($entry.DisplayVersion)-*")
} else {
    # An earlier step may have left the proxy to end by itself.
    Get-Process webprobe* -ErrorAction SilentlyContinue | Wait-Process -Timeout 100
    # The uninstaller goes on in a copy of itself, which -Wait waits for too.
    Set-Content "$dir\mine.txt" "a file of the user's"
    Invoke-Quietly "$dir\uninstall.exe"
    Assert-That "only the user's file is left" (((Get-ChildItem $dir).Name -join ",") -eq "mine.txt")
    Assert-That "the Start menu entry is gone" (-not (Test-Path $shortcut))
    Assert-That "Settings > Apps no longer lists it" (-not (Test-Path $listed))
    Remove-Item "$dir\mine.txt"
    Invoke-Quietly (Get-Item dist\*-setup.exe).FullName
    Invoke-Quietly "$dir\uninstall.exe"
    Assert-That "without such a file the folder is gone" (-not (Test-Path $dir))
}
