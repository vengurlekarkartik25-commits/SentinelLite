# Run in an ADMINISTRATOR PowerShell window.
# Installs Sysmon with the SwiftOnSecurity config, enlarges logs, enables logon auditing.

$ErrorActionPreference = "Stop"
$work = "$env:USERPROFILE\sysmon-setup"
New-Item -ItemType Directory -Path $work -Force | Out-Null
Set-Location $work

# 1. Download Sysmon and the config
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
Expand-Archive "Sysmon.zip" -DestinationPath "." -Force
Invoke-WebRequest "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "sysmonconfig.xml"

# 2. Install, or update the config if already installed
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    .\Sysmon64.exe -accepteula -c sysmonconfig.xml
} else {
    .\Sysmon64.exe -accepteula -i sysmonconfig.xml
}

# 3. Cap log sizes (64 MB each) so the logs don't eat your disk
wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:67108864
wevtutil sl Security /ms:67108864

# 4. Make sure logon success/failure events (4624/4625) are generated
auditpol /set /subcategory:"Logon" /success:enable /failure:enable

# 5. Quick check
Write-Host "`nLatest Sysmon events:"
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3 |
    Format-List TimeCreated, Id, Message
