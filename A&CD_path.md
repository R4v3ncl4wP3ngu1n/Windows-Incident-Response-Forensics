#### Windows Incident Response & Forensics
------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
### Accessing and Collecting Data Path
------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
## Introduction to Windows Incident Response
- Active Directory (AD) is a core technology for many companies.
- Most ransomware attacks target AD environments.
Path Structure - See Windows_IR_path.png

- Incident Response room structure:
1. Attack - Explore MITRE techniques, practice techniques, learn from real intrusions & Advanced Persistent Threat (APT) campaigns.
2. Detect using logs - see what trace the attack left in logs, parse the events to reconstuct the attack, investigate the intrusion with event logs.
3. Detect using artifacts - When logs aren't available, use OS, filesystem or memory artifacts to investigate the attack.
4. Prevent & Remediate - Clean up what the attacker left behind, harden the system and close the gap to prevent further attacks.

## Accessing a Compromised Network
Defender machine: 10.80.118.141 -- DFIRUser:Secure!

Lab machine: 10.80.164.44
135/tcp  open  msrpc         Microsoft Windows RPC
139/tcp  open  netbios-ssn   Microsoft Windows netbios-ssn
445/tcp  open  microsoft-ds?
3389/tcp open  ms-wbt-server Microsoft Terminal Services   WEB-SRV01
5985/tcp open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)

Opendoor Contact: Jesse Moore, Network Engineer
Use FortiClient SSL VPN
Portal: vpn.opendoor.thm:10443
Local profile "mgmt-incident", password "kyWy213z"

RustScan:
Hostname: WEB-SRV01
Access code: 448 236 499, password 8xpekhU1
Key: RsXNQXzO1m7XeR+lgmYeMsLiuOXK1xs3G0abyyIgUeA=
Local admin: Administrator / Secure!     

## Key Artifacts for DFIR
Defender machine IP: 10.81.66.140 -- work machine
Lab machine IP: 10.81.144.100 -- comprimed host
Copy logs between machines -- net use M: \\10.81.66.140\C$ /user:DFIRUser
Start of attack: 7/27/2026 2:24:55 PM
Brute-forced User: g.miller
RDP host: DC-01

Read Zone.Identifier cmd: Get-Content -Path mimi.exe -Stream Zone.Identifier
Malicious URL: http://65.49.1.131/stage/mimi.exe -- Exploit Attempt, brute-force, recon software.

------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
### Persistence Mechanisms
------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
## Detecting Persistent DLL Attacks
DefenseBox Creds: 
Username: DFIRUser
Password: Secure!
IP address: 10.81.126.204

IR-Storage Creds: 
Username: Administrator
Password: Secure!
IP address: 10.81.129.22

Link Lab to Defender machine -- net use M: \\10.81.126.204\C$ /user:DFIRUser -- on lab machine
Connect to IR-Storage box: xfreerdp /u:Administrator /p:Secure! /v:10.81.129.22 /dynamic-resolution
Get-WinEvent -Path 'C:\Case\DEV-WS\evtx\Sysmon-Operational.evtx' -FilterXPath "*[System[EventID=7]]"

Compare the File Against the Baseline
sigcheck cmd: "C:\Users\DFIRUser\Desktop\DFIR Tools\Data Triage\SysinternalsSuite\sigcheck.exe" -nobanner -accepteula -a "C:\Case\baseline\files\prtprocs-x64\winprint.dll"

Do Task 8 - challenge with walkthrough
Registry access cmd: 
RECmd.exe -f 'C:\Users\DFIRUser\Desktop\Work\MKT-WS-baseline\C\Windows\System32\config\SOFTWARE' --nl --kn "Microsoft\WIndows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\DocSyncOverlay"

Find DLL registered in that CLSID's InprocServer32 value:  RECmd.exe -f 'C:\Case\MKT-WS\triage\C\Windows\System32\config\SOFTWARE' ` --nl --kn "Classes\CLSID\{8B7D5A1C-4E2F-4A73-9C61-0D3F5E8A2B47}\InprocServer32"

