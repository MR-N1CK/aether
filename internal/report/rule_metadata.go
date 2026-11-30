package report

// Rule metadata registry: one init() registration per detector rule.
// Every rule that emits a Finding must be registered here so reports carry
// a Title, plain-English Why, MITRE ATT&CK mapping, and Remediation steps.

func init() {
	// ---- Multi-vector / correlation ----
	mustRegister("Persistence_Multi_Vector_Persistence",
		"Multi-Vector Persistence Payload",
		"The same executable or hidden directory payload is wired into multiple independent persistence hooks (e.g. systemd, cron, shell profiles, or SSH), indicating an intentional multi-stage persistence setup.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1547", TechniqueName: "Boot or Logon Autostart Execution"},
			{Tactic: "Defense Evasion", Technique: "T1564.001", TechniqueName: "Hidden Files and Directories"},
		},
		[]string{
			"Inspect all linked persistence configurations identified in the finding.",
			"Quarantine the referenced payload binary and remove the autostart entries.",
			"Check process tree for active instances spawned by these persistence mechanisms.",
		},
		ConfidenceHigh,
		StrengthCorroborated)

	mustRegister("Persistence_Mixed",
		"Mixed Persistence Mechanisms Detected",
		"Multiple unrelated persistence hooks changed or appeared in the same scan window, which can indicate staged adversary persistence setup.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1547", TechniqueName: "Boot or Logon Autostart Execution"},
		},
		[]string{
			"Review each persistence configuration flagged in the finding.",
			"Correlate modification times with authentication logs.",
		},
		ConfidenceMedium,
		StrengthCorroborated)

	// ---- File content heuristics ----
	mustRegister("File_Suspicious_Private_Key_Location",
		"Private Key Material in Suspicious Location",
		"Cryptographic private key headers (OpenSSH/PEM/RSA/EC) were identified in an unowned, temporary, or hidden directory outside standard SSH/SSL configuration paths.",
		[]MITREMapping{
			{Tactic: "Credential Access", Technique: "T1552.004", TechniqueName: "Private Keys"},
		},
		[]string{
			"Verify if this key was intentionally generated or placed for automated tooling.",
			"Check whether the key matches any entry in ~/.ssh/authorized_keys or server configs.",
			"If unauthorized, revoke the key pair across all servers and remove the file.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("Script_RedTeam_Persistence_Framework",
		"Red-Team Stealth Implant & Persistence Framework",
		"The script contains signatures of an automated red-team persistence framework, including stealth procfs process hiding, fake systemd/cron hooks, and persistent reverse shell listeners.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1547", TechniqueName: "Boot or Logon Autostart Execution"},
			{Tactic: "Defense Evasion", Technique: "T1564.001", TechniqueName: "Hidden Files and Directories"},
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
		},
		[]string{
			"Immediately isolate the affected endpoint and inspect /proc mounts for hidden processes.",
			"Quarantine the framework script and inspect systemd service directories and cron tabs for installed implants.",
			"Audit system authentication logs to determine initial intrusion vector.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Script_Process_Hiding_Procfs",
		"Stealth Process Hiding via Procfs Manipulation",
		"The file mounts a tmpfs layer over /proc/<PID> entries to conceal malicious background processes and backdoors from tools like ps, top, and lsof.",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1564.001", TechniqueName: "Hidden Files and Directories"},
			{Tactic: "Defense Evasion", Technique: "T1014", TechniqueName: "Rootkit"},
		},
		[]string{
			"Unmount unauthorized tmpfs filesystems from /proc mountpoints (`umount -l /proc/<PID>`).",
			"Check running processes and kernel task list for rogue concealed PIDs.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Script_Python_Ransomware_Encryptor",
		"Ransomware File Encryptor & Locker",
		"The script performs automated recursive filesystem encryption (Fernet/AES), locks target files (.locked/.enc), destroys original copies, and generates ransom demand notes.",
		[]MITREMapping{
			{Tactic: "Impact", Technique: "T1486", TechniqueName: "Data Encrypted for Impact"},
			{Tactic: "Defense Evasion", Technique: "T1070.004", TechniqueName: "File Deletion"},
		},
		[]string{
			"Immediately quarantine or remove the script payload.",
			"Verify if any files in target directories were encrypted or deleted.",
			"Check for locally backed-up session recovery keys in temporary locations.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Script_Data_Exfiltration_Stealer",
		"Automated Data Exfiltration / File Stealer",
		"The script recursively crawls directories, compresses and encodes document data, and exfiltrates files outbound over network sockets to a remote C2 server.",
		[]MITREMapping{
			{Tactic: "Exfiltration", Technique: "T1041", TechniqueName: "Exfiltration Over C2 Channel"},
			{Tactic: "Collection", Technique: "T1005", TechniqueName: "Data from Local System"},
		},
		[]string{
			"Inspect network connections and firewall logs for traffic to the exfiltration destination IP/port.",
			"Audit file access timestamps to identify what confidential documents were staged or exfiltrated.",
			"Quarantine the exfiltration client script.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("Script_C2_Exfiltration_Server",
		"C2 Data Exfiltration Collection Server",
		"The script configures a listening network server to receive, decompress, and reconstruct exfiltrated directory trees and stolen credentials.",
		[]MITREMapping{
			{Tactic: "Command and Control", Technique: "T1071.001", TechniqueName: "Web Protocols"},
			{Tactic: "Exfiltration", Technique: "T1041", TechniqueName: "Exfiltration Over C2 Channel"},
		},
		[]string{
			"Terminate the listening process and block the configured port.",
			"Inspect exfiltrated data dumps to identify compromised client endpoints.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("Script_Reverse_Shell_Interactive",
		"Interactive Reverse Shell Socket Redirection",
		"Process standard input (stdin) or output (stdout) is redirected to an active network socket, establishing an interactive shell session with an external host.",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
			{Tactic: "Command and Control", Technique: "T1071", TechniqueName: "Application Layer Protocol"},
		},
		[]string{
			"Immediately terminate the rogue process PID (`kill -9 <PID>`).",
			"Trace process parentage (PPID) and inspect open sockets (/proc/<PID>/net or /proc/net/tcp).",
			"Isolate the host from the network to sever C2 communications.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Container_Dangerous_Capability_Overprivilege",
		"Container Process with Dangerous Host Breakout Capabilities",
		"A container process runs with elevated Linux capabilities (e.g. CAP_SYS_ADMIN, CAP_SYS_PTRACE, CAP_DAC_READ_SEARCH), allowing potential container breakout and host compromise.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1611", TechniqueName: "Escape to Host"},
			{Tactic: "Privilege Escalation", Technique: "T1548", TechniqueName: "Abuse Elevation Control Mechanism"},
		},
		[]string{
			"Drop unnecessary Linux capabilities in container runtime configuration (use `cap_drop: [ALL]`).",
			"Avoid running containers with `--privileged` flag in Docker or Podman.",
			"Enable Seccomp and AppArmor profiles to restrict container system calls.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("Script_Reverse_Shell_Inline",
		"Interactive Reverse Shell Script / Backdoor (Inline Interpreter)",
		"The file contains automated network socket redirection code (inline Python/Perl/PHP/Ruby sockets) designed to connect outbound and grant an interactive remote command shell.",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
			{Tactic: "Command and Control", Technique: "T1071.001", TechniqueName: "Web Protocols"},
		},
		[]string{
			"Quarantine the script file and review authentication and bash history logs.",
			"Inspect network connections and firewall logs for active or outbound traffic to the target host/port.",
			"Check the process tree for any spawned interactive shells.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Script_OpenSSL_Reverse_Shell",
		"Encrypted OpenSSL Reverse Shell Backdoor",
		"The file tunnels an interactive shell through an OpenSSL s_client session, hiding interactive C2 traffic inside TLS to defeat plain-network monitoring.",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
			{Tactic: "Command and Control", Technique: "T1573.002", TechniqueName: "Asymmetric Cryptography"},
		},
		[]string{
			"Quarantine the script file and review authentication and bash history logs.",
			"Inspect TLS egress logs for the destination host and block the endpoint.",
			"Check the process tree for any spawned interactive shells.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Script_Socat_Reverse_Shell",
		"Socat Relay Reverse Shell Backdoor",
		"The file uses socat to relay an interactive shell (exec/pty/system) over the network, frequently wrapped in openssl-connect for encryption.",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
			{Tactic: "Command and Control", Technique: "T1071", TechniqueName: "Application Layer Protocol"},
		},
		[]string{
			"Quarantine the script file and review authentication and bash history logs.",
			"Inspect network connections for outbound traffic to the socat target.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Script_Netcat_Reverse_Shell",
		"Netcat Reverse Shell Backdoor",
		"The file uses netcat/ncat in execute mode (-e/-c) or a mkfifo redirection to grant an interactive remote shell over the network.",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
			{Tactic: "Command and Control", Technique: "T1071", TechniqueName: "Application Layer Protocol"},
		},
		[]string{
			"Quarantine the script file and review authentication and bash history logs.",
			"Inspect network connections and firewall logs for active or outbound traffic to the target host/port.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Script_Download_And_Execute",
		"Remote Download and Pipe Execution Dropper",
		"The script downloads arbitrary code over HTTP/HTTPS and pipes it directly into an interpreter (e.g., curl | bash), which is a common staging pattern for malware droppers.",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
			{Tactic: "Command and Control", Technique: "T1105", TechniqueName: "Ingress Tool Transfer"},
		},
		[]string{
			"Verify whether the remote URL is a trusted official software installer.",
			"Inspect the downloaded URL content in an isolated environment before executing.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("Script_PowerShell_Encoded_Execution",
		"Encoded PowerShell Command Execution",
		"A script executes PowerShell Core with Base64 encoded payload flags (-e, -enc, -EncodedCommand), which is frequently used by cross-platform malware to evade string detection.",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1059.001", TechniqueName: "PowerShell"},
			{Tactic: "Defense Evasion", Technique: "T1027", TechniqueName: "Obfuscated Files or Information"},
		},
		[]string{
			"Decode the Base64 command payload using `echo <base64> | base64 -d | iconv -f utf-16le`.",
			"Identify the processes and network connections spawned by the PowerShell interpreter.",
			"Quarantine or remove the invoking script.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("Script_Cloud_Exfiltration_Tool",
		"Automated Cloud Storage Exfiltration Tool",
		"A script invokes cloud synchronization tools (e.g., rclone, mega, aws s3, gsutil, azcopy) or anonymous file transfer endpoints with sensitive system directories or archives.",
		[]MITREMapping{
			{Tactic: "Exfiltration", Technique: "T1567.002", TechniqueName: "Exfiltration to Cloud Storage"},
			{Tactic: "Collection", Technique: "T1005", TechniqueName: "Data from Local System"},
		},
		[]string{
			"Review the cloud destination credentials and remote storage endpoints in the script.",
			"Check network egress logs for large volume data transfers to the target cloud provider.",
			"Revoke compromised cloud storage access tokens immediately.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_Linker_Audit_Hijack",
		"Dynamic Linker Hook Hijack (LD_PRELOAD / LD_AUDIT)",
		"A script or service configures a dynamic linker hook (LD_PRELOAD or LD_AUDIT) pointing at a volatile directory, a relative path, a missing library, or a location outside the standard linker directories. Adversaries use these hooks to intercept library resolution and execute code in every subsequent process before startup.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1574.006", TechniqueName: "Dynamic Linker Hijacking"},
			{Tactic: "Defense Evasion", Technique: "T1574.006", TechniqueName: "Dynamic Linker Hijacking"},
		},
		[]string{
			"Inspect /etc/ld.so.preload, /etc/ld.so.audit, and system-wide environment files for rogue library references.",
			"Verify the integrity and package ownership of any preloaded or audit library; delete-or-restore entries referencing volatile paths.",
			"Remove unauthorized LD_PRELOAD / LD_AUDIT entries from shell profiles and systemd service environments.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("Persistence_PAM_Exec_Suspicious",
		"Suspicious PAM Authentication Hook (pam_exec / pam_script)",
		"A Pluggable Authentication Module (PAM) configuration contains a pam_exec.so or pam_script.so directive pointing to a volatile, user-writable, or hidden path, allowing persistence and credential harvesting upon authentication.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1556.004", TechniqueName: "Pluggable Authentication Modules"},
			{Tactic: "Credential Access", Technique: "T1556", TechniqueName: "Modify Authentication Process"},
		},
		[]string{
			"Inspect the referenced executable script in /etc/pam.d/ for unauthorized commands.",
			"Verify whether the script was placed by a legitimate administrative package.",
			"Quarantine the rogue script and remove the pam_exec directive from the PAM configuration.",
		},
		ConfidenceHigh,
		StrengthCorroborated)

	mustRegister("Persistence_Service_Volatile_Path",
		"Systemd Service Executes from Volatile Directory",
		"A systemd service unit executes an executable located in a world-writable or volatile directory (/tmp, /var/tmp, /dev/shm).",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1543.002", TechniqueName: "Systemd Service"},
		},
		[]string{
			"Stop and disable the rogue systemd service immediately.",
			"Quarantine the volatile executable referenced in ExecStart.",
			"Remove the service unit file and reload systemd (systemctl daemon-reload).",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Webshell_PHP_Generic_Backdoor",
		"PHP Web Shell / Dynamic Code Execution Backdoor",
		"The PHP file contains dynamic code execution patterns (eval/assert over decoded superglobals, system command wrappers) typical of backdoor web shells.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1505.003", TechniqueName: "Web Shell"},
			{Tactic: "Execution", Technique: "T1059", TechniqueName: "Command and Scripting Interpreter"},
		},
		[]string{
			"Review the web server document root access logs around the file's modification time.",
			"Quarantine the file and check for unauthorized administrative web sessions.",
		},
		ConfidenceHigh,
		StrengthDirect)

	// ---- Filesystem heuristics ----
	mustRegister("Heuristic_Suspicious_SUID_SGID",
		"Elevated SUID/SGID Binary in Non-Standard Path",
		"A privileged binary with the SUID/SGID permission bit is located in a user-writable or non-standard directory, which presents privilege escalation risk.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1548.001", TechniqueName: "Setuid and Setgid"},
		},
		[]string{
			"Confirm package ownership using dpkg/rpm.",
			"Remove the SUID bit using `chmod u-s <path>` if elevated privilege is unnecessary.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_DBUS_Unowned_Service",
		"Unowned D-Bus Activation Service",
		"A D-Bus activation service or policy file is not owned by any package. D-Bus activation launches services as root on demand when a client calls the bus name — an unowned service definition is a root-equivalent persistence trigger with no long-running process to spot.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1543", TechniqueName: "Create or Modify System Process"},
			{Tactic: "Privilege Escalation", Technique: "T1543", TechniqueName: "Create or Modify System Process"},
		},
		[]string{
			"Identify the service Exec target and verify its origin and hash.",
			"Compare the file against a pristine package set and remove unexplained definitions.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_Polkit_Unowned_Rule",
		"Unowned polkit Rules File",
		"A polkit rules file is not owned by any package. polkit decides root-equivalent authorization for every privileged action on the desktop; a tampered rules file can grant silent root access or spawn helpers.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1548", TechniqueName: "Abuse Elevation Control Mechanism"},
		},
		[]string{
			"Review the rules file for allow-any rules and polkit.spawn helpers.",
			"Restore the file from the owning package and audit polkit log entries.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_Polkit_Volatile_Spawn",
		"polkit Rule Spawns Volatile-Path Helper",
		"A polkit rules file invokes polkit.spawn or polkit.exec against a volatile path. The spawned helper runs outside the package set with polkit privileges — a confirmed root-equivalent on-demand execution primitive.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1548", TechniqueName: "Abuse Elevation Control Mechanism"},
			{Tactic: "Execution", Technique: "T1059", TechniqueName: "Command and Scripting Interpreter"},
		},
		[]string{
			"Locate and capture the spawned helper binary before removal.",
			"Remove the spawning rule and sweep /tmp, /var/tmp and /dev/shm for the referenced helper.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Persistence_Polkit_Spawn_Rule",
		"polkit Rule Invokes External Helper",
		"A polkit rules file invokes an external helper process via polkit.spawn or polkit.exec. Legitimate deployments rarely need it; combined with an unowned rules file it is a privilege-escalation primitive.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1548", TechniqueName: "Abuse Elevation Control Mechanism"},
		},
		[]string{
			"Verify the helper path is package-owned and the rule is administrator-intended.",
			"Remove the rule if the helper cannot be accounted for.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_NM_Dispatcher_Unowned_Script",
		"Unowned NetworkManager Dispatcher Script",
		"A NetworkManager dispatcher script is not owned by any package. Dispatcher scripts run as root on every interface state change — connect, roam, renew — giving an implant repeated privileged execution without a service.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1543", TechniqueName: "Create or Modify System Process"},
			{Tactic: "Persistence", Technique: "T1037", TechniqueName: "Boot or Logon Autostart Execution"},
		},
		[]string{
			"Inspect the script body for download and execution behavior and C2 endpoints.",
			"Remove the script or restore it from the owning package.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_DHCP_Hook_Unowned_Script",
		"Unowned DHCP Client Hook Script",
		"A dhclient enter or exit hook script is not owned by any package. DHCP hooks execute as root on lease events — every renew is a free privileged execution tick for an implant.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1037", TechniqueName: "Boot or Logon Autostart Execution"},
			{Tactic: "Privilege Escalation", Technique: "T1548", TechniqueName: "Abuse Elevation Control Mechanism"},
		},
		[]string{
			"Inspect the hook body and compare against the isc-dhcp package baseline.",
			"Remove unexplained hook scripts.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_GRUB_CMDLINE_Init",
		"GRUB Kernel Commandline Init Redirection",
		"The GRUB kernel commandline redirects PID 1 (init), drops into a pre-boot shell (rd.break), or overrides rdinit. This is the earliest code a tampered host runs — it persists before any on-disk scanner service and can mount anti-forensic behavior.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1542", TechniqueName: "Pre-OS Boot"},
			{Tactic: "Defense Evasion", Technique: "T1562", TechniqueName: "Impair Defenses"},
		},
		[]string{
			"Inspect /etc/default/grub and /etc/grub.d for the injected commandline and regenerate the configuration.",
			"Verify the bootloader configuration against the packaged defaults and re-install grub if modified.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Persistence_GRUB_Unowned_Script",
		"Unowned GRUB Boot Script",
		"A script in /etc/grub.d is not owned by any package. These scripts generate the boot configuration; an injected script can persist kernel commandline tampering or load attacker initramfs modules on every boot.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1542", TechniqueName: "Pre-OS Boot"},
		},
		[]string{
			"Compare the script against the grub package baseline and regenerate grub.cfg.",
			"Remove unexplained scripts and verify the generated grub.cfg.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_InitRAMFS_Unowned_Hook",
		"Unowned initramfs Hook Script",
		"An initramfs hook script is not owned by any package. initramfs hooks run inside the early userspace with full root privileges before the real root is mounted — a stealthy persistence layer invisible to running-process inspection.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1542", TechniqueName: "Pre-OS Boot"},
		},
		[]string{
			"Regenerate the initramfs after removing unexplained hooks and verify the image contents.",
			"Compare hook scripts against the initramfs-tools and mkinitcpio package baselines.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_Hosts_Security_Vendor_Block",
		"Security Vendor Domains Blackholed in hosts File",
		"The hosts file maps security vendor domains to 0.0.0.0 or localhost — a deliberate blindfolding of EDR and AV update and telemetry channels that accompanies most ransomware and destructive operations.",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1562", TechniqueName: "Impair Defenses"},
			{Tactic: "Impact", Technique: "T1565", TechniqueName: "Data Manipulation"},
		},
		[]string{
			"Remove the blackhole entries and restore the packaged hosts file.",
			"Immediately verify EDR and AV connectivity after restoration and investigate how the file was modified.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Persistence_NSSwitch_Exotic_Module",
		"Exotic Identity Source in nsswitch.conf",
		"nsswitch.conf resolves system identity (passwd, group, shadow) through a non-standard source module. A tampered NSS configuration can spoof users, shadow UID 0 accounts, or load attacker libraries during every identity lookup.",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1562", TechniqueName: "Impair Defenses"},
			{Tactic: "Persistence", Technique: "T1543", TechniqueName: "Create or Modify System Process"},
		},
		[]string{
			"Review the module source against the packaged nsswitch.conf.",
			"Verify any custom NSS module libraries for origin and package ownership.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_Firewall_Unowned_Config",
		"Unowned Persisted Firewall Rules",
		"A persisted firewall rules file (iptables, nftables, ufw) is not owned by any package. Firewall persistence can hide C2 channels via NAT redirection and silently re-apply attacker rules on every boot.",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1562", TechniqueName: "Impair Defenses"},
			{Tactic: "Command and Control", Technique: "T1090", TechniqueName: "Proxy"},
		},
		[]string{
			"Review the rule set for DNAT or REDIRECT entries and unknown accept rules.",
			"Restore the rules from the owning package and re-apply the verified policy.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_SSH_RC_Exec",
		"SSH rc Auto-Execution File",
		"The per-user .ssh/rc file executes on every interactive SSH session. An unowned rc file is session-persistent execution without any authorized_keys footprint and survives key rotation.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1037", TechniqueName: "Boot or Logon Autostart Execution"},
			{Tactic: "Command and Control", Technique: "T1572", TechniqueName: "Protocol Tunneling"},
		},
		[]string{
			"Inspect the rc file body and correlate with SSH session logs.",
			"Remove the file if the user did not intentionally configure it.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Fuzzy_Similarity_Match",
		"Fuzzy Similarity Match Against Known Artifact (TLSH)",
		"The file's TLSH fuzzy hash is close to a baseline artifact supplied by the operator. Fuzzy hashing catches re-packed, re-compiled, or lightly-mutated malware variants that exact cryptographic hash IOCs miss — the distance value distinguishes near-identical variants (distance <= 30) from same-family re-packs (<= 60).",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1027", TechniqueName: "Obfuscated Files or Information"},
			{Tactic: "Execution", Technique: "T1204", TechniqueName: "User Execution"},
		},
		[]string{
			"Compare the fuzzy-matched baseline artifact's report with this file's behavioral findings.",
			"Quarantine the file pending analysis; treat a near-identical variant (distance <= 30) as confirmed.",
			"Add the file's exact SHA-256 to the blocklist once verified.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Script_Known_Bad_Domain_Reference",
		"Known-Malicious Domain Reference in Script Content",
		"The file's content references a registered domain IOC (exact FQDN or subdomain match). Malicious scripts and droppers routinely phone home to indicator-listed C2 or staging domains; a reference in content corroborates a threat even before any network connection is observed.",
		[]MITREMapping{
			{Tactic: "Command and Control", Technique: "T1071", TechniqueName: "Application Layer Protocol"},
			{Tactic: "Command and Control", Technique: "T1568", TechniqueName: "Dynamic Resolution"},
		},
		[]string{
			"Review the full file content and check which domain reference triggered the match.",
			"Search host and proxy logs for historical connections to the indicator domain.",
			"Quarantine the file and sweep the host for the referenced domain in scripts, crontabs, and unit files.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Network_IOC_Static_C2_Reference",
		"Embedded C2 Endpoint Matches Registered IP IOC",
		"An unmanaged ELF binary embeds a hardcoded C2 target (ip:port) that matches a registered IP IOC. Compiled implants carry their command-and-control address inside the binary; matching it against the indicator feed links this artifact to a known campaign infrastructure.",
		[]MITREMapping{
			{Tactic: "Command and Control", Technique: "T1095", TechniqueName: "Non-Application Layer Protocol"},
			{Tactic: "Command and Control", Technique: "T1571", TechniqueName: "Non-Standard Port"},
		},
		[]string{
			"Block the indicator IP at the perimeter and add it to network watchlists.",
			"Quarantine the binary and capture a memory sample before containment if the process may be live.",
			"Review firewall and flow logs for historical sessions to the embedded C2 target.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Heuristic_File_Capability_Volatile",
		"Executable File Capability in Volatile or World-Writable Directory",
		"An executable carries a file capability xattr (setcap) while living in a volatile directory (/tmp, /var/tmp, /dev/shm, /run) or a world-writable parent. File capabilities grant kernel-level privileges without the SUID bit, silently bypassing mode-bit privilege checks; combined with a writable location any local user can replace or invoke the privileged binary, making this a direct privilege-escalation primitive.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1548.001", TechniqueName: "Setuid and Setgid"},
			{Tactic: "Privilege Escalation", Technique: "T1068", TechniqueName: "Exploitation for Privilege Escalation"},
		},
		[]string{
			"Inspect the capability set with `getcap <path>` and identify which process created the file.",
			"Remove the capability using `setcap -r <path>` after capturing a copy for analysis.",
			"Restrict the directory permissions and audit all files with capabilities using `getcap -r /`.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Heuristic_File_Capability_Dangerous",
		"Dangerous File Capability on Unowned Executable",
		"An executable outside package management carries dangerous capability bits (cap_sys_admin, cap_sys_ptrace, cap_bpf, cap_dac_override, cap_setuid, and related). These bits grant near-root privileges — kernel tampering, arbitrary process memory access, full filesystem override, or eBPF program loading — and are a common stealth replacement for SUID drops because most scanners only check permission bits.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1548.001", TechniqueName: "Setuid and Setgid"},
			{Tactic: "Privilege Escalation", Technique: "T1068", TechniqueName: "Exploitation for Privilege Escalation"},
		},
		[]string{
			"Verify the binary's origin and hash against a known-good copy of the same software.",
			"Remove the capability using `setcap -r <path>` if the privilege grant is not documented and required.",
			"Sweep the host with `getcap -r / 2>/dev/null` to enumerate every capability-bearing file.",
		},
		ConfidenceMedium,
		StrengthDirect)

	mustRegister("Heuristic_File_Capability_Present",
		"File Capability on Unmanaged Executable",
		"An executable outside package management carries a file capability xattr. While the granted capability is not in the dangerous set, unmanaged capability grants widen the host privilege surface and should be reviewed against the operator's baseline.",
		[]MITREMapping{
			{Tactic: "Privilege Escalation", Technique: "T1548.001", TechniqueName: "Setuid and Setgid"},
		},
		[]string{
			"Confirm the capability grant is intentional and matches the operator baseline.",
			"Remove the capability using `setcap -r <path>` if it is unnecessary.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Process_Memfd_Execution",
		"Memory Execution / Unlinked Binary",
		"A running process executable has been unlinked from disk or executed entirely out of an anonymous in-memory file descriptor (memfd_create).",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1620", TechniqueName: "Reflective Code Loading"},
			{Tactic: "Defense Evasion", Technique: "T1070.004", TechniqueName: "File Deletion"},
		},
		[]string{
			"Inspect /proc/<pid>/exe and /proc/<pid>/fd to extract the in-memory binary image.",
			"Terminate the process and investigate how it was launched.",
		},
		ConfidenceHigh,
		StrengthDirect)

	// ---- Users ----
	mustRegister("Users_Extra_UID0_Account",
		"Rogue Non-Root UID 0 Account",
		"A non-root user account in /etc/passwd has been assigned UID 0, giving it unconstrained root administrative privileges.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1136.001", TechniqueName: "Local Account"},
			{Tactic: "Privilege Escalation", Technique: "T1078.003", TechniqueName: "Local Accounts"},
		},
		[]string{
			"Audit /etc/passwd and /etc/shadow for unauthorized accounts.",
			"Remove or lock the rogue UID 0 account immediately.",
			"Review authentication logs to trace account creation.",
		},
		ConfidenceHigh,
		StrengthDirect)

	// ---- Kernel / rootkit ----
	mustRegister("Kernel_Hidden_LKM_Module",
		"Kernel Rootkit / Hidden LKM Module",
		"A kernel module visible in sysfs but absent from /proc/modules (or vice versa) indicates module-list hiding, a hallmark of Loadable Kernel Module rootkits (e.g. Diamorphine).",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1014", TechniqueName: "Rootkit"},
			{Tactic: "Persistence", Technique: "T1547.006", TechniqueName: "Kernel Modules and Extensions"},
		},
		[]string{
			"Inspect loaded kernel modules using `lsmod` and audit `/lib/modules/`.",
			"Reboot into a trusted live forensics environment to inspect rootkit hooks.",
			"Quarantine any malicious kernel object (.ko) files.",
		},
		ConfidenceHigh,
		StrengthDirect)

	// ---- IOC ----
	// NOTE: hash-IOC rule names are dynamic ("IOC_Hash_<TYPE>" or a custom
	// description-derived name); those resolve through the legacy substring
	// fallback in PopulateFindingDetails. The static names are registered here.
	mustRegister("IOC_Hash_SHA256",
		"Cryptographic Threat Intelligence IOC Match (SHA-256)",
		"The file SHA-256 hash matches a known high-confidence threat indicator of compromise (IOC).",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1204.002", TechniqueName: "Malicious File"},
		},
		[]string{
			"Immediately isolate the affected system.",
			"Quarantine the matching IOC payload file.",
			"Correlate the IOC across enterprise endpoint telemetry.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("IOC_Hash_SHA1",
		"Cryptographic Threat Intelligence IOC Match (SHA-1)",
		"The file SHA-1 hash matches a known threat indicator of compromise (IOC).",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1204.002", TechniqueName: "Malicious File"},
		},
		[]string{
			"Immediately isolate the affected system.",
			"Quarantine the matching IOC payload file.",
			"Correlate the IOC across enterprise endpoint telemetry.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("IOC_Hash_MD5",
		"Cryptographic Threat Intelligence IOC Match (MD5)",
		"The file MD5 hash matches a known threat indicator of compromise (IOC).",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1204.002", TechniqueName: "Malicious File"},
		},
		[]string{
			"Immediately isolate the affected system.",
			"Quarantine the matching IOC payload file.",
			"Correlate the IOC across enterprise endpoint telemetry.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Network_IOC_IP_Connection",
		"Connection to Known Malicious IP Indicator",
		"A running process maintains a network connection to an IP address present in the loaded threat-intelligence indicator set.",
		[]MITREMapping{
			{Tactic: "Command and Control", Technique: "T1071", TechniqueName: "Application Layer Protocol"},
		},
		[]string{
			"Identify and terminate the process holding the malicious connection.",
			"Block the destination IP at the perimeter firewall.",
			"Review proxy/netflow history for the destination to scope the compromise.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("IOC_Hash_Match",
		"Cryptographic Threat Intelligence IOC Hash Match",
		"The file cryptographic hash matches a known high-confidence threat indicator of compromise (IOC).",
		[]MITREMapping{
			{Tactic: "Execution", Technique: "T1204.002", TechniqueName: "Malicious File"},
		},
		[]string{
			"Immediately isolate the affected system.",
			"Quarantine the matching IOC payload file.",
			"Correlate the IOC across enterprise endpoint telemetry.",
		},
		ConfidenceHigh,
		StrengthDirect)

	// ---- SSH persistence ----
	mustRegister("SSH_Unauthorized_Key_Injection",
		"Unauthorized SSH Key Injection / Backdoor",
		"An unauthorized public key has been appended to an administrative or user authorized_keys file for persistent remote access.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1098.004", TechniqueName: "SSH Authorized Keys"},
		},
		[]string{
			"Remove unauthorized public keys from ~/.ssh/authorized_keys.",
			"Rotate host SSH keys and review SSH access logs.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("Persistence_SSH_Key_Non_Standard_Location",
		"SSH Key Material in Non-Standard Location",
		"SSH key material was found outside standard ~/.ssh paths, which may indicate staged credentials or persistence setup.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1098.004", TechniqueName: "SSH Authorized Keys"},
			{Tactic: "Credential Access", Technique: "T1552.004", TechniqueName: "Private Keys"},
		},
		[]string{
			"Verify the key's legitimacy with the system owner.",
			"If unauthorized, remove the key and rotate any credentials it protected.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Persistence_Reverse_Shell_Primitive",
		"Reverse Shell Primitive in Persistence Hook",
		"A persistence configuration embeds a shell redirection primitive (/dev/tcp, mkfifo, or socket exec) that spawns an outbound interactive shell when triggered.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1547", TechniqueName: "Boot or Logon Autostart Execution"},
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
		},
		[]string{
			"Remove the persistence entry and quarantine the referenced script.",
			"Trace the hook's creation time against authentication logs.",
		},
		ConfidenceHigh,
		StrengthDirect)

	// ---- De-obfuscation & Entropy heuristics ----
	mustRegister("Script_Obfuscated_Payload",
		"Obfuscated Malicious Script Payload",
		"An obfuscated payload was discovered that, once decoded (Base64, Hex, or Gzip), contains active reverse shells, ransomware, or dropper instructions.",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1027", TechniqueName: "Obfuscated Files or Information"},
			{Tactic: "Execution", Technique: "T1059.004", TechniqueName: "Unix Shell"},
		},
		[]string{
			"Quarantine the file and analyze the decoded payload stream.",
			"Review process execution logs for instances executing de-obfuscated commands.",
			"Inspect cron and startup scripts for persistence of the dropper.",
		},
		ConfidenceHigh,
		StrengthDirect)

	mustRegister("High_Entropy_ELF_In_Tmp",
		"High-Entropy Packed Binary in Volatile Directory",
		"An executable ELF binary with unusually high Shannon entropy (> 7.0) was identified in a temporary or world-writable directory, indicating software packing, compression, or encryption typical of Linux trojans and cryptominers.",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1027.002", TechniqueName: "Software Packing"},
			{Tactic: "Defense Evasion", Technique: "T1070.004", TechniqueName: "File Deletion"},
		},
		[]string{
			"Immediately isolate or quarantine the suspicious ELF binary.",
			"Check running processes (/proc/<pid>/exe) to see if the packed binary is actively running.",
			"Identify the user account and network connection that downloaded the binary.",
		},
		ConfidenceHigh,
		StrengthContextual)

	mustRegister("High_Entropy_Script",
		"High-Entropy Script / Encrypted Payload",
		"The script contains large contiguous high-entropy byte blocks (> 7.5) characteristic of embedded shellcode or encrypted second-stage payloads.",
		[]MITREMapping{
			{Tactic: "Defense Evasion", Technique: "T1027", TechniqueName: "Obfuscated Files or Information"},
		},
		[]string{
			"Inspect the script for dynamic evaluation wrappers (e.g. eval, exec, base64_decode).",
			"Quarantine the script payload and verify if target services were compromised.",
		},
		ConfidenceMedium,
		StrengthContextual)

	mustRegister("Script_Webshell_Traits",
		"Webshell Backdoor Behavioral Traits",
		"The script contains structural characteristics typical of web-based administrative backdoors, file managers, or remote command execution portals.",
		[]MITREMapping{
			{Tactic: "Persistence", Technique: "T1505.003", TechniqueName: "Server Software Component: Web Shell"},
			{Tactic: "Execution", Technique: "T1059", TechniqueName: "Command and Scripting Interpreter"},
		},
		[]string{
			"Examine web server access logs for anomalous requests accessing this file.",
			"Isolate or quarantine the webshell script immediately.",
			"Audit file upload endpoints and web application permissions for unauthorized writes.",
		},
		ConfidenceMedium,
		StrengthContextual)
}
