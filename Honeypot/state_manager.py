import fnmatch
import hashlib
import json
import math
import os
import re
import shlex
import sys
import random
from datetime import datetime, timedelta, timezone
from vfs import BIN_DIRS, VirtualFileSystem
from shell_utils import extract_base_cmd
import text_tools
import net_tools
import persona_clock
import sys_tools
import text_filters  # noqa: F401  (registers handlers)
import file_tools  # noqa: F401
import sys_info  # noqa: F401
import user_tools  # noqa: F401
import net_cmds  # noqa: F401
import archive_tools  # noqa: F401
import time_tools  # noqa: F401
import top_tool  # noqa: F401
import shell_builtins
import arith
import compound
import attacker_tools  # noqa: F401
import core_tools  # noqa: F401  (after user_tools: owns timeout)
import system_tools


PERSONA_DATA = {
    'aa_enabled': 'No - disabled at boot.',
    'aa_status': 'apparmor filesystem is not mounted.\napparmor module is loaded.',
    'arch': 'x86_64',
    'awk_uid0': 'root',
    'awk_uid1000': 'nobody\nubuntu',
    'bin_uname_a': 'Linux ip-172-31-37-204 6.8.0-1046-aws #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux',
    'bin_uname_smr': 'Linux 6.8.0-1046-aws x86_64',
    'capsh_print': "Current: =\nBounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read,cap_perfmon,cap_bpf,cap_checkpoint_restore\nAmbient set =\nCurrent IAB: \nSecurebits: 00/0x0/1'b0\n secure-noroot: no (unlocked)\n secure-no-suid-fixup: no (unlocked)\n secure-keep-caps: no (unlocked)\n secure-no-ambient-raise: no (unlocked)\nuid=1000(ubuntu) euid=1000(ubuntu)\ngid=1000(ubuntu)\ngroups=4(adm),20(dialout),24(cdrom),25(floppy),27(sudo),29(audio),30(dip),44(video),46(plugdev),117(netdev),1000(ubuntu)\nGuessed mode: UNCERTAIN (0)",
    'clear': '\x1b[H\x1b[2J',
    'cut_passwd': 'root\ndaemon\nbin\nsys\nsync\ngames\nman\nlp\nmail\nnews\nuucp\nproxy\nwww-data\nbackup\nlist\nirc\ngnats\nnobody\nsystemd-network\nsystemd-resolve\nmessagebus\nsystemd-timesync\nsyslog\n_apt\nuuidd\ntcpdump\nlandscape\n_chrony\nubuntu',
    'date': 'Wed Feb 25 16:42:11 EET 2026',
    'date_R': 'Wed, 25 Feb 2026 16:42:11 +0200',
    'date_epoch': '1772030531',
    'date_full': '2026-02-25 16:42:11',
    'date_hms': '16:42:11',
    'date_iso': '2026-02-25',
    'date_iso_seconds': '2026-02-25T16:42:11+02:00',
    'date_u': 'Wed Feb 25 14:42:11 UTC 2026',
    'date_ymd': '2026-02-25',
    'dmesg_hypervisor': '[    0.000000] Hypervisor detected: KVM',
    'dmesg_virt': """[    0.000000] Hypervisor detected: KVM
[    0.012381] Booting paravirtualized kernel on KVM
[    0.182755] GDS: Unknown: Dependent on hypervisor status""",
    'dmesg_virtual': """[    0.000000] Hypervisor detected: KVM
[    0.012381] Booting paravirtualized kernel on KVM
[    0.182755] GDS: Unknown: Dependent on hypervisor status""",
    'dmidecode': """# dmidecode 3.3
Getting SMBIOS data from sysfs.
SMBIOS 2.7 present.
13 structures occupying 568 bytes.
Table at 0x7885A000.

Handle 0x0000, DMI type 0, 24 bytes
BIOS Information
	Vendor: Amazon EC2
	Version: 1.0
	Release Date: 10/16/2017
	Address: 0xF0000
	Runtime Size: 64 kB
	ROM Size: 64 kB
	Characteristics:
		PCI is supported
		EDD is supported
		ACPI is supported
		System is a virtual machine
	BIOS Revision: 1.0

Handle 0x0001, DMI type 1, 27 bytes
System Information
	Manufacturer: Amazon EC2
	Product Name: t3.small
	Version: Not Specified
	Serial Number: ec2312cc-637f-b468-ff56-c2b5082d3eb2
	UUID: ec2312cc-637f-b468-ff56-c2b5082d3eb2
	Wake-up Type: Power Switch
	SKU Number: Not Specified
	Family: Not Specified

Handle 0x0002, DMI type 2, 15 bytes
Base Board Information
	Manufacturer: Amazon EC2
	Product Name: Not Specified
	Version: Not Specified
	Serial Number: Not Specified
	Asset Tag: i-0a1b2c3d4e5f67890
	Features: None
	Location In Chassis: Not Specified
	Chassis Handle: 0x0003
	Type: Other
	Contained Object Handles: 0

Handle 0x0003, DMI type 3, 21 bytes
Chassis Information
	Manufacturer: Amazon EC2
	Type: Other
	Lock: Not Present
	Version: Not Specified
	Serial Number: Not Specified
	Asset Tag: Amazon EC2
	Boot-up State: Safe
	Power Supply State: Safe
	Thermal State: Safe
	Security Status: None
	OEM Information: 0x00000000
	Height: Unspecified
	Number Of Power Cords: 1
	Contained Elements: 0

Handle 0x0004, DMI type 4, 42 bytes
Processor Information
	Socket Designation: CPU 0
	Type: Central Processor
	Family: Xeon
	Manufacturer: Intel(R) Corporation
	ID: 57 06 05 00 FF FB EB BF
	Signature: Type 0, Family 6, Model 85, Stepping 7
	Flags:
		FPU (Floating-point unit on-chip)
		VME (Virtual mode extension)
		DE (Debugging extension)
		PSE (Page size extension)
		TSC (Time stamp counter)
		MSR (Model specific registers)
		PAE (Physical address extension)
		MCE (Machine check exception)
		CX8 (CMPXCHG8 instruction supported)
		APIC (On-chip APIC hardware supported)
		SEP (Fast system call)
		MTRR (Memory type range registers)
		PGE (Page global enable)
		MCA (Machine check architecture)
		CMOV (Conditional move instruction supported)
		PAT (Page attribute table)
		PSE-36 (36-bit page size extension)
		CLFSH (CLFLUSH instruction supported)
		DS (Debug store)
		ACPI (ACPI supported)
		MMX (MMX technology supported)
		FXSR (FXSAVE and FXSTOR instructions supported)
		SSE (Streaming SIMD extensions)
		SSE2 (Streaming SIMD extensions 2)
		SS (Self-snoop)
		HTT (Multi-threading)
		TM (Thermal monitor supported)
		PBE (Pending break enabled)
	Version: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
	Voltage: 1.6 V
	External Clock: 100 MHz
	Max Speed: 3500 MHz
	Current Speed: 2500 MHz
	Status: Populated, Enabled
	Upgrade: Socket LGA3647-1
	L1 Cache Handle: 0x0005
	L2 Cache Handle: 0x0006
	L3 Cache Handle: 0x0007
	Serial Number: Not Specified
	Asset Tag: Not Specified
	Part Number: Not Specified
	Core Count: 1
	Core Enabled: 1
	Thread Count: 2
	Characteristics:
		64-bit capable
		Multi-Core
		Hardware Thread
		Execute Protection

Handle 0x0005, DMI type 7, 19 bytes
Cache Information
	Socket Designation: L1-Cache
	Configuration: Enabled, Not Socketed, Level 1
	Operational Mode: Write Back
	Location: Internal
	Installed Size: 1536 kB
	Maximum Size: 1536 kB
	Supported SRAM Types:
		Synchronous
	Installed SRAM Type: Synchronous
	Speed: Unknown
	Error Correction Type: Single-bit ECC
	System Type: Instruction
	Associativity: 8-way Set-associative

Handle 0x0006, DMI type 7, 19 bytes
Cache Information
	Socket Designation: L2-Cache
	Configuration: Enabled, Not Socketed, Level 2
	Operational Mode: Varies With Memory Address
	Location: Internal
	Installed Size: 24 MB
	Maximum Size: 24 MB
	Supported SRAM Types:
		Synchronous
	Installed SRAM Type: Synchronous
	Speed: Unknown
	Error Correction Type: Single-bit ECC
	System Type: Unified
	Associativity: 16-way Set-associative

Handle 0x0007, DMI type 7, 19 bytes
Cache Information
	Socket Designation: L3-Cache
	Configuration: Enabled, Not Socketed, Level 3
	Operational Mode: Varies With Memory Address
	Location: Internal
	Installed Size: 36608 kB
	Maximum Size: 36608 kB
	Supported SRAM Types:
		Synchronous
	Installed SRAM Type: Synchronous
	Speed: Unknown
	Error Correction Type: Single-bit ECC
	System Type: Unified
	Associativity: Fully Associative

Handle 0x0008, DMI type 16, 23 bytes
Physical Memory Array
	Location: System Board Or Motherboard
	Use: System Memory
	Error Correction Type: Unknown
	Maximum Capacity: 2 GB
	Error Information Handle: Not Provided
	Number Of Devices: 1

Handle 0x0009, DMI type 17, 34 bytes
Memory Device
	Array Handle: 0x0008
	Error Information Handle: Not Provided
	Total Width: 72 bits
	Data Width: 64 bits
	Size: 2 GB
	Form Factor: DIMM
	Set: None
	Locator: Not Specified
	Bank Locator: Not Specified
	Type: DDR4
	Type Detail: Static Column Pseudo-static Synchronous Window DRAM
	Speed: 2933 MT/s
	Manufacturer: Not Specified
	Serial Number: Not Specified
	Asset Tag: Not Specified
	Part Number: Not Specified
	Rank: Unknown
	Configured Memory Speed: Unknown

Handle 0x000A, DMI type 19, 31 bytes
Memory Array Mapped Address
	Starting Address: 0x0000000000000000k
	Ending Address: 0x000000007FFFFFFFk
	Range Size: 2 GB
	Physical Array Handle: 0x0008
	Partition Width: 1

Handle 0x000B, DMI type 20, 35 bytes
Memory Device Mapped Address
	Starting Address: 0x0000000000000000k
	Ending Address: 0x000000007FFFFFFFk
	Range Size: 2 GB
	Physical Device Handle: 0x0009
	Memory Array Mapped Address Handle: 0x000A
	Partition Row Position: 1

Handle 0xFEFF, DMI type 127, 4 bytes
End Of Table""",
    'dmidecode_bios': """# dmidecode 3.3
Getting SMBIOS data from sysfs.
SMBIOS 2.7 present.

Handle 0x0000, DMI type 0, 24 bytes
BIOS Information
	Vendor: Amazon EC2
	Version: 1.0
	Release Date: 10/16/2017
	Address: 0xF0000
	Runtime Size: 64 kB
	ROM Size: 64 kB
	Characteristics:
		PCI is supported
		EDD is supported
		ACPI is supported
		System is a virtual machine
	BIOS Revision: 1.0""",
    'dmidecode_memory': """# dmidecode 3.3
Getting SMBIOS data from sysfs.
SMBIOS 2.7 present.

Handle 0x0008, DMI type 16, 23 bytes
Physical Memory Array
	Location: System Board Or Motherboard
	Use: System Memory
	Error Correction Type: Unknown
	Maximum Capacity: 2 GB
	Error Information Handle: Not Provided
	Number Of Devices: 1

Handle 0x0009, DMI type 17, 34 bytes
Memory Device
	Array Handle: 0x0008
	Error Information Handle: Not Provided
	Total Width: 72 bits
	Data Width: 64 bits
	Size: 2 GB
	Form Factor: DIMM
	Set: None
	Locator: Not Specified
	Bank Locator: Not Specified
	Type: DDR4
	Type Detail: Static Column Pseudo-static Synchronous Window DRAM
	Speed: 2933 MT/s
	Manufacturer: Not Specified
	Serial Number: Not Specified
	Asset Tag: Not Specified
	Part Number: Not Specified
	Rank: Unknown
	Configured Memory Speed: Unknown""",
    'dmidecode_processor': """# dmidecode 3.3
Getting SMBIOS data from sysfs.
SMBIOS 2.7 present.

Handle 0x0004, DMI type 4, 42 bytes
Processor Information
	Socket Designation: CPU 0
	Type: Central Processor
	Family: Xeon
	Manufacturer: Intel(R) Corporation
	ID: 57 06 05 00 FF FB EB BF
	Signature: Type 0, Family 6, Model 85, Stepping 7
	Flags:
		FPU (Floating-point unit on-chip)
		VME (Virtual mode extension)
		DE (Debugging extension)
		PSE (Page size extension)
		TSC (Time stamp counter)
		MSR (Model specific registers)
		PAE (Physical address extension)
		MCE (Machine check exception)
		CX8 (CMPXCHG8 instruction supported)
		APIC (On-chip APIC hardware supported)
		SEP (Fast system call)
		MTRR (Memory type range registers)
		PGE (Page global enable)
		MCA (Machine check architecture)
		CMOV (Conditional move instruction supported)
		PAT (Page attribute table)
		PSE-36 (36-bit page size extension)
		CLFSH (CLFLUSH instruction supported)
		DS (Debug store)
		ACPI (ACPI supported)
		MMX (MMX technology supported)
		FXSR (FXSAVE and FXSTOR instructions supported)
		SSE (Streaming SIMD extensions)
		SSE2 (Streaming SIMD extensions 2)
		SS (Self-snoop)
		HTT (Multi-threading)
		TM (Thermal monitor supported)
		PBE (Pending break enabled)
	Version: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
	Voltage: 1.6 V
	External Clock: 100 MHz
	Max Speed: 3500 MHz
	Current Speed: 2500 MHz
	Status: Populated, Enabled
	Upgrade: Socket LGA3647-1
	L1 Cache Handle: 0x0005
	L2 Cache Handle: 0x0006
	L3 Cache Handle: 0x0007
	Serial Number: Not Specified
	Asset Tag: Not Specified
	Part Number: Not Specified
	Core Count: 1
	Core Enabled: 1
	Thread Count: 2
	Characteristics:
		64-bit capable
		Multi-Core
		Hardware Thread
		Execute Protection""",
    'dmidecode_product': 't3.small',
    'dmidecode_serial': """Serial Number: ec2312cc-637f-b468-ff56-c2b5082d3eb2
	Serial Number: Not Specified
	Serial Number: Not Specified
	Serial Number: Not Specified
	Serial Number: Not Specified""",
    'dmidecode_system': """# dmidecode 3.3
Getting SMBIOS data from sysfs.
SMBIOS 2.7 present.

Handle 0x0001, DMI type 1, 27 bytes
System Information
	Manufacturer: Amazon EC2
	Product Name: t3.small
	Version: Not Specified
	Serial Number: ec2312cc-637f-b468-ff56-c2b5082d3eb2
	UUID: ec2312cc-637f-b468-ff56-c2b5082d3eb2
	Wake-up Type: Power Switch
	SKU Number: Not Specified
	Family: Not Specified""",
    'dmidecode_vendor': """Vendor: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Intel(R) Corporation
	Manufacturer: Not Specified""",
    'echo_EUID': '1000',
    'echo_HOME': '/home/ubuntu',
    'echo_HOSTNAME': 'ip-172-31-37-204',
    'echo_PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin',
    'echo_SHELL': '/bin/bash',
    'echo_SHLVL': '3',
    'echo_UID': '1000',
    'echo_USER': 'ubuntu',
    'env': """LESSOPEN=| /usr/bin/lesspipe %s
USER=__USERNAME__
SSH_CLIENT=__ATTACKER_IP__ __ATTACKER_PORT__ 22
XDG_SESSION_TYPE=tty
SHLVL=1
MOTD_SHOWN=pam
HOME=/home/ubuntu
SSH_TTY=/dev/pts/0
DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
LOGNAME=__USERNAME__
_=/usr/bin/env
XDG_SESSION_CLASS=user
TERM=xterm-256color
XDG_SESSION_ID=2
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin
XDG_RUNTIME_DIR=/run/user/1000
LANG=C.UTF-8
LS_COLORS=rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:mi=00:su=37;41:sg=30;43:ca=30;41:tw=30;42:ow=34;42:st=37;44:ex=01;32:*.tar=01;31:*.tgz=01;31:*.arc=01;31:*.arj=01;31:*.taz=01;31:*.lha=01;31:*.lz4=01;31:*.lzh=01;31:*.lzma=01;31:*.tlz=01;31:*.txz=01;31:*.tzo=01;31:*.t7z=01;31:*.zip=01;31:*.z=01;31:*.dz=01;31:*.gz=01;31:*.lrz=01;31:*.lz=01;31:*.lzo=01;31:*.xz=01;31:*.zst=01;31:*.tzst=01;31:*.bz2=01;31:*.bz=01;31:*.tbz=01;31:*.tbz2=01;31:*.tz=01;31:*.deb=01;31:*.rpm=01;31:*.jar=01;31:*.war=01;31:*.ear=01;31:*.sar=01;31:*.rar=01;31:*.alz=01;31:*.ace=01;31:*.zoo=01;31:*.cpio=01;31:*.7z=01;31:*.rz=01;31:*.cab=01;31:*.wim=01;31:*.swm=01;31:*.dwm=01;31:*.esd=01;31:*.jpg=01;35:*.jpeg=01;35:*.mjpg=01;35:*.mjpeg=01;35:*.gif=01;35:*.bmp=01;35:*.pbm=01;35:*.pgm=01;35:*.ppm=01;35:*.tga=01;35:*.xbm=01;35:*.xpm=01;35:*.tif=01;35:*.tiff=01;35:*.png=01;35:*.svg=01;35:*.svgz=01;35:*.mng=01;35:*.pcx=01;35:*.mov=01;35:*.mpg=01;35:*.mpeg=01;35:*.m2v=01;35:*.mkv=01;35:*.webm=01;35:*.webp=01;35:*.ogm=01;35:*.mp4=01;35:*.m4v=01;35:*.mp4v=01;35:*.vob=01;35:*.qt=01;35:*.nuv=01;35:*.wmv=01;35:*.asf=01;35:*.rm=01;35:*.rmvb=01;35:*.flc=01;35:*.avi=01;35:*.fli=01;35:*.flv=01;35:*.gl=01;35:*.dl=01;35:*.xcf=01;35:*.xwd=01;35:*.yuv=01;35:*.cgm=01;35:*.emf=01;35:*.ogv=01;35:*.ogx=01;35:*.aac=00;36:*.au=00;36:*.flac=00;36:*.m4a=00;36:*.mid=00;36:*.midi=00;36:*.mka=00;36:*.mp3=00;36:*.mpc=00;36:*.ogg=00;36:*.ra=00;36:*.wav=00;36:*.oga=00;36:*.opus=00;36:*.spx=00;36:*.xspf=00;36:
SHELL=/bin/bash
LESSCLOSE=/usr/bin/lesspipe %s %s
PWD=/home/ubuntu
SSH_CONNECTION=__ATTACKER_IP__ __ATTACKER_PORT__ 172.31.37.204 22
XDG_DATA_DIRS=/usr/local/share:/usr/share:/var/lib/snapd/desktop""",
    'etc_debian_version': 'bookworm/sid',
    'etc_group': 'root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:syslog,ubuntu\ntty:x:5:\ndisk:x:6:\nlp:x:7:\nmail:x:8:\nnews:x:9:\nuucp:x:10:\nman:x:12:\nproxy:x:13:\nkmem:x:15:\ndialout:x:20:ubuntu\nfax:x:21:\nvoice:x:22:\ncdrom:x:24:ubuntu\nfloppy:x:25:ubuntu\ntape:x:26:\nsudo:x:27:ubuntu\naudio:x:29:ubuntu\ndip:x:30:ubuntu\nwww-data:x:33:\nbackup:x:34:\noperator:x:37:\nlist:x:38:\nirc:x:39:\nsrc:x:40:\ngnats:x:41:\nshadow:x:42:\nutmp:x:43:\nvideo:x:44:ubuntu\nsasl:x:45:\nplugdev:x:46:ubuntu\nstaff:x:50:\ngames:x:60:\nusers:x:100:\nnogroup:x:65534:\nsystemd-journal:x:101:\nsystemd-network:x:102:\nsystemd-resolve:x:103:\ncrontab:x:104:\nmessagebus:x:105:\nsystemd-timesync:x:106:\ninput:x:107:\nsgx:x:108:\nkvm:x:109:\nrender:x:110:\nsyslog:x:111:\nuuidd:x:112:\ntcpdump:x:113:\n_ssh:x:114:\nlandscape:x:115:\nadmin:x:116:\nnetdev:x:117:ubuntu\n_chrony:x:118:\nubuntu:x:1000:',
    'etc_hostname': 'ip-172-31-37-204',
    'etc_hosts': """127.0.0.1 localhost
127.0.1.1 ip-172-31-37-204

# The following lines are desirable for IPv6 capable hosts
::1 ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff00::0 ip6-mcastprefix
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
ff02::3 ip6-allhosts""",
    'etc_issue': 'Ubuntu 22.04.5 LTS \\n \\l\n',
    'etc_issue_net': 'Ubuntu 22.04.5 LTS',
    'etc_login_defs': '#\n# /etc/login.defs - Configuration control definitions for the login package.\n#\n# Three items must be defined:  MAIL_DIR, ENV_SUPATH, and ENV_PATH.\n# If unspecified, some arbitrary (and possibly incorrect) value will\n# be assumed.  All other items are optional - if not specified then\n# the described action or option will be inhibited.\n#\n# Comment lines (lines beginning with "#") and blank lines are ignored.\n#\n# Modified for Linux.  --marekm\n\n# REQUIRED for useradd/userdel/usermod\n#   Directory where mailboxes reside, _or_ name of file, relative to the\n#   home directory.  If you _do_ define MAIL_DIR and MAIL_FILE,\n#   MAIL_DIR takes precedence.\n#\n#   Essentially:\n#      - MAIL_DIR defines the location of users mail spool files\n#        (for mbox use) by appending the username to MAIL_DIR as defined\n#        below.\n#      - MAIL_FILE defines the location of the users mail spool files as the\n#        fully-qualified filename obtained by prepending the user home\n#        directory before $MAIL_FILE\n#\n# NOTE: This is no more used for setting up users MAIL environment variable\n#       which is, starting from shadow 4.0.12-1 in Debian, entirely the\n#       job of the pam_mail PAM modules\n#       See default PAM configuration files provided for\n#       login, su, etc.\n#\n# This is a temporary situation: setting these variables will soon\n# move to /etc/default/useradd and the variables will then be\n# no more supported\nMAIL_DIR        /var/mail\n#MAIL_FILE      .mail\n\n#\n# Enable logging and display of /var/log/faillog login failure info.\n# This option conflicts with the pam_tally PAM module.\n#\nFAILLOG_ENAB\t\tyes\n\n#\n# Enable display of unknown usernames when login failures are recorded.\n#\n# WARNING: Unknown usernames may become world readable. \n# See #290803 and #298773 for details about how this could become a security\n# concern\nLOG_UNKFAIL_ENAB\tno\n\n#\n# Enable logging of successful logins\n#\nLOG_OK_LOGINS\t\tno\n\n#\n# Enable "syslog" logging of su activity - in addition to sulog file logging.\n# SYSLOG_SG_ENAB does the same for newgrp and sg.\n#\nSYSLOG_SU_ENAB\t\tyes\nSYSLOG_SG_ENAB\t\tyes\n\n#\n# If defined, all su activity is logged to this file.\n#\n#SULOG_FILE\t/var/log/sulog\n\n#\n# If defined, file which maps tty line to TERM environment parameter.\n# Each line of the file is in a format something like "vt100  tty01".\n#\n#TTYTYPE_FILE\t/etc/ttytype\n\n#\n# If defined, login failures will be logged here in a utmp format\n# last, when invoked as lastb, will read /var/log/btmp, so...\n#\nFTMP_FILE\t/var/log/btmp\n\n#\n# If defined, the command name to display when running "su -".  For\n# example, if this is defined as "su" then a "ps" will display the\n# command is "-su".  If not defined, then "ps" would display the\n# name of the shell actually being run, e.g. something like "-sh".\n#\nSU_NAME\t\tsu\n\n#\n# If defined, file which inhibits all the usual chatter during the login\n# sequence.  If a full pathname, then hushed mode will be enabled if the\n# user\'s name or shell are found in the file.  If not a full pathname, then\n# hushed mode will be enabled if the file exists in the user\'s home directory.\n#\nHUSHLOGIN_FILE\t.hushlogin\n#HUSHLOGIN_FILE\t/etc/hushlogins\n\n#\n# *REQUIRED*  The default PATH settings, for superuser and normal users.\n#\n# (they are minimal, add the rest in the shell startup files)\nENV_SUPATH\tPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nENV_PATH\tPATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games\n\n#\n# Terminal permissions\n#\n#\tTTYGROUP\tLogin tty will be assigned this group ownership.\n#\tTTYPERM\t\tLogin tty will be set to this permission.\n#\n# If you have a "write" program which is "setgid" to a special group\n# which owns the terminals, define TTYGROUP to the group number and\n# TTYPERM to 0620.  Otherwise leave TTYGROUP commented out and assign\n# TTYPERM to either 622 or 600.\n#\n# In Debian /usr/bin/bsd-write or similar programs are setgid tty\n# However, the default and recommended value for TTYPERM is still 0600\n# to not allow anyone to write to anyone else console or terminal\n\n# Users can still allow other people to write them by issuing \n# the "mesg y" command.\n\nTTYGROUP\ttty\nTTYPERM\t\t0600\n\n#\n# Login configuration initializations:\n#\n#\tERASECHAR\tTerminal ERASE character (\'\\010\' = backspace).\n#\tKILLCHAR\tTerminal KILL character (\'\\025\' = CTRL/U).\n#\tUMASK\t\tDefault "umask" value.\n#\n# The ERASECHAR and KILLCHAR are used only on System V machines.\n# \n# UMASK is the default umask value for pam_umask and is used by\n# useradd and newusers to set the mode of the new home directories.\n# 022 is the "historical" value in Debian for UMASK\n# 027, or even 077, could be considered better for privacy\n# There is no One True Answer here : each sysadmin must make up his/her\n# mind.\n#\n# If USERGROUPS_ENAB is set to "yes", that will modify this UMASK default value\n# for private user groups, i. e. the uid is the same as gid, and username is\n# the same as the primary group name: for these, the user permissions will be\n# used as group permissions, e. g. 022 will become 002.\n#\n# Prefix these values with "0" to get octal, "0x" to get hexadecimal.\n#\nERASECHAR\t0177\nKILLCHAR\t025\nUMASK\t\t022\n\n# HOME_MODE is used by useradd(8) and newusers(8) to set the mode for new\n# home directories.\n# If HOME_MODE is not set, the value of UMASK is used to create the mode.\nHOME_MODE\t0750\n\n#\n# Password aging controls:\n#\n#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.\n#\tPASS_MIN_DAYS\tMinimum number of days allowed between password changes.\n#\tPASS_WARN_AGE\tNumber of days warning given before a password expires.\n#\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n\n#\n# Min/max values for automatic uid selection in useradd\n#\nUID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\n# System accounts\n#SYS_UID_MIN\t\t  100\n#SYS_UID_MAX\t\t  999\n\n#\n# Min/max values for automatic gid selection in groupadd\n#\nGID_MIN\t\t\t 1000\nGID_MAX\t\t\t60000\n# System accounts\n#SYS_GID_MIN\t\t  100\n#SYS_GID_MAX\t\t  999\n\n#\n# Max number of login retries if password is bad. This will most likely be\n# overriden by PAM, since the default pam_unix module has it\'s own built\n# in of 3 retries. However, this is a safe fallback in case you are using\n# an authentication module that does not enforce PAM_MAXTRIES.\n#\nLOGIN_RETRIES\t\t5\n\n#\n# Max time in seconds for login\n#\nLOGIN_TIMEOUT\t\t60\n\n#\n# Which fields may be changed by regular users using chfn - use\n# any combination of letters "frwh" (full name, room number, work\n# phone, home phone).  If not defined, no changes are allowed.\n# For backward compatibility, "yes" = "rwh" and "no" = "frwh".\n# \nCHFN_RESTRICT\t\trwh\n\n#\n# Should login be allowed if we can\'t cd to the home directory?\n# Default in no.\n#\nDEFAULT_HOME\tyes\n\n#\n# If defined, this command is run when removing a user.\n# It should remove any at/cron/print jobs etc. owned by\n# the user to be removed (passed as the first argument).\n#\n#USERDEL_CMD\t/usr/sbin/userdel_local\n\n#\n# Enable setting of the umask group bits to be the same as owner bits\n# (examples: 022 -> 002, 077 -> 007) for non-root users, if the uid is\n# the same as gid, and username is the same as the primary group name.\n#\n# If set to yes, userdel will remove the user\'s group if it contains no\n# more members, and useradd will create by default a group with the name\n# of the user.\n#\nUSERGROUPS_ENAB yes\n\n#\n# Instead of the real user shell, the program specified by this parameter\n# will be launched, although its visible name (argv[0]) will be the shell\'s.\n# The program may do whatever it wants (logging, additional authentification,\n# banner, ...) before running the actual shell.\n#\n# FAKE_SHELL /bin/fakeshell\n\n#\n# If defined, either full pathname of a file containing device names or\n# a ":" delimited list of device names.  Root logins will be allowed only\n# upon these devices.\n#\n# This variable is used by login and su.\n#\n#CONSOLE\t/etc/consoles\n#CONSOLE\tconsole:tty01:tty02:tty03:tty04\n\n#\n# List of groups to add to the user\'s supplementary group set\n# when logging in on the console (as determined by the CONSOLE\n# setting).  Default is none.\n#\n# Use with caution - it is possible for users to gain permanent\n# access to these groups, even when not logged in on the console.\n# How to do it is left as an exercise for the reader...\n#\n# This variable is used by login and su.\n#\n#CONSOLE_GROUPS\t\tfloppy:audio:cdrom\n\n#\n# If set to "yes", new passwords will be encrypted using the MD5-based\n# algorithm compatible with the one used by recent releases of FreeBSD.\n# It supports passwords of unlimited length and longer salt strings.\n# Set to "no" if you need to copy encrypted passwords to other systems\n# which don\'t understand the new algorithm.  Default is "no".\n#\n# This variable is deprecated. You should use ENCRYPT_METHOD.\n#\n#MD5_CRYPT_ENAB\tno\n\n#\n# If set to MD5 , MD5-based algorithm will be used for encrypting password\n# If set to SHA256, SHA256-based algorithm will be used for encrypting password\n# If set to SHA512, SHA512-based algorithm will be used for encrypting password\n# If set to DES, DES-based algorithm will be used for encrypting password (default)\n# Overrides the MD5_CRYPT_ENAB option\n#\n# Note: It is recommended to use a value consistent with\n# the PAM modules configuration.\n#\nENCRYPT_METHOD SHA512\n\n#\n# Only used if ENCRYPT_METHOD is set to SHA256 or SHA512.\n#\n# Define the number of SHA rounds.\n# With a lot of rounds, it is more difficult to brute forcing the password.\n# But note also that it more CPU resources will be needed to authenticate\n# users.\n#\n# If not specified, the libc will choose the default number of rounds (5000).\n# The values must be inside the 1000-999999999 range.\n# If only one of the MIN or MAX values is set, then this value will be used.\n# If MIN > MAX, the highest value will be used.\n#\n# SHA_CRYPT_MIN_ROUNDS 5000\n# SHA_CRYPT_MAX_ROUNDS 5000\n\n################# OBSOLETED BY PAM ##############\n#\t\t\t\t\t\t#\n# These options are now handled by PAM. Please\t#\n# edit the appropriate file in /etc/pam.d/ to\t#\n# enable the equivelants of them.\n#\n###############\n\n#MOTD_FILE\n#DIALUPS_CHECK_ENAB\n#LASTLOG_ENAB\n#MAIL_CHECK_ENAB\n#OBSCURE_CHECKS_ENAB\n#PORTTIME_CHECKS_ENAB\n#SU_WHEEL_ONLY\n#CRACKLIB_DICTPATH\n#PASS_CHANGE_TRIES\n#PASS_ALWAYS_WARN\n#ENVIRON_FILE\n#NOLOGINS_FILE\n#ISSUE_FILE\n#PASS_MIN_LEN\n#PASS_MAX_LEN\n#ULIMIT\n#ENV_HZ\n#CHFN_AUTH\n#CHSH_AUTH\n#FAIL_DELAY\n\n################# OBSOLETED #######################\n#\t\t\t\t\t\t  #\n# These options are no more handled by shadow.    #\n#                                                 #\n# Shadow utilities will display a warning if they #\n# still appear.                                   #\n#                                                 #\n###################################################\n\n# CLOSE_SESSIONS\n# LOGIN_STRING\n# NO_PASSWORD_CONSOLE\n# QMAIL_DIR',
    'etc_lsb_release': 'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION="Ubuntu 22.04.5 LTS"',
    'etc_os_release': 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.5 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\nBUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\nPRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\nUBUNTU_CODENAME=jammy',
    'etc_passwd': 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\nuucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\nproxy:x:13:13:proxy:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nlist:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\nirc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\ngnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nsystemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\nsystemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\nmessagebus:x:102:105::/nonexistent:/usr/sbin/nologin\nsystemd-timesync:x:103:106:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin\nsyslog:x:104:111::/home/syslog:/usr/sbin/nologin\n_apt:x:105:65534::/nonexistent:/usr/sbin/nologin\nuuidd:x:106:112::/run/uuidd:/usr/sbin/nologin\ntcpdump:x:107:113::/nonexistent:/usr/sbin/nologin\nlandscape:x:108:115::/var/lib/landscape:/usr/sbin/nologin\n_chrony:x:109:118:Chrony daemon,,,:/var/lib/chrony:/usr/sbin/nologin\nubuntu:x:1000:1000:,,,:/home/ubuntu:/bin/bash',
    'etc_resolv_conf': """# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).
# Do not edit.
#
# This file might be symlinked as /etc/resolv.conf. If you're looking at
# /etc/resolv.conf and seeing this text, you have followed the symlink.
#
# This is a dynamic resolv.conf file for connecting local clients to the
# internal DNS stub resolver of systemd-resolved. This file lists all
# configured search domains.
#
# Run "resolvectl status" to see details about the uplink DNS servers
# currently in use.
#
# Third party programs should typically not access this file directly, but only
# through the symlink at /etc/resolv.conf. To manage man:resolv.conf(5) in a
# different way, replace this symlink by a static file or a different symlink.
#
# See man:systemd-resolved.service(8) for details about the supported modes of
# operation for /etc/resolv.conf.

nameserver 127.0.0.53
options edns0 trust-ad
search eu-central-1.compute.internal""",
    'etc_security_limits': '# /etc/security/limits.conf\n#\n#Each line describes a limit for a user in the form:\n#\n#<domain>        <type>  <item>  <value>\n#\n#Where:\n#<domain> can be:\n#        - a user name\n#        - a group name, with @group syntax\n#        - the wildcard *, for default entry\n#        - the wildcard %, can be also used with %group syntax,\n#                 for maxlogin limit\n#        - NOTE: group and wildcard limits are not applied to root.\n#          To apply a limit to the root user, <domain> must be\n#          the literal username root.\n#\n#<type> can have the two values:\n#        - "soft" for enforcing the soft limits\n#        - "hard" for enforcing hard limits\n#\n#<item> can be one of the following:\n#        - core - limits the core file size (KB)\n#        - data - max data size (KB)\n#        - fsize - maximum filesize (KB)\n#        - memlock - max locked-in-memory address space (KB)\n#        - nofile - max number of open file descriptors\n#        - rss - max resident set size (KB)\n#        - stack - max stack size (KB)\n#        - cpu - max CPU time (MIN)\n#        - nproc - max number of processes\n#        - as - address space limit (KB)\n#        - maxlogins - max number of logins for this user\n#        - maxsyslogins - max number of logins on the system\n#        - priority - the priority to run user process with\n#        - locks - max number of file locks the user can hold\n#        - sigpending - max number of pending signals\n#        - msgqueue - max memory used by POSIX message queues (bytes)\n#        - nice - max nice priority allowed to raise to values: [-20, 19]\n#        - rtprio - max realtime priority\n#        - chroot - change root to directory (Debian-specific)\n#\n#<domain>      <type>  <item>         <value>\n#\n\n#*               soft    core            0\n#root            hard    core            100000\n#*               hard    rss             10000\n#@student        hard    nproc           20\n#@faculty        soft    nproc           20\n#@faculty        hard    nproc           50\n#ftp             hard    nproc           0\n#ftp             -       chroot          /ftp\n#@student        -       maxlogins       4\n\n# End of file',
    'etc_shadow': 'cat: /etc/shadow: Permission denied',
    'etc_shells': '# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n/usr/bin/tmux\n/usr/bin/screen',
    'etc_ssh_ssh_config': '# This is the ssh client system-wide configuration file.  See\n# ssh_config(5) for more information.  This file provides defaults for\n# users, and the values can be changed in per-user configuration files\n# or on the command line.\n\n# Configuration data is parsed as follows:\n#  1. command line options\n#  2. user-specific file\n#  3. system-wide file\n# Any configuration value is only changed the first time it is set.\n# Thus, host-specific definitions should be at the beginning of the\n# configuration file, and defaults at the end.\n\n# Site-wide defaults for some commonly used options.  For a comprehensive\n# list of available options, their meanings and defaults, please see the\n# ssh_config(5) man page.\n\nInclude /etc/ssh/ssh_config.d/*.conf\n\nHost *\n#   ForwardAgent no\n#   ForwardX11 no\n#   ForwardX11Trusted yes\n#   PasswordAuthentication yes\n#   HostbasedAuthentication no\n#   GSSAPIAuthentication no\n#   GSSAPIDelegateCredentials no\n#   GSSAPIKeyExchange no\n#   GSSAPITrustDNS no\n#   BatchMode no\n#   CheckHostIP yes\n#   AddressFamily any\n#   ConnectTimeout 0\n#   StrictHostKeyChecking ask\n#   IdentityFile ~/.ssh/id_rsa\n#   IdentityFile ~/.ssh/id_dsa\n#   IdentityFile ~/.ssh/id_ecdsa\n#   IdentityFile ~/.ssh/id_ed25519\n#   Port 22\n#   Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,3des-cbc\n#   MACs hmac-md5,hmac-sha1,umac-64@openssh.com\n#   EscapeChar ~\n#   Tunnel no\n#   TunnelDevice any:any\n#   PermitLocalCommand no\n#   VisualHostKey no\n#   ProxyCommand ssh -q -W %h:%p gateway.example.com\n#   RekeyLimit 1G 1h\n#   UserKnownHostsFile ~/.ssh/known_hosts.d/%k\n    SendEnv LANG LC_*\n    HashKnownHosts yes\n    GSSAPIAuthentication yes',
    'etc_sudoers': 'cat: /etc/sudoers: Permission denied',
    'export': """export DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1000/bus'
export HOME='/home/ubuntu'
export LANG='C.UTF-8'
export LESSCLOSE='/usr/bin/lesspipe %s %s'
export LESSOPEN='| /usr/bin/lesspipe %s'
export LOGNAME='__USERNAME__'
export LS_COLORS='rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:mi=00:su=37;41:sg=30;43:ca=30;41:tw=30;42:ow=34;42:st=37;44:ex=01;32:*.tar=01;31:*.tgz=01;31:*.arc=01;31:*.arj=01;31:*.taz=01;31:*.lha=01;31:*.lz4=01;31:*.lzh=01;31:*.lzma=01;31:*.tlz=01;31:*.txz=01;31:*.tzo=01;31:*.t7z=01;31:*.zip=01;31:*.z=01;31:*.dz=01;31:*.gz=01;31:*.lrz=01;31:*.lz=01;31:*.lzo=01;31:*.xz=01;31:*.zst=01;31:*.tzst=01;31:*.bz2=01;31:*.bz=01;31:*.tbz=01;31:*.tbz2=01;31:*.tz=01;31:*.deb=01;31:*.rpm=01;31:*.jar=01;31:*.war=01;31:*.ear=01;31:*.sar=01;31:*.rar=01;31:*.alz=01;31:*.ace=01;31:*.zoo=01;31:*.cpio=01;31:*.7z=01;31:*.rz=01;31:*.cab=01;31:*.wim=01;31:*.swm=01;31:*.dwm=01;31:*.esd=01;31:*.jpg=01;35:*.jpeg=01;35:*.mjpg=01;35:*.mjpeg=01;35:*.gif=01;35:*.bmp=01;35:*.pbm=01;35:*.pgm=01;35:*.ppm=01;35:*.tga=01;35:*.xbm=01;35:*.xpm=01;35:*.tif=01;35:*.tiff=01;35:*.png=01;35:*.svg=01;35:*.svgz=01;35:*.mng=01;35:*.pcx=01;35:*.mov=01;35:*.mpg=01;35:*.mpeg=01;35:*.m2v=01;35:*.mkv=01;35:*.webm=01;35:*.webp=01;35:*.ogm=01;35:*.mp4=01;35:*.m4v=01;35:*.mp4v=01;35:*.vob=01;35:*.qt=01;35:*.nuv=01;35:*.wmv=01;35:*.asf=01;35:*.rm=01;35:*.rmvb=01;35:*.flc=01;35:*.avi=01;35:*.fli=01;35:*.flv=01;35:*.gl=01;35:*.dl=01;35:*.xcf=01;35:*.xwd=01;35:*.yuv=01;35:*.cgm=01;35:*.emf=01;35:*.ogv=01;35:*.ogx=01;35:*.aac=00;36:*.au=00;36:*.flac=00;36:*.m4a=00;36:*.mid=00;36:*.midi=00;36:*.mka=00;36:*.mp3=00;36:*.mpc=00;36:*.ogg=00;36:*.ra=00;36:*.wav=00;36:*.oga=00;36:*.opus=00;36:*.spx=00;36:*.xspf=00;36:'
export MOTD_SHOWN='pam'
export PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin'
export PWD='/home/ubuntu'
export SHELL='/bin/bash'
export SHLVL='1'
export SSH_CLIENT='__ATTACKER_IP__ __ATTACKER_PORT__ 22'
export SSH_CONNECTION='__ATTACKER_IP__ __ATTACKER_PORT__ 172.31.37.204 22'
export SSH_TTY='/dev/pts/0'
export TERM='xterm-256color'
export USER='__USERNAME__'
export XDG_DATA_DIRS='/usr/local/share:/usr/share:/var/lib/snapd/desktop'
export XDG_RUNTIME_DIR='/run/user/1000'
export XDG_SESSION_CLASS='user'
export XDG_SESSION_ID='2'
export XDG_SESSION_TYPE='tty'
export _='/usr/bin/env'""",
    'finger': 'Login     Name       Tty      Idle  Login Time   Office     Office Phone\nubuntu              *pts/1       3  Feb 25 16:39',
    'finger_root': 'Login: root           \t\t\tName: root\nDirectory: /root                    \tShell: /bin/bash\nLast login Wed Feb 25 16:38 (EET) on pts/1\nNo mail.\nNo Plan.',
    'getenforce': 'getenforce: command not found',
    'getent_group': 'root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:syslog,ubuntu\ntty:x:5:\ndisk:x:6:\nlp:x:7:\nmail:x:8:\nnews:x:9:\nuucp:x:10:\nman:x:12:\nproxy:x:13:\nkmem:x:15:\ndialout:x:20:ubuntu\nfax:x:21:\nvoice:x:22:\ncdrom:x:24:ubuntu\nfloppy:x:25:ubuntu\ntape:x:26:\nsudo:x:27:ubuntu\naudio:x:29:ubuntu\ndip:x:30:ubuntu\nwww-data:x:33:\nbackup:x:34:\noperator:x:37:\nlist:x:38:\nirc:x:39:\nsrc:x:40:\ngnats:x:41:\nshadow:x:42:\nutmp:x:43:\nvideo:x:44:ubuntu\nsasl:x:45:\nplugdev:x:46:ubuntu\nstaff:x:50:\ngames:x:60:\nusers:x:100:\nnogroup:x:65534:\nsystemd-journal:x:101:\nsystemd-network:x:102:\nsystemd-resolve:x:103:\ncrontab:x:104:\nmessagebus:x:105:\nsystemd-timesync:x:106:\ninput:x:107:\nsgx:x:108:\nkvm:x:109:\nrender:x:110:\nsyslog:x:111:\nuuidd:x:112:\ntcpdump:x:113:\n_ssh:x:114:\nlandscape:x:115:\nadmin:x:116:\nnetdev:x:117:ubuntu\n_chrony:x:118:\nubuntu:x:1000:',
    'getent_group_adm': 'adm:x:4:syslog,ubuntu',
    'getent_group_sudo': 'sudo:x:27:ubuntu',
    'getent_passwd': 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\nuucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\nproxy:x:13:13:proxy:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nlist:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\nirc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\ngnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nsystemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\nsystemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\nmessagebus:x:102:105::/nonexistent:/usr/sbin/nologin\nsystemd-timesync:x:103:106:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin\nsyslog:x:104:111::/home/syslog:/usr/sbin/nologin\n_apt:x:105:65534::/nonexistent:/usr/sbin/nologin\nuuidd:x:106:112::/run/uuidd:/usr/sbin/nologin\ntcpdump:x:107:113::/nonexistent:/usr/sbin/nologin\nlandscape:x:108:115::/var/lib/landscape:/usr/sbin/nologin\n_chrony:x:109:118:Chrony daemon,,,:/var/lib/chrony:/usr/sbin/nologin\nubuntu:x:1000:1000:,,,:/home/ubuntu:/bin/bash',
    'getent_passwd_root': 'root:x:0:0:root:/root:/bin/bash',
    'getent_passwd_ubuntu': 'ubuntu:x:1000:1000:,,,:/home/ubuntu:/bin/bash',
    'groups': 'ubuntu adm dialout cdrom floppy sudo audio dip video plugdev netdev',
    'groups_root': 'root : root',
    'groups_ubuntu': 'ubuntu : ubuntu adm dialout cdrom floppy sudo audio dip video plugdev netdev',
    'home_ssh_authorized_keys': 'cat: /home/ubuntu/.ssh/authorized_keys: No such file or directory',
    'home_ssh_id_rsa': 'cat: /home/ubuntu/.ssh/id_rsa: No such file or directory',
    'home_ssh_id_rsa_pub': 'cat: /home/ubuntu/.ssh/id_rsa.pub: No such file or directory',
    'home_ssh_known_hosts': 'cat: /home/ubuntu/.ssh/known_hosts: No such file or directory',
    'hostname': 'ip-172-31-37-204',
    'hostname_A': '',
    'hostname_I': '172.31.37.204',
    'hostname_d': 'localdomain',
    'hostname_f': 'ip-172-31-37-204.eu-central-1.compute.internal',
    'hostname_i': '127.0.1.1',
    'hostname_s': 'ip-172-31-37-204',
    'id': 'uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu),4(adm),20(dialout),24(cdrom),25(floppy),27(sudo),29(audio),30(dip),44(video),46(plugdev),117(netdev)',
    'id_G': '1000 4 20 24 25 27 29 30 44 46 117',
    'id_Gn': 'ubuntu adm dialout cdrom floppy sudo audio dip video plugdev netdev',
    'id_Z': 'id: --context (-Z) works only on an SELinux-enabled kernel',
    'id_g': '1000',
    'id_gn': 'ubuntu',
    'id_root': 'uid=0(root) gid=0(root) groups=0(root)',
    'id_u': '1000',
    'id_ubuntu': 'uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu),4(adm),20(dialout),24(cdrom),25(floppy),27(sudo),29(audio),30(dip),44(video),46(plugdev),117(netdev)',
    'id_un': 'ubuntu',
    'ifconfig': """ens5: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001
        inet 172.31.37.204  netmask 255.255.240.0  broadcast 172.31.47.255
        inet6 fe80::45e:23ff:fe8d:81f1  prefixlen 64  scopeid 0x20<link>
        ether 06:5e:23:8d:81:f1  txqueuelen 1000  (Ethernet)
        RX packets 37110  bytes 52133964 (52.1 MB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3718  bytes 748370 (748.3 KB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loop  txqueuelen 1000  (Local Loopback)
        RX packets 342  bytes 40097 (40.0 KB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 342  bytes 40097 (40.0 KB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0""",
    'ifconfig_a': """ens5: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001
        inet 172.31.37.204  netmask 255.255.240.0  broadcast 172.31.47.255
        inet6 fe80::45e:23ff:fe8d:81f1  prefixlen 64  scopeid 0x20<link>
        ether 06:5e:23:8d:81:f1  txqueuelen 1000  (Ethernet)
        RX packets 37110  bytes 52133964 (52.1 MB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3718  bytes 748370 (748.3 KB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loop  txqueuelen 1000  (Local Loopback)
        RX packets 342  bytes 40097 (40.0 KB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 342  bytes 40097 (40.0 KB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0""",
    'ifconfig_eth0': '[STDERR]: eth0: error fetching interface information: Device not found',
    'ifconfig_lo': 'lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n        RX packets 76  bytes 8652 (8.6 KB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets 76  bytes 8652 (8.6 KB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0',
    'ip_4_addr': """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP group default qlen 1000
    altname enp0s5
    inet 172.31.37.204/20 metric 100 brd 172.31.47.255 scope global dynamic ens5
       valid_lft 2211sec preferred_lft 2211sec""",
    'ip_4_route': """default via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.0.2 via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.32.0/20 dev ens5 proto kernel scope link src 172.31.37.204 metric 100 
172.31.32.1 dev ens5 proto dhcp scope link src 172.31.37.204 metric 100""",
    'ip_6_addr': """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN qlen 1000
    inet6 ::1/128 scope host 
       valid_lft forever preferred_lft forever
2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 state UP qlen 1000
    inet6 fe80::45e:23ff:fe8d:81f1/64 scope link 
       valid_lft forever preferred_lft forever""",
    'ip_a': """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host 
       valid_lft forever preferred_lft forever
2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP group default qlen 1000
    link/ether 06:5e:23:8d:81:f1 brd ff:ff:ff:ff:ff:ff
    altname enp0s5
    inet 172.31.37.204/20 metric 100 brd 172.31.47.255 scope global dynamic ens5
       valid_lft 2211sec preferred_lft 2211sec
    inet6 fe80::45e:23ff:fe8d:81f1/64 scope link 
       valid_lft forever preferred_lft forever""",
    'ip_addr': """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host 
       valid_lft forever preferred_lft forever
2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP group default qlen 1000
    link/ether 06:5e:23:8d:81:f1 brd ff:ff:ff:ff:ff:ff
    altname enp0s5
    inet 172.31.37.204/20 metric 100 brd 172.31.47.255 scope global dynamic ens5
       valid_lft 2211sec preferred_lft 2211sec
    inet6 fe80::45e:23ff:fe8d:81f1/64 scope link 
       valid_lft forever preferred_lft forever""",
    'ip_addr_show': """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host 
       valid_lft forever preferred_lft forever
2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP group default qlen 1000
    link/ether 06:5e:23:8d:81:f1 brd ff:ff:ff:ff:ff:ff
    altname enp0s5
    inet 172.31.37.204/20 metric 100 brd 172.31.47.255 scope global dynamic ens5
       valid_lft 2211sec preferred_lft 2211sec
    inet6 fe80::45e:23ff:fe8d:81f1/64 scope link 
       valid_lft forever preferred_lft forever""",
    'ip_addr_show_eth0': '[STDERR]: Device "eth0" does not exist.',
    'ifconfig_ens5': """ens5: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001
        inet 172.31.37.204  netmask 255.255.240.0  broadcast 172.31.47.255
        inet6 fe80::45e:23ff:fe8d:81f1  prefixlen 64  scopeid 0x20<link>
        ether 06:5e:23:8d:81:f1  txqueuelen 1000  (Ethernet)
        RX packets 37110  bytes 52133964 (52.1 MB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3718  bytes 748370 (748.3 KB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0""",
    'ip_addr_show_ens5': """2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP group default qlen 1000
    link/ether 06:5e:23:8d:81:f1 brd ff:ff:ff:ff:ff:ff
    altname enp0s5
    inet 172.31.37.204/20 metric 100 brd 172.31.47.255 scope global dynamic ens5
       valid_lft 2211sec preferred_lft 2211sec
    inet6 fe80::45e:23ff:fe8d:81f1/64 scope link
       valid_lft forever preferred_lft forever""",
    'ip_link_show_ens5': """2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP mode DEFAULT group default qlen 1000
    link/ether 06:5e:23:8d:81:f1 brd ff:ff:ff:ff:ff:ff
    altname enp0s5""",
    'ip_addr_show_lo': '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever',
    'ip_link': """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP mode DEFAULT group default qlen 1000
    link/ether 06:5e:23:8d:81:f1 brd ff:ff:ff:ff:ff:ff
    altname enp0s5""",
    'ip_link_show': """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP mode DEFAULT group default qlen 1000
    link/ether 06:5e:23:8d:81:f1 brd ff:ff:ff:ff:ff:ff
    altname enp0s5""",
    'ip_neigh': '172.31.32.1 dev ens5 lladdr 06:60:68:67:27:c7 REACHABLE',
    'ip_neigh_show': '172.31.32.1 dev ens5 lladdr 06:60:68:67:27:c7 REACHABLE',
    'ip_r': """default via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.0.2 via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.32.0/20 dev ens5 proto kernel scope link src 172.31.37.204 metric 100 
172.31.32.1 dev ens5 proto dhcp scope link src 172.31.37.204 metric 100""",
    'ip_route': """default via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.0.2 via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.32.0/20 dev ens5 proto kernel scope link src 172.31.37.204 metric 100 
172.31.32.1 dev ens5 proto dhcp scope link src 172.31.37.204 metric 100""",
    'ip_route_show': """default via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.0.2 via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.32.0/20 dev ens5 proto kernel scope link src 172.31.37.204 metric 100 
172.31.32.1 dev ens5 proto dhcp scope link src 172.31.37.204 metric 100""",
    'last': 'ubuntu   pts/1                         Wed Feb 25 16:39   still logged in\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:39   still running\nroot     pts/1                         Wed Feb 25 16:38 - crash  (00:00)\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:38   still running\nroot     pts/1                         Wed Feb 25 16:38 - down   (00:00)\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:38 - 16:38  (00:00)\n\nwtmp begins Wed Feb 25 16:38:31 2026',
    'last_n10': 'ubuntu   pts/1                         Wed Feb 25 16:39   still logged in\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:39   still running\nroot     pts/1                         Wed Feb 25 16:38 - crash  (00:00)\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:38   still running\nroot     pts/1                         Wed Feb 25 16:38 - down   (00:00)\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:38 - 16:38  (00:00)\n\nwtmp begins Wed Feb 25 16:38:31 2026',
    'last_n5': 'ubuntu   pts/1                         Wed Feb 25 16:39   still logged in\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:39   still running\nroot     pts/1                         Wed Feb 25 16:38 - crash  (00:00)\nreboot   system boot  6.6.87.2-microso Wed Feb 25 16:38   still running\nroot     pts/1                         Wed Feb 25 16:38 - down   (00:00)\n\nwtmp begins Wed Feb 25 16:38:31 2026',
    'last_root': 'root     pts/1                         Wed Feb 25 16:38 - crash  (00:00)\nroot     pts/1                         Wed Feb 25 16:38 - down   (00:00)\n\nwtmp begins Wed Feb 25 16:38:31 2026',
    'last_ubuntu': 'ubuntu   pts/1                         Wed Feb 25 16:39   still logged in\n\nwtmp begins Wed Feb 25 16:38:31 2026',
    'lastb': 'btmp begins Wed Feb 25 16:38:25 2026',
    'lastlog': 'Username         Port     From             Latest\nroot             pts/1                     Wed Feb 25 16:38:54 +0200 2026\ndaemon                                     **Never logged in**\nbin                                        **Never logged in**\nsys                                        **Never logged in**\nsync                                       **Never logged in**\ngames                                      **Never logged in**\nman                                        **Never logged in**\nlp                                         **Never logged in**\nmail                                       **Never logged in**\nnews                                       **Never logged in**\nuucp                                       **Never logged in**\nproxy                                      **Never logged in**\nwww-data                                   **Never logged in**\nbackup                                     **Never logged in**\nlist                                       **Never logged in**\nirc                                        **Never logged in**\ngnats                                      **Never logged in**\nnobody                                     **Never logged in**\nsystemd-network                            **Never logged in**\nsystemd-resolve                            **Never logged in**\nmessagebus                                 **Never logged in**\nsystemd-timesync                           **Never logged in**\nsyslog                                     **Never logged in**\n_apt                                       **Never logged in**\nuuidd                                      **Never logged in**\ntcpdump                                    **Never logged in**\nlandscape                                  **Never logged in**\nubuntu           pts/1                     Wed Feb 25 16:39:02 +0200 2026',
    'lastlog_never': 'Username         Port     From             Latest\nroot             pts/1                     Wed Feb 25 16:38:54 +0200 2026\nubuntu           pts/1                     Wed Feb 25 16:39:02 +0200 2026',
    'logname': 'logname: no login name',
    'ls_home_ssh': "ls: cannot access '/home/ubuntu/.ssh': No such file or directory",
    'lsb_release_a': 'No LSB modules are available.\nDistributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.5 LTS\nRelease:\t22.04\nCodename:\tjammy',
    'lsb_release_c': 'Codename:\tjammy',
    'lsb_release_cs': 'jammy',
    'lsb_release_d': 'Description:\tUbuntu 22.04.5 LTS',
    'lsb_release_ds': 'Ubuntu 22.04.5 LTS',
    'lsb_release_i': 'Distributor ID:\tUbuntu',
    'lsb_release_is': 'Ubuntu',
    'lsb_release_r': 'Release:\t22.04',
    'lsb_release_rs': '22.04',
    'lscpu': """Architecture:                            x86_64
CPU op-mode(s):                          32-bit, 64-bit
Address sizes:                           46 bits physical, 48 bits virtual
Byte Order:                              Little Endian
CPU(s):                                  2
On-line CPU(s) list:                     0,1
Vendor ID:                               GenuineIntel
Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
CPU family:                              6
Model:                                   85
Thread(s) per core:                      2
Core(s) per socket:                      1
Socket(s):                               1
Stepping:                                7
BogoMIPS:                                4999.99
Flags:                                   fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke
Hypervisor vendor:                       KVM
Virtualization type:                     full
L1d cache:                               32 KiB (1 instance)
L1i cache:                               32 KiB (1 instance)
L2 cache:                                1 MiB (1 instance)
L3 cache:                                35.8 MiB (1 instance)
NUMA node(s):                            1
NUMA node0 CPU(s):                       0,1
Vulnerability Gather data sampling:      Unknown: Dependent on hypervisor status
Vulnerability Indirect target selection: Vulnerable
Vulnerability Itlb multihit:             KVM: Mitigation: VMX unsupported
Vulnerability L1tf:                      Mitigation; PTE Inversion
Vulnerability Mds:                       Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown
Vulnerability Meltdown:                  Mitigation; PTI
Vulnerability Mmio stale data:           Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown
Vulnerability Reg file data sampling:    Not affected
Vulnerability Retbleed:                  Vulnerable
Vulnerability Spec rstack overflow:      Not affected
Vulnerability Spec store bypass:         Vulnerable
Vulnerability Spectre v1:                Mitigation; usercopy/swapgs barriers and __user pointer sanitization
Vulnerability Spectre v2:                Mitigation; Retpolines; STIBP disabled; RSB filling; PBRSB-eIBRS Not affected; BHI Retpoline
Vulnerability Srbds:                     Not affected
Vulnerability Tsa:                       Not affected
Vulnerability Tsx async abort:           Not affected
Vulnerability Vmscape:                   Not affected""",
    'lscpu_architecture': 'Architecture:                            x86_64',
    'lscpu_cpus': 'CPU(s):                                  2\nNUMA node0 CPU(s):                       0,1',
    'lscpu_model': 'Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz',
    'lscpu_sockets': 'Socket(s):                            1',
    'lscpu_threads': 'Thread(s) per core:                      2',
    'lscpu_vendor': 'Vendor ID:                               GenuineIntel',
    'lspci': """00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma]
00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]
00:01.3 Non-VGA unclassified device: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 08)
00:03.0 VGA compatible controller: Amazon.com, Inc. Device 1111
00:04.0 Non-Volatile memory controller: Amazon.com, Inc. NVMe EBS Controller
00:05.0 Ethernet controller: Amazon.com, Inc. Elastic Network Adapter (ENA)""",
    'lspci_ethernet': '00:05.0 Ethernet controller: Amazon.com, Inc. Elastic Network Adapter (ENA)',
    'lspci_virtual': '',
    'nproc': '2',
    'nproc_all': '2',
    'printenv': """LESSOPEN=| /usr/bin/lesspipe %s
USER=__USERNAME__
SSH_CLIENT=__ATTACKER_IP__ __ATTACKER_PORT__ 22
XDG_SESSION_TYPE=tty
SHLVL=1
MOTD_SHOWN=pam
HOME=/home/ubuntu
SSH_TTY=/dev/pts/0
DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
LOGNAME=__USERNAME__
_=/usr/bin/env
XDG_SESSION_CLASS=user
TERM=xterm-256color
XDG_SESSION_ID=2
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin
XDG_RUNTIME_DIR=/run/user/1000
LANG=C.UTF-8
LS_COLORS=rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:mi=00:su=37;41:sg=30;43:ca=30;41:tw=30;42:ow=34;42:st=37;44:ex=01;32:*.tar=01;31:*.tgz=01;31:*.arc=01;31:*.arj=01;31:*.taz=01;31:*.lha=01;31:*.lz4=01;31:*.lzh=01;31:*.lzma=01;31:*.tlz=01;31:*.txz=01;31:*.tzo=01;31:*.t7z=01;31:*.zip=01;31:*.z=01;31:*.dz=01;31:*.gz=01;31:*.lrz=01;31:*.lz=01;31:*.lzo=01;31:*.xz=01;31:*.zst=01;31:*.tzst=01;31:*.bz2=01;31:*.bz=01;31:*.tbz=01;31:*.tbz2=01;31:*.tz=01;31:*.deb=01;31:*.rpm=01;31:*.jar=01;31:*.war=01;31:*.ear=01;31:*.sar=01;31:*.rar=01;31:*.alz=01;31:*.ace=01;31:*.zoo=01;31:*.cpio=01;31:*.7z=01;31:*.rz=01;31:*.cab=01;31:*.wim=01;31:*.swm=01;31:*.dwm=01;31:*.esd=01;31:*.jpg=01;35:*.jpeg=01;35:*.mjpg=01;35:*.mjpeg=01;35:*.gif=01;35:*.bmp=01;35:*.pbm=01;35:*.pgm=01;35:*.ppm=01;35:*.tga=01;35:*.xbm=01;35:*.xpm=01;35:*.tif=01;35:*.tiff=01;35:*.png=01;35:*.svg=01;35:*.svgz=01;35:*.mng=01;35:*.pcx=01;35:*.mov=01;35:*.mpg=01;35:*.mpeg=01;35:*.m2v=01;35:*.mkv=01;35:*.webm=01;35:*.webp=01;35:*.ogm=01;35:*.mp4=01;35:*.m4v=01;35:*.mp4v=01;35:*.vob=01;35:*.qt=01;35:*.nuv=01;35:*.wmv=01;35:*.asf=01;35:*.rm=01;35:*.rmvb=01;35:*.flc=01;35:*.avi=01;35:*.fli=01;35:*.flv=01;35:*.gl=01;35:*.dl=01;35:*.xcf=01;35:*.xwd=01;35:*.yuv=01;35:*.cgm=01;35:*.emf=01;35:*.ogv=01;35:*.ogx=01;35:*.aac=00;36:*.au=00;36:*.flac=00;36:*.m4a=00;36:*.mid=00;36:*.midi=00;36:*.mka=00;36:*.mp3=00;36:*.mpc=00;36:*.ogg=00;36:*.ra=00;36:*.wav=00;36:*.oga=00;36:*.opus=00;36:*.spx=00;36:*.xspf=00;36:
SHELL=/bin/bash
LESSCLOSE=/usr/bin/lesspipe %s %s
PWD=/home/ubuntu
SSH_CONNECTION=__ATTACKER_IP__ __ATTACKER_PORT__ 172.31.37.204 22
XDG_DATA_DIRS=/usr/local/share:/usr/share:/var/lib/snapd/desktop""",
    'printenv_HOME': '/home/ubuntu',
    'printenv_LANG': 'C.UTF-8',
    'printenv_LOGNAME': 'ubuntu',
    'printenv_PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin',
    'printenv_SHELL': '/bin/bash',
    'printenv_TERM': 'xterm-256color',
    'printenv_USER': 'ubuntu',
    'proc_1_cmdline': '/sbin/init',
    'proc_1_comm': 'systemd',
    'proc_modules': 'intel_rapl_msr 16384 0 - Live 0x0000000000000000\nintel_rapl_common 32768 1 intel_rapl_msr, Live 0x0000000000000000\nkvm_intel 356352 0 - Live 0x0000000000000000\nkvm 970752 1 kvm_intel, Live 0x0000000000000000\nirqbypass 12288 1 kvm, Live 0x0000000000000000\ncrc32c_intel 16384 2 - Live 0x0000000000000000\nac 16384 0 - Live 0x0000000000000000\nbattery 20480 0 - Live 0x0000000000000000\nsch_fq_codel 16384 1 - Live 0x0000000000000000\nconfigfs 53248 0 - Live 0x0000000000000000\nautofs4 45056 0 - Live 0x0000000000000000\nbr_netfilter 28672 0 - Live 0x0000000000000000\nbridge 282624 1 br_netfilter, Live 0x0000000000000000\nstp 12288 1 bridge, Live 0x0000000000000000\nllc 12288 2 bridge,stp, Live 0x0000000000000000\nip_tables 28672 0 - Live 0x0000000000000000\ntun 53248 0 - Live 0x0000000000000000',
    'proc_net_arp': """IP address       HW type     Flags       HW address            Mask     Device
172.31.32.1      0x1         0x2         06:60:68:67:27:c7     *        ens5""",
    'proc_net_dev': """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   45277     386    0    0    0     0          0         0    45277     386    0    0    0     0       0          0
  ens5: 52136182   37126    0    0    0     0          0         0  2240234   39219    0    0    0     0       0          0""",
    'proc_net_if_inet6': """00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000045e23fffe8d81f1 02 40 20 80     ens5""",
    'proc_net_route': """Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT                                                       
ens5	00000000	01201FAC	0003	0	0	100	00000000	0	0	0                                                                             
ens5	02001FAC	01201FAC	0007	0	0	100	FFFFFFFF	0	0	0                                                                             
ens5	00201FAC	00000000	0001	0	0	100	00F0FFFF	0	0	0                                                                             
ens5	01201FAC	00000000	0005	0	0	100	FFFFFFFF	0	0	0""",
    'proc_self_cgroup': '0::/',
    'proc_self_exe': (
        "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        "\x02\x00\x3e\x00\x01\x00\x00\x00\x20\x4f\x41\x00\x00\x00\x00\x00"
        "\x40\x00\x00\x00\x00\x00\x00\x00\xd0\x28\x16\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x40\x00\x38\x00\x0d\x00\x40\x00\x1c\x00\x1b\x00"
    ),
    'proc_self_mountinfo': """25 1 259:1 / / rw,relatime shared:1 - ext4 /dev/root rw,discard,errors=remount-ro
26 25 0:5 / /dev rw,nosuid,noexec,relatime shared:2 - devtmpfs devtmpfs rw,size=968068k,nr_inodes=242017,mode=755,inode64
27 25 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw
28 25 0:24 / /sys rw,nosuid,nodev,noexec,relatime shared:6 - sysfs sysfs rw
29 28 0:6 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime shared:7 - securityfs securityfs rw
30 26 0:25 / /dev/shm rw,nosuid,nodev shared:3 - tmpfs tmpfs rw,inode64
31 26 0:26 / /dev/pts rw,nosuid,noexec,relatime shared:4 - devpts devpts rw,gid=5,mode=620,ptmxmode=000
32 25 0:27 / /run rw,nosuid,nodev shared:12 - tmpfs tmpfs rw,size=391276k,nr_inodes=819200,mode=755,inode64
33 32 0:28 / /run/lock rw,nosuid,nodev,noexec,relatime shared:13 - tmpfs tmpfs rw,size=5120k,inode64
34 28 0:29 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
35 28 0:30 / /sys/fs/pstore rw,nosuid,nodev,noexec,relatime shared:9 - pstore pstore rw
36 28 0:31 / /sys/firmware/efi/efivars rw,nosuid,nodev,noexec,relatime shared:10 - efivarfs efivarfs rw
37 28 0:32 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:11 - bpf bpf rw,mode=700
39 27 0:33 / /proc/sys/fs/binfmt_misc rw,relatime shared:14 - autofs systemd-1 rw,fd=29,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=1324
40 28 0:7 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime shared:15 - debugfs debugfs rw
41 26 0:34 / /dev/hugepages rw,relatime shared:16 - hugetlbfs hugetlbfs rw,pagesize=2M
42 26 0:20 / /dev/mqueue rw,nosuid,nodev,noexec,relatime shared:17 - mqueue mqueue rw
43 28 0:12 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime shared:18 - tracefs tracefs rw
44 28 0:35 / /sys/fs/fuse/connections rw,nosuid,nodev,noexec,relatime shared:19 - fusectl fusectl rw
45 28 0:21 / /sys/kernel/config rw,nosuid,nodev,noexec,relatime shared:20 - configfs configfs rw
69 32 0:36 / /run/credentials/systemd-sysusers.service ro,nosuid,nodev,noexec,relatime shared:21 - ramfs ramfs rw,mode=700
95 25 7:3 / /snap/lxd/36918 ro,nodev,relatime shared:45 - squashfs /dev/loop3 ro,errors=continue,threads=single
98 25 7:0 / /snap/amazon-ssm-agent/12322 ro,nodev,relatime shared:48 - squashfs /dev/loop0 ro,errors=continue,threads=single
101 25 7:2 / /snap/core20/2686 ro,nodev,relatime shared:50 - squashfs /dev/loop2 ro,errors=continue,threads=single
104 25 7:1 / /snap/core22/2292 ro,nodev,relatime shared:52 - squashfs /dev/loop1 ro,errors=continue,threads=single
107 25 7:4 / /snap/snapd/25935 ro,nodev,relatime shared:54 - squashfs /dev/loop4 ro,errors=continue,threads=single
110 25 259:3 / /boot/efi rw,relatime shared:56 - vfat /dev/nvme0n1p15 rw,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro
113 39 0:37 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:58 - binfmt_misc binfmt_misc rw
526 32 0:27 /snapd/ns /run/snapd/ns rw,nosuid,nodev - tmpfs tmpfs rw,size=391276k,nr_inodes=819200,mode=755,inode64
547 526 0:4 mnt:[4026532267] /run/snapd/ns/lxd.mnt rw - nsfs nsfs rw
450 32 0:43 / /run/user/1000 rw,nosuid,nodev,relatime shared:157 - tmpfs tmpfs rw,size=195636k,nr_inodes=48909,mode=700,uid=1000,gid=1000,inode64""",
    'proc_self_status': """Name:	cat
Umask:	0002
State:	R (running)
Tgid:	3790
Ngid:	0
Pid:	3790
PPid:	3789
TracerPid:	0
Uid:	1000	1000	1000	1000
Gid:	1000	1000	1000	1000
FDSize:	64
Groups:	4 20 24 25 27 29 30 44 46 119 120 1000 
NStgid:	3790
NSpid:	3790
NSpgid:	3418
NSsid:	1325
Kthread:	0
VmPeak:	    6332 kB
VmSize:	    6332 kB
VmLck:	       0 kB
VmPin:	       0 kB
VmHWM:	    2096 kB
VmRSS:	    2096 kB
RssAnon:	     120 kB
RssFile:	    1976 kB
RssShmem:	       0 kB
VmData:	     360 kB
VmStk:	     132 kB
VmExe:	      16 kB
VmLib:	    1796 kB
VmPTE:	      52 kB
VmSwap:	       0 kB
HugetlbPages:	       0 kB
CoreDumping:	0
THP_enabled:	1
untag_mask:	0xffffffffffffffff
Threads:	1
SigQ:	0/7563
SigPnd:	0000000000000000
ShdPnd:	0000000000000000
SigBlk:	0000000000000000
SigIgn:	0000000000000000
SigCgt:	0000000000000000
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
NoNewPrivs:	0
Seccomp:	0
Seccomp_filters:	0
Speculation_Store_Bypass:	vulnerable
SpeculationIndirectBranch:	always enabled
Cpus_allowed:	3
Cpus_allowed_list:	0-1
Mems_allowed:	00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000001
Mems_allowed_list:	0
voluntary_ctxt_switches:	0
nonvoluntary_ctxt_switches:	0
x86_Thread_features:	
x86_Thread_features_locked:""",
    'proc_sys_kernel_domainname': 'localdomain',
    'proc_sys_kernel_hostname': 'ip-172-31-37-204',
    'proc_sys_kernel_osrelease': '6.8.0-1046-aws',
    'proc_sys_kernel_ostype': 'Linux',
    'proc_sys_kernel_version': '#49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026',
    'proc_sys_lsm': 'Permission denied',
    'proc_1_cgroup': '0::/init.scope',                                   # cgroup v2 host  [derived]
    'proc_self_cgroup': '0::/user.slice/user-1000.slice/session-2.scope',  # XDG_SESSION_ID=2  [derived]
    'proc_version': 'Linux version 6.8.0-1046-aws (buildd@lcy02-amd64-034) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04.2) 12.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026',
    'sestatus': 'sestatus: command not found',
    'sudo_V': 'Sudo version 1.9.9\nSudoers policy plugin version 1.9.9\nSudoers file grammar version 48\nSudoers I/O plugin version 1.9.9\nSudoers audit plugin version 1.9.9',
    'sudo_h': (
        "sudo - execute a command as another user\n\n"
        "usage: sudo -h | -K | -k | -s | -V\n"
        "usage: sudo -v [-AknS] [-g group] [-h host] [-p prompt] [-u user]\n"
        "usage: sudo -l [-AknS] [-g group] [-h host] [-p prompt] [-u user]\n"
        "        [command [arg ...]]\n"
        "usage: sudo [-AbEHknPS] [-r role] [-t type] [-C num] [-D directory]\n"
        "        [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
        "        [-u user] [VAR=value] [-i | -s] [command [arg ...]]\n"
        "usage: sudoedit [-AknS] [-r role] [-t type] [-C num] [-D directory]\n"
        "        [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
        "        [-u user] file ..."
    ),
    'sudo_k': "",
    'sudo_K': "",
    'sudo_l': "Matching Defaults entries for __USERNAME__ on ip-172-31-37-204:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\nUser __USERNAME__ may run the following commands on ip-172-31-37-204:\n    (ALL : ALL) ALL",
    'sudo_ln': "sudo: a password is required",
    'sudo_version': 'Sudo version 1.9.9\nSudoers policy plugin version 1.9.9\nSudoers file grammar version 48\nSudoers I/O plugin version 1.9.9\nSudoers audit plugin version 1.9.9',
    'uname': 'Linux',
    'uname_a': 'Linux ip-172-31-37-204 6.8.0-1046-aws #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux',
    'uname_all': 'Linux ip-172-31-37-204 6.8.0-1046-aws #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux',
    'uname_i': 'x86_64',
    'uname_m': 'x86_64',
    'uname_mr': '6.8.0-1046-aws x86_64',
    'uname_n': 'ip-172-31-37-204',
    'uname_o': 'GNU/Linux',
    'uname_p': 'x86_64',
    'uname_r': '6.8.0-1046-aws',
    'uname_s': 'Linux',
    'uname_smr': 'Linux 6.8.0-1046-aws x86_64',
    'uname_sr': 'Linux 6.8.0-1046-aws',
    'uname_v': '#49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026',
    'uptime': ' 16:42:11 up 4 min,  1 user,  load average: 0.11, 0.10, 0.04',
    'uptime_p': 'up 4 minutes',
    'uptime_s': '2026-02-25 16:38:11',
    'usr_bin_uname_a': 'Linux ip-172-31-37-204 6.8.0-1046-aws #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux',
    'w': ' 16:42:11 up 4 min,  1 user,  load average: 0.11, 0.10, 0.04\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\nubuntu   pts/1    -                16:39    3:09   0.01s  0.00s -bash',
    'w_h': 'ubuntu   pts/1    -                16:39    3:09   0.01s  0.00s -bash',
    'w_s': ' 16:42:11 up 4 min,  1 user,  load average: 0.11, 0.10, 0.04\nUSER     TTY      FROM              IDLE WHAT\nubuntu   pts/1    -                 3:09  -bash',
    'who': 'ubuntu   pts/1        2026-02-25 16:39',
    'who_am_i': '',
    'who_b': '         system boot  2026-02-25 16:39',
    'whoami': 'ubuntu',
}


# ── Persona overrides: replace values loaded from persona_all_fixed.txt that
#    contain real host hardware or WSL network artefacts ──

# FIX 1: lscpu — persona file captured real host (i7-12700H, Microsoft hypervisor)
PERSONA_DATA["lscpu"] = (
    """Architecture:                            x86_64
CPU op-mode(s):                          32-bit, 64-bit
Address sizes:                           46 bits physical, 48 bits virtual
Byte Order:                              Little Endian
CPU(s):                                  2
On-line CPU(s) list:                     0,1
Vendor ID:                               GenuineIntel
Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
CPU family:                              6
Model:                                   85
Thread(s) per core:                      2
Core(s) per socket:                      1
Socket(s):                               1
Stepping:                                7
BogoMIPS:                                4999.99
Flags:                                   fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke
Hypervisor vendor:                       KVM
Virtualization type:                     full
L1d cache:                               32 KiB (1 instance)
L1i cache:                               32 KiB (1 instance)
L2 cache:                                1 MiB (1 instance)
L3 cache:                                35.8 MiB (1 instance)
NUMA node(s):                            1
NUMA node0 CPU(s):                       0,1
Vulnerability Gather data sampling:      Unknown: Dependent on hypervisor status
Vulnerability Indirect target selection: Vulnerable
Vulnerability Itlb multihit:             KVM: Mitigation: VMX unsupported
Vulnerability L1tf:                      Mitigation; PTE Inversion
Vulnerability Mds:                       Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown
Vulnerability Meltdown:                  Mitigation; PTI
Vulnerability Mmio stale data:           Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown
Vulnerability Reg file data sampling:    Not affected
Vulnerability Retbleed:                  Vulnerable
Vulnerability Spec rstack overflow:      Not affected
Vulnerability Spec store bypass:         Vulnerable
Vulnerability Spectre v1:                Mitigation; usercopy/swapgs barriers and __user pointer sanitization
Vulnerability Spectre v2:                Mitigation; Retpolines; STIBP disabled; RSB filling; PBRSB-eIBRS Not affected; BHI Retpoline
Vulnerability Srbds:                     Not affected
Vulnerability Tsa:                       Not affected
Vulnerability Tsx async abort:           Not affected
Vulnerability Vmscape:                   Not affected"""
)

# FIX 3: ip route/ip r — persona file captured WSL gateway (192.168.160.1)
_CORRECT_IP_ROUTE = (
    "default via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 \n"
    "172.31.0.2 via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 \n"
    "172.31.32.0/20 dev ens5 proto kernel scope link src 172.31.37.204 metric 100 \n"
    "172.31.32.1 dev ens5 proto dhcp scope link src 172.31.37.204 metric 100"
)
PERSONA_DATA["ip_route"] = _CORRECT_IP_ROUTE
PERSONA_DATA["ip_r"] = _CORRECT_IP_ROUTE
PERSONA_DATA["ip_route_show"] = _CORRECT_IP_ROUTE
PERSONA_DATA["ip_4_route"] = _CORRECT_IP_ROUTE

# FIX 2: /proc/cpuinfo — hardcoded Xeon Platinum 8259CL, 2 vCPUs (matches lscpu, dmidecode, lshw)
PERSONA_DATA["proc_cpuinfo"] = (
    """processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 85
model name	: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
stepping	: 7
microcode	: 0x5003901
cpu MHz		: 2499.996
cache size	: 36608 KB
physical id	: 0
siblings	: 2
core id		: 0
cpu cores	: 1
apicid		: 0
initial apicid	: 0
fpu		: yes
fpu_exception	: yes
cpuid level	: 13
wp		: yes
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke
bugs		: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs itlb_multihit mmio_stale_data retbleed gds bhi its
bogomips	: 4999.99
clflush size	: 64
cache_alignment	: 64
address sizes	: 46 bits physical, 48 bits virtual
power management:

processor	: 1
vendor_id	: GenuineIntel
cpu family	: 6
model		: 85
model name	: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
stepping	: 7
microcode	: 0x5003901
cpu MHz		: 2499.996
cache size	: 36608 KB
physical id	: 0
siblings	: 2
core id		: 0
cpu cores	: 1
apicid		: 1
initial apicid	: 1
fpu		: yes
fpu_exception	: yes
cpuid level	: 13
wp		: yes
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke
bugs		: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs itlb_multihit mmio_stale_data retbleed gds bhi its
bogomips	: 4999.99
clflush size	: 64
cache_alignment	: 64
address sizes	: 46 bits physical, 48 bits virtual
power management:"""
)

# FIX 2: /proc/meminfo — hardcode for ~1.9GB (matches free -h / free -m / free)
PERSONA_DATA["proc_swaps"] = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority"  # no swap
PERSONA_DATA["proc_meminfo"] = (
    """MemTotal:        1956368 kB
MemFree:          914024 kB
MemAvailable:    1562832 kB
Buffers:           34152 kB
Cached:           748864 kB
SwapCached:            0 kB
Active:           266036 kB
Inactive:         581940 kB
Active(anon):      89672 kB
Inactive(anon):        0 kB
Active(file):     176364 kB
Inactive(file):   581940 kB
Unevictable:       42388 kB
Mlocked:           27616 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Zswap:                 0 kB
Zswapped:              0 kB
Dirty:               444 kB
Writeback:             0 kB
AnonPages:        107396 kB
Mapped:            88668 kB
Shmem:              2752 kB
KReclaimable:      44028 kB
Slab:              95676 kB
SReclaimable:      44028 kB
SUnreclaim:        51648 kB
KernelStack:        2264 kB
PageTables:         3232 kB
SecPageTables:         0 kB
NFS_Unstable:          0 kB
Bounce:                0 kB
WritebackTmp:          0 kB
CommitLimit:      978184 kB
Committed_AS:     504588 kB
VmallocTotal:   34359738367 kB
VmallocUsed:       12984 kB
VmallocChunk:          0 kB
Percpu:             1064 kB
HardwareCorrupted:     0 kB
AnonHugePages:         0 kB
ShmemHugePages:        0 kB
ShmemPmdMapped:        0 kB
FileHugePages:         0 kB
FilePmdMapped:         0 kB
Unaccepted:            0 kB
HugePages_Total:       0
HugePages_Free:        0
HugePages_Rsvd:        0
HugePages_Surp:        0
Hugepagesize:       2048 kB
Hugetlb:               0 kB
DirectMap4k:       72112 kB
DirectMap2M:     1966080 kB
DirectMap1G:           0 kB"""
)

# FIX 2: /proc/net/route — persona file has WSL gateway, override with AWS 172.31.0.0/20
PERSONA_DATA["proc_net_route"] = (
    """Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT                                                       
ens5	00000000	01201FAC	0003	0	0	100	00000000	0	0	0                                                                             
ens5	02001FAC	01201FAC	0007	0	0	100	FFFFFFFF	0	0	0                                                                             
ens5	00201FAC	00000000	0001	0	0	100	00F0FFFF	0	0	0                                                                             
ens5	01201FAC	00000000	0005	0	0	100	FFFFFFFF	0	0	0"""
)

# FIX 4: lsblk — hardcode for AWS EC2 NVMe root disk (no VirtualBox/VMware references)
PERSONA_DATA["lsblk"] = (
    """NAME         MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS
loop0          7:0    0 27.8M  1 loop /snap/amazon-ssm-agent/12322
loop1          7:1    0   74M  1 loop /snap/core22/2292
loop2          7:2    0 63.8M  1 loop /snap/core20/2686
loop3          7:3    0 91.4M  1 loop /snap/lxd/36918
loop4          7:4    0 48.1M  1 loop /snap/snapd/25935
nvme0n1      259:0    0   20G  0 disk 
├─nvme0n1p1  259:1    0 19.9G  0 part /
├─nvme0n1p14 259:2    0    4M  0 part 
└─nvme0n1p15 259:3    0  106M  0 part /boot/efi"""
)
PERSONA_DATA["lsblk_d"] = (
    """NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS
loop0     7:0    0 27.8M  1 loop /snap/amazon-ssm-agent/12322
loop1     7:1    0   74M  1 loop /snap/core22/2292
loop2     7:2    0 63.8M  1 loop /snap/core20/2686
loop3     7:3    0 91.4M  1 loop /snap/lxd/36918
loop4     7:4    0 48.1M  1 loop /snap/snapd/25935
nvme0n1 259:0    0   20G  0 disk"""
)
PERSONA_DATA["lsblk_f"] = (
    """NAME         FSTYPE   FSVER LABEL           UUID                                 FSAVAIL FSUSE% MOUNTPOINTS
loop0        squashfs 4.0                                                              0   100% /snap/amazon-ssm-agent/12322
loop1        squashfs 4.0                                                              0   100% /snap/core22/2292
loop2        squashfs 4.0                                                              0   100% /snap/core20/2686
loop3        squashfs 4.0                                                              0   100% /snap/lxd/36918
loop4        squashfs 4.0                                                              0   100% /snap/snapd/25935
nvme0n1                                                                                         
├─nvme0n1p1  ext4     1.0   cloudimg-rootfs 2c2574b7-de75-4c93-ba58-7a715ae01e23   17.2G    10% /
├─nvme0n1p14                                                                                    
└─nvme0n1p15 vfat     FAT32 UEFI            70E4-9D9E                              98.3M     6% /boot/efi"""
)

# FIX 5: lsmod — EC2-appropriate module list (no vbox/vmw/hv_vmbus modules)
PERSONA_DATA["lsmod"] = (
    """Module                  Size  Used by
nfnetlink              20480  0
udp_diag               12288  0
raw_diag               12288  0
unix_diag              12288  0
af_packet_diag         12288  0
netlink_diag           12288  0
tcp_diag               12288  0
inet_diag              32768  3 tcp_diag,raw_diag,udp_diag
tls                   155648  0
binfmt_misc            24576  1
nls_iso8859_1          12288  1
ppdev                  24576  0
crct10dif_pclmul       12288  1
crc32_pclmul           12288  0
polyval_clmulni        12288  0
polyval_generic        12288  1 polyval_clmulni
ghash_clmulni_intel    16384  0
sha256_ssse3           32768  0
sha1_ssse3             32768  0
aesni_intel           356352  0
crypto_simd            16384  1 aesni_intel
cryptd                 24576  2 crypto_simd,ghash_clmulni_intel
parport_pc             53248  0
input_leds             12288  0
psmouse               217088  0
parport                73728  2 parport_pc,ppdev
ena                   151552  0
serio_raw              20480  0
dm_multipath           45056  0
scsi_dh_rdac           16384  0
scsi_dh_emc            12288  0
scsi_dh_alua           24576  0
sch_fq_codel           24576  3
nf_conntrack          196608  0
nf_defrag_ipv6         24576  1 nf_conntrack
nf_defrag_ipv4         12288  1 nf_conntrack
libcrc32c              12288  1 nf_conntrack
efi_pstore             12288  0
ip_tables              32768  0
x_tables               65536  1 ip_tables
autofs4                57344  2"""
)

# FIX 6: lsusb — minimal EC2 output (no VirtualBox USB controller)
PERSONA_DATA["lsusb"] = (
    "Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\n"
    "Bus 002 Device 001: ID 1d6b:0001 Linux Foundation 1.1 root hub"
)
PERSONA_DATA["lsusb_v"] = ""

# FIX 7: lshw — hardcode for AWS EC2 t3.small KVM instance
PERSONA_DATA["lshw"] = (
    "ip-172-31-37-204\n"
    "    description: Computer\n"
    "    product: t3.small\n"
    "    vendor: Amazon EC2\n"
    "    version: Not Specified\n"
    "    serial: ec2312cc-637f-b468-ff56-c2b5082d3eb2\n"
    "    width: 64 bits\n"
    "    capabilities: smbios-2.7 dmi-2.7 smp vsyscall32\n"
    "    configuration: boot=normal uuid=ec2312cc-637f-b468-ff56-c2b5082d3eb2\n"
    "  *-core\n"
    "       description: Motherboard\n"
    "       product: Not Specified\n"
    "       vendor: Amazon EC2\n"
    "       physical id: 0\n"
    "     *-firmware\n"
    "          description: BIOS\n"
    "          vendor: Amazon EC2\n"
    "          physical id: 0\n"
    "          version: 1.0\n"
    "          date: 10/16/2017\n"
    "          size: 64KiB\n"
    "     *-cpu\n"
    "          description: CPU\n"
    "          product: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n"
    "          vendor: Intel Corp.\n"
    "          physical id: 4\n"
    "          bus info: cpu@0\n"
    "          slot: CPU 0\n"
    "          size: 2500MHz\n"
    "          capacity: 3500MHz\n"
    "          width: 64 bits\n"
    "          capabilities: fpu fpu_exception wp vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx rdtscp x86-64 constant_tsc rep_good nopl cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm\n"
    "     *-memory\n"
    "          description: System Memory\n"
    "          physical id: 8\n"
    "          size: 2GiB\n"
    "     *-bank:0\n"
    "          description: DIMM DDR4 Static column Pseudo-static Synchronous Window DRAM 2933 MHz (0.3 ns)\n"
    "          physical id: 0\n"
    "          size: 2GiB\n"
    "     *-pci\n"
    "          description: Host bridge\n"
    "          product: 440FX - 82441FX PMC [Natoma]\n"
    "          vendor: Intel Corporation\n"
    "          physical id: 100\n"
    "          bus info: pci@0000:00:00.0\n"
    "          version: 02\n"
    "          width: 32 bits\n"
    "          clock: 33MHz\n"
    "        *-network\n"
    "             description: Ethernet interface\n"
    "             product: Elastic Network Adapter (ENA)\n"
    "             vendor: Amazon.com, Inc.\n"
    "             physical id: 5\n"
    "             bus info: pci@0000:00:05.0\n"
    "             logical name: ens5\n"
    "             version: 00\n"
    "             serial: 06:5e:23:8d:81:f1\n"
    "             width: 32 bits\n"
    "             clock: 33MHz\n"
    "             capabilities: bus_master cap_list\n"
    "             configuration: broadcast=yes driver=ena ip=172.31.37.204 link=yes\n"
    "        *-storage\n"
    "             description: Non-Volatile memory controller\n"
    "             product: Amazon Elastic Block Store\n"
    "             vendor: Amazon.com, Inc.\n"
    "             physical id: 4\n"
    "             bus info: pci@0000:00:04.0\n"
    "             version: 00\n"
    "             width: 64 bits\n"
    "             clock: 33MHz\n"
    "             capabilities: storage pm pciexpress msix msi bus_master cap_list\n"
    "             configuration: driver=nvme latency=0\n"
    "  *-nvme0\n"
    "       description: NVMe disk\n"
    "       product: Amazon Elastic Block Store\n"
    "       physical id: 0\n"
    "       logical name: /dev/nvme0\n"
    "     *-nvme0n1\n"
    "          description: NVMe disk\n"
    "          physical id: 0\n"
    "          logical name: /dev/nvme0n1\n"
    "          size: 21GB\n"
    "        *-nvme0n1p1\n"
    "             description: EXT4 volume\n"
    "             physical id: 1\n"
    "             logical name: /dev/nvme0n1p1\n"
    "             logical name: /\n"
    "             version: 1.0\n"
    "             size: 19GiB\n"
    "             capabilities: journaled extended_attributes large_files huge_files dir_nlink recover extents ext4 ext2 initialized\n"
    "             configuration: ansiversion=5 lastmountpoint=/ mount.fstype=ext4 mount.options=rw,relatime,discard state=mounted"
)
PERSONA_DATA["lshw_short"] = (
    "H/W path      Device           Class          Description\n"
    "=========================================================\n"
    "                               system         t3.small\n"
    "/0                             bus            Motherboard\n"
    "/0/0                           memory         64KiB BIOS\n"
    "/0/4                           processor      Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n"
    "/0/4/5                         memory         1536KiB L1 cache\n"
    "/0/4/6                         memory         24MiB L2 cache\n"
    "/0/4/7                         memory         35MiB L3 cache\n"
    "/0/8                           memory         2GiB System Memory\n"
    "/0/8/0                         memory         2GiB DIMM DDR4 Static column Pseudo-static Synchronous Window DRAM 2933 MHz (0.3 ns)\n"
    "/0/100                         bridge         440FX - 82441FX PMC [Natoma]\n"
    "/0/100/1                       bridge         82371SB PIIX3 ISA [Natoma/Triton II]\n"
    "/0/100/1/0                     system         PnP device PNP0b00\n"
    "/0/100/1/1                     input          PnP device PNP0303\n"
    "/0/100/1/2                     input          PnP device PNP0f13\n"
    "/0/100/1/3                     printer        PnP device PNP0400\n"
    "/0/100/1/4                     communication  PnP device PNP0501\n"
    "/0/100/1.3                     generic        82371AB/EB/MB PIIX4 ACPI\n"
    "/0/100/3      /dev/fb0         display        Amazon.com, Inc.\n"
    "/0/100/4      /dev/nvme0       storage        Amazon Elastic Block Store\n"
    "/0/100/4/0    hwmon0           disk           NVMe disk\n"
    "/0/100/4/2    /dev/ng0n1       disk           NVMe disk\n"
    "/0/100/4/1    /dev/nvme0n1     disk           21GB NVMe disk\n"
    "/0/100/4/1/1  /dev/nvme0n1p1   volume         19GiB EXT4 volume\n"
    "/0/100/4/1/e  /dev/nvme0n1p14  volume         4095KiB BIOS Boot partition\n"
    "/0/100/4/1/f  /dev/nvme0n1p15  volume         105MiB Windows FAT volume\n"
    "/0/100/5      ens5             network        Elastic Network Adapter (ENA)\n"
    "/1            input0           input          Power Button\n"
    "/2            input1           input          Sleep Button\n"
    "/3            input2           input          AT Translated Set 2 keyboard\n"
    "/4            input4           input          ImPS/2 Generic Wheel Mouse"
)

# Fake boot time: server has been up 15-45 days
_UPTIME_DAYS = random.randint(15, 45)
FAKE_BOOT_TIME = datetime.now(timezone.utc) - timedelta(days=_UPTIME_DAYS, hours=random.randint(0, 23), minutes=random.randint(0, 59))

# Persona timezone: Africa/Cairo (EET/EEST), see persona_clock.py
_TZ_EET = persona_clock.TZ


def _uptime_delta():
    """Return timedelta since fake boot."""
    return datetime.now(timezone.utc) - FAKE_BOOT_TIME


def _fmt_uptime():
    """Format uptime like: ' 14:23:45 up 27 days,  3:14,  1 user,  load average: 0.00, 0.01, 0.05'"""
    now_eet = datetime.now(_TZ_EET)
    delta = _uptime_delta()
    total_seconds = int(delta.total_seconds())
    days = total_seconds // 86400
    hours = (total_seconds % 86400) // 3600
    minutes = (total_seconds % 3600) // 60
    time_str = now_eet.strftime("%H:%M:%S")
    return f" {time_str} up {days} days, {hours:2d}:{minutes:02d},  1 user,  load average: 0.00, 0.01, 0.05"


def _fmt_uptime_pretty():
    """Format uptime -p like: 'up 3 weeks, 6 days, 14 hours, 23 minutes'"""
    delta = _uptime_delta()
    total_minutes = int(delta.total_seconds()) // 60
    weeks = total_minutes // (7 * 24 * 60)
    remaining = total_minutes % (7 * 24 * 60)
    days = remaining // (24 * 60)
    remaining = remaining % (24 * 60)
    hours = remaining // 60
    minutes = remaining % 60
    parts = []
    if weeks:
        parts.append(f"{weeks} {'week' if weeks == 1 else 'weeks'}")
    if days:
        parts.append(f"{days} {'day' if days == 1 else 'days'}")
    if hours:
        parts.append(f"{hours} {'hour' if hours == 1 else 'hours'}")
    if minutes:
        parts.append(f"{minutes} {'minute' if minutes == 1 else 'minutes'}")
    return "up " + ", ".join(parts) if parts else "up 0 minutes"


def _fmt_uptime_since():
    """Format uptime -s like: '2026-01-30 08:14:22'"""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    return boot_eet.strftime("%Y-%m-%d %H:%M:%S")


def _fmt_date(variant, username):
    """Return date output for the given variant string."""
    now_utc = datetime.now(timezone.utc)
    now_eet = now_utc.astimezone(_TZ_EET)
    if variant == "date":
        # Real Linux format: "Wed Feb 26 14:23:45 EET 2026" (day space-padded: "Nov  4")
        return time_tools.strftime(time_tools.DATE_DEFAULT, now_eet)
    if variant == "date -R":
        return now_eet.strftime("%a, %d %b %Y %H:%M:%S %z")
    if variant == "date -u":
        return time_tools.strftime(time_tools.DATE_DEFAULT, now_utc)
    if variant == "date +%s":
        return str(int(now_utc.timestamp()))
    if variant == "date +%Y-%m-%d" or variant == "date --iso-8601":
        return now_eet.strftime("%Y-%m-%d")
    if variant == "date +%H:%M:%S":
        return now_eet.strftime("%H:%M:%S")
    if variant in ("date '+%Y-%m-%d %H:%M:%S'", 'date "+%Y-%m-%d %H:%M:%S"'):
        return now_eet.strftime("%Y-%m-%d %H:%M:%S")
    if variant == "date --iso-8601=seconds":
        return now_eet.strftime("%Y-%m-%dT%H:%M:%S") + persona_clock.offset(now_eet, colon=True)
    return None


def _fmt_w(username, client_ip):
    """Format 'w' output with dynamic uptime and real attacker IP."""
    now_eet = datetime.now(_TZ_EET)
    delta = _uptime_delta()
    total_seconds = int(delta.total_seconds())
    days = total_seconds // 86400
    hours = (total_seconds % 86400) // 3600
    minutes = (total_seconds % 3600) // 60
    time_str = now_eet.strftime("%H:%M:%S")
    login_str = now_eet.strftime("%H:%M")
    header = f" {time_str} up {days} days, {hours:2d}:{minutes:02d},  1 user,  load average: 0.00, 0.01, 0.05"
    col_header = "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT"
    user_line = f"{username:<8s} pts/0    {client_ip:<16s} {login_str}    0.00s  0.01s  0.00s w"
    return f"{header}\n{col_header}\n{user_line}"


def _fmt_w_short(username, client_ip):
    """Format 'w -s' output."""
    now_eet = datetime.now(_TZ_EET)
    login_str = now_eet.strftime("%H:%M")
    col_header = "USER     TTY      FROM              IDLE WHAT"
    user_line = f"{username:<8s} pts/0    {client_ip:<16s}  0.00s w"
    return f"{col_header}\n{user_line}"


def _fmt_w_no_header(username, client_ip):
    """Format 'w -h' output (no header)."""
    now_eet = datetime.now(_TZ_EET)
    login_str = now_eet.strftime("%H:%M")
    return f"{username:<8s} pts/0    {client_ip:<16s} {login_str}    0.00s  0.01s  0.00s w"


def _fmt_who(username, client_ip):
    """Format 'who' output."""
    now_eet = datetime.now(_TZ_EET)
    date_str = now_eet.strftime("%Y-%m-%d %H:%M")
    return f"{username:<8s} pts/0        {date_str} ({client_ip})"


def _fmt_who_boot():
    """Format 'who -b' output."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    return f"         system boot  {boot_eet.strftime('%Y-%m-%d %H:%M')}"


def _fmt_last(username, client_ip, count=10):
    """Generate realistic last login history."""
    now_eet = datetime.now(_TZ_EET)
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    lines = []
    # Current session (still logged in)
    login_str = now_eet.strftime("%a %b %d %H:%M")
    lines.append(f"{username:<8s} pts/0        {client_ip:<16s} {login_str}   still logged in")
    # Past sessions from plausible internal IPs
    rng = random.Random(int(FAKE_BOOT_TIME.timestamp()))
    past_ips = [f"10.0.{rng.randint(1,254)}.{rng.randint(1,254)}" for _ in range(4)]
    # Generate 3-4 past logins working backward from a few hours ago
    session_time = now_eet - timedelta(hours=rng.randint(6, 48))
    past_count = min(count - 1, 4)
    for i in range(past_count):
        ip = past_ips[i % len(past_ips)]
        login = session_time - timedelta(hours=rng.randint(1, 12))
        logout = session_time
        login_str = login.strftime("%a %b %d %H:%M")
        duration_mins = int((logout - login).total_seconds() // 60)
        dur_h = duration_mins // 60
        dur_m = duration_mins % 60
        lines.append(f"{username:<8s} pts/0        {ip:<16s} {login_str} - {logout.strftime('%H:%M')}  ({dur_h:02d}:{dur_m:02d})")
        session_time = login - timedelta(hours=rng.randint(12, 72))
        if session_time < boot_eet:
            break
    # Reboot line
    boot_str = boot_eet.strftime("%a %b %d %H:%M")
    # Same kernel as `uname -r`; last cuts the field to 16 characters.
    kernel = PERSONA_DATA["uname_r"][:16]
    lines.append(f"reboot   system boot  {kernel:<16s} {boot_str}   still running")
    lines.append("")
    lines.append(f"wtmp begins {boot_eet.strftime('%a %b %d %H:%M:%S %Y')}")
    return "\n".join(lines)


def _fmt_last_root():
    """Format 'last root' — no root logins on EC2."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    return f"wtmp begins {boot_eet.strftime('%a %b %d %H:%M:%S %Y')}"


# ── Process and resource command formatters ──

# Command lines shared by ps, _PROCS and _UNITS. [verify] dbus flags are the stock
# 22.04 unit's ExecStart; snap revision 12322 matches the loop mount.
_DBUS_CMD = ("@dbus-daemon --system --address=systemd: --nofork --nopidfile "
             "--systemd-activation --syslog-only")
_SSM_DIR = "/snap/amazon-ssm-agent/12322"

def _fmt_ps_aux(username):
    """Realistic ps aux for minimal AWS Ubuntu."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    boot_str = boot_eet.strftime("%b%d")  # e.g. "Jan30"
    now_eet = datetime.now(_TZ_EET)
    login_str = now_eet.strftime("%H:%M")
    return (
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        f"root           1  0.0  0.3 167308 11584 ?        Ss   {boot_str}   0:08 /sbin/init\n"
        f"root           2  0.0  0.0      0     0 ?        S    {boot_str}   0:00 [kthreadd]\n"
        f"root           3  0.0  0.0      0     0 ?        I<   {boot_str}   0:00 [rcu_gp]\n"
        f"root          11  0.0  0.0      0     0 ?        I    {boot_str}   0:15 [rcu_sched]\n"
        f"root         102  0.0  0.1  28104  5292 ?        Ss   {boot_str}   0:02 /lib/systemd/systemd-journald\n"
        f"root         131  0.0  0.1  25072  5936 ?        Ss   {boot_str}   0:01 /lib/systemd/systemd-udevd\n"
        f"_chrony      234  0.0  0.1  18892  3488 ?        S    {boot_str}   0:01 /usr/sbin/chronyd -F 1\n"
        f"_chrony      235  0.0  0.0  10560   444 ?        S    {boot_str}   0:00 /usr/sbin/chronyd -F 1\n"  # [verify] VSZ/RSS
        f"root         376  0.0  0.1  15420  7236 ?        Ss   {boot_str}   0:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\n"
        f"root         382  0.0  0.0   6816  3020 ?        Ss   {boot_str}   0:01 /usr/sbin/cron -f -P\n"
        f"syslog       384  0.0  0.3 222400  5868 ?        Ssl  {boot_str}   0:03 /usr/sbin/rsyslogd -n -iNONE\n"
        f"root         388  0.0  0.0   5600  1720 tty1     Ss+  {boot_str}   0:00 /sbin/agetty -o -p -- \\u --noclear tty1 linux\n"
        f"systemd+     401  0.0  0.3  25528 12340 ?        Ss   {boot_str}   0:02 /lib/systemd/systemd-resolved\n"
        # dbus/snapd/logind/ssm-agent (Malak, 2026-11-11; PERSONA_ISSUES 15). PIDs 453 and 1151 come
        # from the persona's syslog; 457/460/1166 chosen. [verify] VSZ/RSS/TIME (not captured)
        f"message+     453  0.0  0.2   8708  4948 ?        Ss   {boot_str}   0:02 {_DBUS_CMD}\n"
        f"root         457  0.0  1.4 1393380 28420 ?       Ssl  {boot_str}   0:21 /usr/lib/snapd/snapd\n"
        f"root         460  0.0  0.3  15408  7480 ?        Ss   {boot_str}   0:01 /lib/systemd/systemd-logind\n"
        f"root         501  0.0  0.2  16796  9460 ?        Ss   {login_str}   0:00 sshd: {username} [priv]\n"
        f"{username:<8s}     538  0.0  0.1  17048  6384 ?        S    {login_str}   0:00 sshd: {username}@pts/0\n"
        f"{username:<8s}     539  0.0  0.1   8392  5248 pts/0    Ss   {login_str}   0:00 -bash\n"
        f"{username:<8s}     612  0.0  0.0  10072  3312 pts/0    R+   {login_str}   0:00 ps aux\n"
        f"root        1151  0.0  1.0 1245796 19804 ?       Ssl  {boot_str}   1:05 {_SSM_DIR}/amazon-ssm-agent\n"
        f"root        1166  0.0  1.1 1259884 22508 ?       Sl   {boot_str}   2:30 {_SSM_DIR}/ssm-agent-worker"
    )


def _fmt_ps_ef(username):
    """Realistic ps -ef for minimal AWS Ubuntu."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    boot_str = boot_eet.strftime("%b%d")
    now_eet = datetime.now(_TZ_EET)
    login_str = now_eet.strftime("%H:%M")
    return (
        "UID          PID    PPID  C STIME TTY          TIME CMD\n"
        f"root           1       0  0 {boot_str} ?        00:00:08 /sbin/init\n"
        f"root           2       0  0 {boot_str} ?        00:00:00 [kthreadd]\n"
        f"root           3       2  0 {boot_str} ?        00:00:00 [rcu_gp]\n"
        f"root          11       2  0 {boot_str} ?        00:00:15 [rcu_sched]\n"
        f"root         102       1  0 {boot_str} ?        00:00:02 /lib/systemd/systemd-journald\n"
        f"root         131       1  0 {boot_str} ?        00:00:01 /lib/systemd/systemd-udevd\n"
        f"_chrony      234       1  0 {boot_str} ?        00:00:01 /usr/sbin/chronyd -F 1\n"
        f"_chrony      235     234  0 {boot_str} ?        00:00:00 /usr/sbin/chronyd -F 1\n"
        f"root         376       1  0 {boot_str} ?        00:00:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\n"
        f"root         382       1  0 {boot_str} ?        00:00:01 /usr/sbin/cron -f -P\n"
        f"syslog       384       1  0 {boot_str} ?        00:00:03 /usr/sbin/rsyslogd -n -iNONE\n"
        f"root         388       1  0 {boot_str} tty1     00:00:00 /sbin/agetty -o -p -- \\u --noclear tty1 linux\n"
        f"systemd+     401       1  0 {boot_str} ?        00:00:02 /lib/systemd/systemd-resolved\n"
        f"message+     453       1  0 {boot_str} ?        00:00:02 {_DBUS_CMD}\n"
        f"root         457       1  0 {boot_str} ?        00:00:21 /usr/lib/snapd/snapd\n"
        f"root         460       1  0 {boot_str} ?        00:00:01 /lib/systemd/systemd-logind\n"
        f"root         501     376  0 {login_str} ?        00:00:00 sshd: {username} [priv]\n"
        f"{username:<8s}     538     501  0 {login_str} ?        00:00:00 sshd: {username}@pts/0\n"
        f"{username:<8s}     539     538  0 {login_str} pts/0    00:00:00 -bash\n"
        f"{username:<8s}     613     539  0 {login_str} pts/0    00:00:00 ps -ef\n"
        f"root        1151       1  0 {boot_str} ?        00:01:05 {_SSM_DIR}/amazon-ssm-agent\n"
        f"root        1166    1151  0 {boot_str} ?        00:02:30 {_SSM_DIR}/ssm-agent-worker"
    )


def _fmt_ps_short(username):
    """ps with no args — just current user's processes."""
    now_eet = datetime.now(_TZ_EET)
    login_str = now_eet.strftime("%H:%M")
    return (
        "    PID TTY          TIME CMD\n"
        f"    539 pts/0    00:00:00 bash\n"
        f"    614 pts/0    00:00:00 ps"
    )


def _fmt_ps_forest(username):
    """ps aux --forest showing process hierarchy."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    boot_str = boot_eet.strftime("%b%d")
    now_eet = datetime.now(_TZ_EET)
    login_str = now_eet.strftime("%H:%M")
    return (
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        f"root           1  0.0  0.3 167308 11584 ?        Ss   {boot_str}   0:08 /sbin/init\n"
        f"root         102  0.0  0.1  28104  5292 ?        Ss   {boot_str}   0:02  \\_ /lib/systemd/systemd-journald\n"
        f"root         131  0.0  0.1  25072  5936 ?        Ss   {boot_str}   0:01  \\_ /lib/systemd/systemd-udevd\n"
        f"_chrony      234  0.0  0.1  18892  3488 ?        S    {boot_str}   0:01  \\_ /usr/sbin/chronyd -F 1\n"
        f"_chrony      235  0.0  0.0  10560   444 ?        S    {boot_str}   0:00  |   \\_ /usr/sbin/chronyd -F 1\n"
        f"root         376  0.0  0.1  15420  7236 ?        Ss   {boot_str}   0:00  \\_ sshd: /usr/sbin/sshd -D [listener]\n"
        f"root         501  0.0  0.2  16796  9460 ?        Ss   {login_str}   0:00  |   \\_ sshd: {username} [priv]\n"
        f"{username:<8s}     538  0.0  0.1  17048  6384 ?        S    {login_str}   0:00  |       \\_ sshd: {username}@pts/0\n"
        f"{username:<8s}     539  0.0  0.1   8392  5248 pts/0    Ss   {login_str}   0:00  |           \\_ -bash\n"
        f"{username:<8s}     612  0.0  0.0  10072  3312 pts/0    R+   {login_str}   0:00  |               \\_ ps aux --forest\n"
        f"root         382  0.0  0.0   6816  3020 ?        Ss   {boot_str}   0:01  \\_ /usr/sbin/cron -f -P\n"
        f"syslog       384  0.0  0.3 222400  5868 ?        Ssl  {boot_str}   0:03  \\_ /usr/sbin/rsyslogd -n -iNONE\n"
        f"root         388  0.0  0.0   5600  1720 tty1     Ss+  {boot_str}   0:00  \\_ /sbin/agetty -o -p -- \\u --noclear tty1 linux\n"
        f"systemd+     401  0.0  0.3  25528 12340 ?        Ss   {boot_str}   0:02  \\_ /lib/systemd/systemd-resolved\n"
        f"message+     453  0.0  0.2   8708  4948 ?        Ss   {boot_str}   0:02  \\_ {_DBUS_CMD}\n"
        f"root         457  0.0  1.4 1393380 28420 ?       Ssl  {boot_str}   0:21  \\_ /usr/lib/snapd/snapd\n"
        f"root         460  0.0  0.3  15408  7480 ?        Ss   {boot_str}   0:01  \\_ /lib/systemd/systemd-logind\n"
        f"root        1151  0.0  1.0 1245796 19804 ?       Ssl  {boot_str}   1:05  \\_ {_SSM_DIR}/amazon-ssm-agent\n"
        f"root        1166  0.0  1.1 1259884 22508 ?       Sl   {boot_str}   2:30      \\_ {_SSM_DIR}/ssm-agent-worker"
    )


# pstree: children of systemd in pstree's name order. (name, pid, user, children, threads)
# "{u}" is the login user. Thread counts are [verify] (not captured), except rsyslogd's 3.
_PSTREE = [
    ("agetty", 388, "root", [], 0),
    ("amazon-ssm-agen", 1151, "root", [("ssm-agent-worke", 1166, "root", [], 8)], 7),
    ("chronyd", 234, "_chrony", [("chronyd", 235, "_chrony", [], 0)], 0),
    ("cron", 382, "root", [], 0),
    ("dbus-daemon", 453, "messagebus", [], 0),
    ("rsyslogd", 384, "syslog", [], 3),
    ("snapd", 457, "root", [], 8),
    ("sshd", 376, "root", [("sshd", 501, "root", [("sshd", 538, "{u}", [
        ("bash", 539, "{u}", [("pstree", 640, "{u}", [], 0)], 0)], 0)], 0)], 0),
    ("systemd-journal", 102, "root", [], 0),
    ("systemd-logind", 460, "root", [], 0),
    ("systemd-resolve", 401, "systemd-resolve", [], 0),
    ("systemd-udevd", 131, "root", [], 0),
]


def _fmt_pstree(username="ubuntu", flags=""):
    """pstree (compact form) with -p (PIDs) and -u (user changes). Threads stay
    compacted as N*[{name}] also with -p (PERSONA_ISSUES 14.6)."""
    def label(name, pid, user, parent_user):
        extra = [str(pid)] if "p" in flags else []
        if "u" in flags and user != parent_user:
            extra.append(user)
        return name + (f"({','.join(extra)})" if extra else "")

    def render(name, pid, user, kids, threads, parent_user):
        user = user.format(u=username)
        head = label(name, pid, user, parent_user)
        parts = [render(*k, user) for k in kids]
        if threads:
            parts.append([f"{threads}*[{{{name}}}]"])
        if not parts:
            return [head]
        if len(parts) == 1:
            sub = parts[0]
            pad = " " * (len(head) + 3)
            return [head + "---" + sub[0]] + [pad + ln for ln in sub[1:]]
        out, pad = [], " " * len(head)
        for i, sub in enumerate(parts):
            first, last = i == 0, i == len(parts) - 1
            lead = "-+-" if first else (" `-" if last else " |-")
            cont = "   " if last else " | "
            out.append((head if first else pad) + lead + sub[0])
            out += [pad + cont + ln for ln in sub[1:]]
        return out

    return "\n".join(render("systemd", 1, "root", _PSTREE, 0, "root"))


# ===== Process tools: pgrep / pidof / pkill / kill =====
# Same processes as `ps aux`. (pid, user, comm, args); "{u}" is the login user.
# comm is the 15-character kernel name pgrep matches by default.
_PROCS = [
    (1, "root", "systemd", "/sbin/init"),
    (2, "root", "kthreadd", "[kthreadd]"),
    (3, "root", "rcu_gp", "[rcu_gp]"),
    (11, "root", "rcu_sched", "[rcu_sched]"),
    (102, "root", "systemd-journal", "/lib/systemd/systemd-journald"),
    (131, "root", "systemd-udevd", "/lib/systemd/systemd-udevd"),
    (234, "_chrony", "chronyd", "/usr/sbin/chronyd -F 1"),
    (235, "_chrony", "chronyd", "/usr/sbin/chronyd -F 1"),
    (376, "root", "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
    (382, "root", "cron", "/usr/sbin/cron -f -P"),
    (384, "syslog", "rsyslogd", "/usr/sbin/rsyslogd -n -iNONE"),
    (388, "root", "agetty", "/sbin/agetty -o -p -- \\u --noclear tty1 linux"),
    (401, "systemd-resolve", "systemd-resolve", "/lib/systemd/systemd-resolved"),
    (453, "messagebus", "dbus-daemon", _DBUS_CMD),
    (457, "root", "snapd", "/usr/lib/snapd/snapd"),
    (460, "root", "systemd-logind", "/lib/systemd/systemd-logind"),
    (501, "root", "sshd", "sshd: {u} [priv]"),
    (538, "{u}", "sshd", "sshd: {u}@pts/0"),
    (539, "{u}", "bash", "-bash"),
    (1151, "root", "amazon-ssm-agen", _SSM_DIR + "/amazon-ssm-agent"),
    (1166, "root", "ssm-agent-worke", _SSM_DIR + "/ssm-agent-worker"),  # [verify] worker child
]
_SESSION_SSHD_PID, _SESSION_SHELL_PID = 538, 539
# Login banner "Processes:" (PERSONA_ISSUES 12.13): the persona's processes, so it
# matches ps/top (top adds itself). [derived]
BANNER_PROCESSES = len(_PROCS)
# Killing the attacker's own sshd or shell ends the SSH session.
EXIT_SENTINEL = "\x00__EXIT__\x00"

_SIGNALS = ["HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1",
            "SEGV", "USR2", "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP",
            "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS"]
_SIG_NUM = {name: i + 1 for i, name in enumerate(_SIGNALS)}
_SIG_NUM.update({"IOT": 6, "POLL": 29, "CLD": 17})
# An interactive bash ignores these; anything else that terminates kills it.
_BASH_IGNORES = {0, 2, 3, 15, 17, 18, 19, 20, 21, 22, 23, 28}
_HARMLESS = {0, 17, 18, 23, 28}


def _procs_for(username: str) -> list:
    return [(pid, user.format(u=username), comm, args.format(u=username)) for pid, user, comm, args in _PROCS]


def _parse_signal(spec: str) -> int | None:
    s = spec.upper()
    if s.isdigit():
        n = int(s)
        return n if 0 <= n <= 64 else None
    s = s[3:] if s.startswith("SIG") else s
    return _SIG_NUM.get(s)


def _signal_kills(sig: int, pid: int) -> bool:
    """Would this signal end the attacker's session?"""
    if pid == _SESSION_SHELL_PID:
        return sig not in _BASH_IGNORES
    return sig not in _HARMLESS  # the session's sshd has no special handlers


_PGREP_HELP = (
    "\nUsage:\n pgrep [options] <pattern>\n\nOptions:\n"
    " -d, --delimiter <string>  specify output delimiter\n"
    " -l, --list-name           list PID and process name\n"
    " -a, --list-full           list PID and full command line\n"
    " -v, --inverse             negates the matching\n"
    " -w, --lightweight         list all TID\n"
    " -c, --count               count of matching processes\n"
    " -f, --full                use full process name to match\n"
    " -g, --pgroup <PGID,...>   match listed process group IDs\n"
    " -G, --group <GID,...>     match real group IDs\n"
    " -i, --ignore-case         match case insensitively\n"
    " -n, --newest              select most recently started\n"
    " -o, --oldest              select least recently started\n"
    " -O, --older <seconds>     select where older than seconds\n"
    " -P, --parent <PPID,...>   match only child processes of the given parent\n"
    " -s, --session <SID,...>   match session IDs\n"
    " -t, --terminal <tty,...>  match by controlling terminal\n"
    " -u, --euid <ID,...>       match by effective IDs\n"
    " -U, --uid <ID,...>        match by real IDs\n"
    " -x, --exact               match exactly with the command name\n"
    " -F, --pidfile <file>      read PIDs from file\n"
    " -L, --logpidfile          fail if PID file is not locked\n"
    " -r, --runstates <state>   match runstates [D,S,Z,...]\n"
    " --ns <PID>                match the processes that belong to the same\n"
    "                           namespace as <pid>\n"
    " --nslist <ns,...>         list which namespaces will be considered for\n"
    "                           the --ns option.\n"
    "                           Available namespaces: ipc, mnt, net, pid, user, uts\n"
    "\n -h, --help     display this help and exit\n"
    " -V, --version  output version information and exit\n"
    "\nFor more details see pgrep(1)."
)  # [real] pgrep's usage; pkill's differs only in its first lines


def _pmatch(argv: list, username: str, tool: str):
    """Shared pgrep/pkill option parsing. Returns (matches, opts) or an error string."""
    opts = {"sig": 15}
    pattern = None
    users = None
    takes_arg = {"d": "delim", "u": "users", "U": "users", "G": "groups", "g": "pgroup",
                 "P": "parent", "s": "session", "t": "tty", "F": "pidfile", "r": "runstates", "O": "older"}
    longs = {"delimiter": "d", "list-name": "l", "list-full": "a", "inverse": "v", "count": "c",
             "full": "f", "group": "G", "ignore-case": "i", "newest": "n", "oldest": "o",
             "euid": "u", "uid": "U", "exact": "x", "parent": "P", "signal": "signal"}
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("--"):
            name, eq, value = tok[2:].partition("=")
            key = longs.get(name)
            if key is None:
                return f"{tool}: unrecognized option '{tok}'\n" + _PGREP_HELP.replace("pgrep", tool)
            if key in takes_arg or key == "signal":
                if not eq:
                    i += 1
                    value = argv[i] if i < len(argv) else ""
                if key == "signal":
                    sig = _parse_signal(value)
                    if sig is None:
                        return f"{tool}: Unknown signal \"{value}\"."
                    opts["sig"] = sig
                else:
                    opts[takes_arg[key]] = value
            else:
                opts[key] = True
        elif tok.startswith("-") and len(tok) > 1:
            body = tok[1:]
            if tool == "pkill" and _parse_signal(body) is not None:
                opts["sig"] = _parse_signal(body)
            else:
                j = 0
                while j < len(body):
                    c = body[j]
                    if c in takes_arg:
                        value = body[j + 1:] or (argv[i + 1] if i + 1 < len(argv) else "")
                        if not body[j + 1:]:
                            i += 1
                        opts[takes_arg[c]] = value
                        break
                    if c in "lavcfinoxw":
                        opts[c] = True
                    else:
                        return f"{tool}: invalid option -- '{c}'\n" + _PGREP_HELP.replace("pgrep", tool)
                    j += 1
        elif pattern is None:
            pattern = tok
        else:
            return f"{tool}: only one pattern can be provided\nTry `{tool} --help' for more information."
        i += 1

    if "users" in opts:
        users = {("root" if u == "0" else username if u == "1000" else u) for u in opts["users"].split(",")}
    if "groups" in opts:
        groups = {("root" if g == "0" else username if g == "1000" else g) for g in opts["groups"].split(",")}
        users = groups if users is None else users & groups
    if pattern is None and users is None and "parent" not in opts:
        return f"{tool}: no matching criteria specified\nTry `{tool} --help' for more information."  # [real]

    flags = re.IGNORECASE if opts.get("i") else 0
    try:
        rx = re.compile(pattern, flags) if pattern is not None else None
    except re.error:
        return f"{tool}: cannot compile regular expression '{pattern}'"
    out = []
    for pid, user, comm, args in _procs_for(username):
        if users is not None and user not in users:
            continue
        if "parent" in opts:
            continue  # parent links are not modelled
        if rx is not None:
            target = args if opts.get("f") else comm
            hit = rx.fullmatch(target) if opts.get("x") else rx.search(target)
            if bool(hit) == bool(opts.get("v")):
                continue
        elif opts.get("v"):
            continue
        out.append((pid, user, comm, args))
    if opts.get("n"):
        out = out[-1:]
    if opts.get("o"):
        out = out[:1]
    return out, opts


def _fmt_pgrep(argv: list, username: str) -> str:
    res = _pmatch(argv, username, "pgrep")
    if isinstance(res, str):
        return res
    procs, opts = res
    if opts.get("c"):
        return str(len(procs))
    if opts.get("a"):
        lines = [f"{p} {a}" for p, _u, _c, a in procs]
    elif opts.get("l"):
        lines = [f"{p} {c}" for p, _u, c, _a in procs]
    else:
        lines = [str(p) for p, _u, _c, _a in procs]
    return opts.get("delim", "\n").join(lines)


def _fmt_pkill(argv: list, username: str) -> str:
    res = _pmatch(argv, username, "pkill")
    if isinstance(res, str):
        return res
    procs, opts = res
    errors, session_ends = [], False
    for pid, user, _c, _a in procs:
        if user != username:
            errors.append(f"pkill: killing pid {pid} failed: Operation not permitted")  # [real]
        elif _signal_kills(opts["sig"], pid):
            session_ends = True
    out = "\n".join(errors)
    return out + EXIT_SENTINEL if session_ends else out


def _fmt_pidof(argv: list, username: str) -> str:
    names = [a for a in argv[1:] if not a.startswith("-")]
    pids = []
    for pid, _u, comm, args in _procs_for(username):
        if args.startswith("["):
            continue  # kernel threads
        prog = args.split()[0].lstrip("-").rsplit("/", 1)[-1].rstrip(":")
        if comm in names or prog in names:
            pids.append(pid)
    return " ".join(str(p) for p in sorted(pids, reverse=True))


def _fmt_kill_list(args: list) -> str:
    if args:
        out = []
        for a in args:
            if a.isdigit():
                n = int(a) & 127 if int(a) > 128 else int(a)
                name = _SIGNALS[n - 1] if 1 <= n <= len(_SIGNALS) else None
                out.append(name or f"-bash: kill: {a}: invalid signal specification")
            else:
                n = _parse_signal(a)
                out.append(str(n) if n is not None else f"-bash: kill: {a}: invalid signal specification")
        return "\n".join(out)
    names = {i + 1: f"SIG{n}" for i, n in enumerate(_SIGNALS)}
    for k in range(34, 65):
        names[k] = "SIGRTMIN" if k == 34 else "SIGRTMAX" if k == 64 else \
            f"SIGRTMIN+{k - 34}" if k <= 49 else f"SIGRTMAX-{64 - k}"
    cells = [f"{n:2d}) {names[n]}" for n in sorted(names)]
    return "\n".join("\t".join(cells[i:i + 5]) + "\t" for i in range(0, len(cells), 5)).rstrip("\t")  # [verify]


_KILL_USAGE = "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]"  # [real]


def _substitute_pids(cmdline: str, username: str) -> str:
    """Expand $(pgrep ...), $(pidof ...) and backtick forms used in kill one-liners."""
    def run(inner: str) -> str:
        try:
            argv = shlex.split(inner)
        except ValueError:
            return ""
        if not argv:
            return ""
        if argv[0] == "pgrep":
            out = _fmt_pgrep(argv, username)
            return " ".join(out.split()) if out and out[0].isdigit() else ""
        if argv[0] == "pidof":
            return _fmt_pidof(argv, username)
        return ""
    cmdline = re.sub(r"\$\(([^()]*)\)", lambda m: run(m.group(1)), cmdline)
    return re.sub(r"`([^`]*)`", lambda m: run(m.group(1)), cmdline)


def _fmt_kill(cmdline: str, username: str, vfs=None) -> str:
    """bash's kill builtin against the persona's process table."""
    parsed = text_tools.strip_redirects(_substitute_pids(cmdline, username))
    if parsed is None:
        return None
    argv, stderr_hidden = parsed
    args = argv[1:]
    if not args:
        return "" if stderr_hidden else _KILL_USAGE

    sig = 15
    if args[0] == "-l" or args[0] == "-L":
        return _fmt_kill_list(args[1:])
    if args[0] in ("-s", "-n"):
        if len(args) < 2:
            return "" if stderr_hidden else f"-bash: kill: {args[0]}: option requires an argument\n{_KILL_USAGE}"
        sig = _parse_signal(args[1])
        if sig is None:
            return "" if stderr_hidden else f"-bash: kill: {args[1]}: invalid signal specification"
        args = args[2:]
    elif args[0].startswith("-") and args[0] != "--":
        # bash reads any leading -X as a signal spec (so `kill -1` is SIGHUP, not pid -1)
        spec = args[0][1:]
        sig = _parse_signal(spec)
        if sig is None:
            return "" if stderr_hidden else f"-bash: kill: {spec}: invalid signal specification"  # [real]
        args = args[1:]
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        return "" if stderr_hidden else _KILL_USAGE

    procs = {pid: user for pid, user, _c, _a in _procs_for(username)}
    errors, session_ends = [], False
    for a in args:
        if vfs is not None:
            handled, job_err = shell_builtins.signal_job(vfs, a, sig)
            if handled:
                if job_err:
                    errors.append(job_err)
                continue
        if a.startswith("%"):
            errors.append(f"-bash: kill: {a}: no such job")
        elif not re.fullmatch(r"-?\d+", a):
            errors.append(f"-bash: kill: {a}: arguments must be process or job IDs")
        else:
            pid = int(a)
            if pid in (0, -1):
                # 0 = our process group, -1 = every process we may signal
                targets = [_SESSION_SHELL_PID] if pid == 0 else [_SESSION_SSHD_PID, _SESSION_SHELL_PID]
                session_ends = session_ends or any(_signal_kills(sig, t) for t in targets)
            elif pid not in procs:
                errors.append(f"-bash: kill: ({pid}) - No such process")
            elif procs[pid] != username:
                errors.append(f"-bash: kill: ({pid}) - Operation not permitted")  # [real]
            elif _signal_kills(sig, pid):
                session_ends = True
    out = "" if stderr_hidden else "\n".join(errors)
    return out + EXIT_SENTINEL if session_ends else out


def _fmt_df_h():
    """df -h for t3.small with 20GB EBS."""
    return (
        "Filesystem       Size  Used Avail Use% Mounted on\n"
        "/dev/root         20G  2.1G   18G  11% /\n"
        "tmpfs            956M     0  956M   0% /dev/shm\n"
        "tmpfs            383M  872K  382M   1% /run\n"
        "tmpfs            5.0M     0  5.0M   0% /run/lock\n"
        "efivarfs         128K  3.6K  120K   3% /sys/firmware/efi/efivars\n"
        "/dev/nvme0n1p15  105M  6.1M   99M   6% /boot/efi\n"
        "tmpfs            192M  4.0K  192M   1% /run/user/1000"
    )


def _fmt_df_H():
    """df -H (SI units)."""
    return (
        "Filesystem       Size  Used Avail Use% Mounted on\n"
        "/dev/root         21G  2.2G   19G  11% /\n"
        "tmpfs            1.1G     0  1.1G   0% /dev/shm\n"
        "tmpfs            401M  893k  400M   1% /run\n"
        "tmpfs            5.3M     0  5.3M   0% /run/lock\n"
        "efivarfs         132k  3.7k  123k   3% /sys/firmware/efi/efivars\n"
        "/dev/nvme0n1p15  110M  6.4M  104M   6% /boot/efi\n"
        "tmpfs            201M  4.1k  201M   1% /run/user/1000"
    )


def _fmt_df():
    """df (1K blocks)."""
    return (
        "Filesystem      1K-blocks    Used Available Use% Mounted on\n"
        "/dev/root        20134592 2108928  18009280  11% /\n"
        "tmpfs              978184       0    978184   0% /dev/shm\n"
        "tmpfs              391276     872    390404   1% /run\n"
        "tmpfs                5120       0      5120   0% /run/lock\n"
        "efivarfs              128       4       120   3% /sys/firmware/efi/efivars\n"
        "/dev/nvme0n1p15    106832    6194    100638   6% /boot/efi\n"
        "tmpfs              195636       4    195632   1% /run/user/1000"
    )


# ===== Generic df (any flag combination / path) =====
# One row per mount, in mount order, from the real 22.04 capture (`df -a`,
# `df -i`, `df -m`, `df -hT`). Sizes are stored as displayed because the
# real tool rounds from bytes, which the 1K figures can't reproduce.
#   (source, fstype, mount, shown_by_default,
#    1K (size, used, avail), pct, -h, -H, -m, inodes (total, used, free, pct), -ih)
_Z3 = ("0", "0", "0")
_DF_MOUNTS = [
    ("/dev/root", "ext4", "/", True, ("20134592", "2108928", "18009280"), "11%",
     ("20G", "2.1G", "18G"), ("21G", "2.2G", "19G"), ("19663", "2060", "17588"),
     ("2580480", "76947", "2503533", "3%"), ("2.5M", "76K", "2.4M")),
    ("devtmpfs", "devtmpfs", "/dev", False, ("968068", "0", "968068"), "0%",
     ("946M", "0", "946M"), ("992M", "0", "992M"), ("946", "0", "946"),
     ("242017", "418", "241599", "1%"), ("237K", "418", "236K")),
    ("proc", "proc", "/proc", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("sysfs", "sysfs", "/sys", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("securityfs", "securityfs", "/sys/kernel/security", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("tmpfs", "tmpfs", "/dev/shm", True, ("978184", "0", "978184"), "0%",
     ("956M", "0", "956M"), ("1.1G", "0", "1.1G"), ("956", "0", "956"),
     ("244546", "2", "244544", "1%"), ("239K", "2", "239K")),
    ("devpts", "devpts", "/dev/pts", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("tmpfs", "tmpfs", "/run", True, ("391276", "872", "390404"), "1%",
     ("383M", "872K", "382M"), ("401M", "893k", "400M"), ("383", "1", "382"),
     ("819200", "602", "818598", "1%"), ("800K", "602", "800K")),
    ("tmpfs", "tmpfs", "/run/lock", True, ("5120", "0", "5120"), "0%",
     ("5.0M", "0", "5.0M"), ("5.3M", "0", "5.3M"), ("5", "0", "5"),
     ("244546", "3", "244543", "1%"), ("239K", "3", "239K")),
    ("cgroup2", "cgroup2", "/sys/fs/cgroup", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("pstore", "pstore", "/sys/fs/pstore", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("efivarfs", "efivarfs", "/sys/firmware/efi/efivars", True, ("128", "4", "120"), "3%",
     ("128K", "3.6K", "120K"), ("132k", "3.7k", "123k"), ("1", "1", "1"),
     ("0", "0", "0", "-"), _Z3),
    ("bpf", "bpf", "/sys/fs/bpf", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("systemd-1", "autofs", "/proc/sys/fs/binfmt_misc", False, ("-", "-", "-"), "-",
     ("-", "-", "-"), ("-", "-", "-"), ("-", "-", "-"), ("-", "-", "-", "-"), ("-", "-", "-")),
    ("debugfs", "debugfs", "/sys/kernel/debug", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("hugetlbfs", "hugetlbfs", "/dev/hugepages", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("mqueue", "mqueue", "/dev/mqueue", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("tracefs", "tracefs", "/sys/kernel/tracing", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("fusectl", "fusectl", "/sys/fs/fuse/connections", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("configfs", "configfs", "/sys/kernel/config", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("ramfs", "ramfs", "/run/credentials/systemd-sysusers.service", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("/dev/loop3", "squashfs", "/snap/lxd/36918", False, ("93696", "93696", "0"), "100%",
     ("92M", "92M", "0"), ("96M", "96M", "0"), ("92", "92", "0"), ("843", "843", "0", "100%"), ("843", "843", "0")),
    ("/dev/loop0", "squashfs", "/snap/amazon-ssm-agent/12322", False, ("28544", "28544", "0"), "100%",
     ("28M", "28M", "0"), ("30M", "30M", "0"), ("28", "28", "0"), ("16", "16", "0", "100%"), ("16", "16", "0")),
    ("/dev/loop2", "squashfs", "/snap/core20/2686", False, ("65408", "65408", "0"), "100%",
     ("64M", "64M", "0"), ("67M", "67M", "0"), ("64", "64", "0"), ("11906", "11906", "0", "100%"), ("12K", "12K", "0")),
    ("/dev/loop1", "squashfs", "/snap/core22/2292", False, ("75776", "75776", "0"), "100%",
     ("74M", "74M", "0"), ("78M", "78M", "0"), ("74", "74", "0"), ("11953", "11953", "0", "100%"), ("12K", "12K", "0")),
    ("/dev/loop4", "squashfs", "/snap/snapd/25935", False, ("49280", "49280", "0"), "100%",
     ("49M", "49M", "0"), ("51M", "51M", "0"), ("49", "49", "0"), ("651", "651", "0", "100%"), ("651", "651", "0")),
    ("/dev/nvme0n1p15", "vfat", "/boot/efi", True, ("106832", "6194", "100638"), "6%",
     ("105M", "6.1M", "99M"), ("110M", "6.4M", "104M"), ("105", "7", "99"),
     ("0", "0", "0", "-"), _Z3),
    ("binfmt_misc", "binfmt_misc", "/proc/sys/fs/binfmt_misc", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("tmpfs", "tmpfs", "/run/snapd/ns", False, ("391276", "872", "390404"), "1%",
     ("383M", "872K", "382M"), ("401M", "893k", "400M"), ("383", "1", "382"),
     ("819200", "602", "818598", "1%"), ("800K", "602", "800K")),
    ("nsfs", "nsfs", "/run/snapd/ns/lxd.mnt", False, _Z3, "-", _Z3, _Z3, _Z3, ("0", "0", "0", "-"), _Z3),
    ("tmpfs", "tmpfs", "/run/user/1000", True, ("195636", "4", "195632"), "1%",
     ("192M", "4.0K", "192M"), ("201M", "4.1k", "201M"), ("192", "1", "192"),
     ("48909", "25", "48884", "1%"), ("48K", "25", "48K")),
]

_DF_SHORT = {"a": "all", "h": "human", "H": "si", "i": "inodes", "k": "k", "l": "local",
             "m": "m", "P": "posix", "T": "type"}
_DF_LONG = {"all": "all", "human-readable": "human", "si": "si", "inodes": "inodes",
            "local": "local", "portability": "posix", "print-type": "type", "total": "total"}
_DF_TRY = "Try 'df --help' for more information."  # [real]


def _df_human(kib: int, si: bool = False) -> str:
    """coreutils -h/-H rounding: round up, one decimal below 10."""
    base = 1000 if si else 1024
    val = kib * 1024
    units = ["", "k" if si else "K", "M", "G", "T"]
    i = 0
    while val >= base and i < len(units) - 1:
        val /= base
        i += 1
    if i == 0:
        return str(int(val))
    if val < 10:
        tenths = math.ceil(val * 10 - 1e-9)
        if tenths >= 100:
            return f"{tenths // 10}{units[i]}"
        return f"{tenths / 10:.1f}{units[i]}"
    return f"{math.ceil(val - 1e-9)}{units[i]}"


def _fmt_df_generic(cmdline: str, vfs) -> str | None:
    """df with any combination of -ahHiklmPT, -t/-x TYPE, --total and paths."""
    parsed = text_tools.strip_redirects(cmdline)
    if parsed is None:
        return None
    argv, stderr_hidden = parsed
    out = _df_run(argv, vfs)
    if stderr_hidden and out is not None:
        out = "\n".join(ln for ln in out.split("\n") if not ln.startswith("df: ") and not ln.startswith("Try 'df"))
    return out


def _df_run(argv: list, vfs) -> str | None:
    opts, include, exclude, paths = set(), set(), set(), []
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            paths.extend(argv[i + 1:])
            break
        if tok.startswith("--"):
            name, eq, value = tok[2:].partition("=")
            if name in _DF_LONG:
                opts.add(_DF_LONG[name])
            elif name in ("type", "exclude-type"):
                if not eq:
                    if i + 1 >= len(argv):
                        return f"df: option '--{name}' requires an argument\n{_DF_TRY}"
                    i += 1
                    value = argv[i]
                (include if name == "type" else exclude).add(value)
            else:
                return f"df: unrecognized option '{tok}'\n{_DF_TRY}"  # [real]
        elif tok.startswith("-") and tok != "-":
            j = 1
            while j < len(tok):
                c = tok[j]
                if c in _DF_SHORT:
                    opts.add(_DF_SHORT[c])
                elif c in "tx":
                    value = tok[j + 1:]
                    if not value:
                        if i + 1 >= len(argv):
                            return f"df: option requires an argument -- '{c}'\n{_DF_TRY}"
                        i += 1
                        value = argv[i]
                    (include if c == "t" else exclude).add(value)
                    break
                else:
                    return f"df: invalid option -- '{c}'\n{_DF_TRY}"  # [real]
                j += 1
        else:
            paths.append(tok)
        i += 1

    # Size style: the last of -h/-H/-k/-m wins in real df; order rarely matters here.
    style = "h" if "human" in opts else "H" if "si" in opts else "m" if "m" in opts else "k"
    inodes = "inodes" in opts

    rows, errors = [], []
    if paths:
        for p in paths:
            full = vfs._resolve_path(p)
            d, name, _ = vfs._resolve_file(p)
            exists = vfs._get_dir(full) is not None or (d is not None and name in d.files) \
                or full.startswith(("/proc", "/sys", "/dev"))
            if not exists:
                shown = p if re.fullmatch(r"[\w./:+@%,=-]+", p) else "'" + p.replace("'", "'\\''") + "'"
                errors.append(f"df: {shown}: No such file or directory")  # [real]
                continue
            # The deepest mount point containing the path; on a tie the
            # later mount (the one on top) wins.
            best = None
            for m in _DF_MOUNTS:
                if (m[2] == "/" or full == m[2] or full.startswith(m[2] + "/")) and \
                        (best is None or len(m[2]) >= len(best[2])):
                    best = m
            rows.append(best)
    else:
        rows = [m for m in _DF_MOUNTS if "all" in opts or m[3]]
    rows = [m for m in rows if (not include or m[1] in include) and m[1] not in exclude]

    if inodes:
        head = ["Filesystem"] + (["Type"] if "type" in opts else []) + ["Inodes", "IUsed", "IFree", "IUse%", "Mounted on"]
    else:
        size_h = {"h": "Size", "H": "Size", "m": "1M-blocks", "k": "1024-blocks" if "posix" in opts else "1K-blocks"}[style]
        head = (["Filesystem"] + (["Type"] if "type" in opts else [])
                + [size_h, "Used", "Avail" if style in "hH" else "Available",
                   "Capacity" if "posix" in opts else "Use%", "Mounted on"])

    table = []
    for m in rows:
        if inodes:
            vals = list(m[10]) + [m[9][3]] if style in "hH" else list(m[9])
        else:
            vals = list({"k": m[4], "h": m[6], "H": m[7], "m": m[8]}[style]) + [m[5]]
        table.append([m[0]] + ([m[1]] if "type" in opts else []) + vals + [m[2]])

    if "total" in opts and rows and not inodes:
        def num(x):
            return int(x) if x.isdigit() else 0
        tot = [sum(num(m[4][k]) for m in rows) for k in range(3)]
        pct = f"{-(-tot[1] * 100 // (tot[1] + tot[2]))}%" if tot[1] + tot[2] else "-"
        if style in "hH":
            sizes = [_df_human(t, si=style == "H") if t else "0" for t in tot]
        elif style == "m":
            sizes = [str(-(-t // 1024)) for t in tot]
        else:
            sizes = [str(t) for t in tot]
        table.append(["total"] + (["-"] if "type" in opts else []) + sizes + [pct, "-"])

    out = list(errors)
    if table:
        # coreutils minimum widths: source 14, type 4, numbers 5, Use% 4
        ncols = len(head)
        mins = [14] + ([4] if "type" in opts else []) + [5, 5, 5, 5 if inodes else 4, 0]
        widths = [max(mins[c], len(head[c]), *(len(r[c]) for r in table)) for c in range(ncols)]
        left = {0, 1} if "type" in opts else {0}

        def fmt(r):
            cells = [r[c].ljust(widths[c]) if c in left else r[c].rjust(widths[c]) for c in range(ncols - 1)]
            return " ".join(cells) + " " + r[-1]

        hdr = [head[c].ljust(widths[c]) if c in left or c == ncols - 1 else head[c].rjust(widths[c])
               for c in range(ncols - 1)]
        lines = [" ".join(hdr) + " " + head[-1]] + [fmt(r) for r in table]
        out = lines if not errors else errors + lines
    return "\n".join(out)


def _fmt_free_h():
    """free -h for t3.small (2GB)."""
    return (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:           1.9Gi       210Mi       892Mi       2.0Mi       807Mi       1.5Gi\n"
        "Swap:             0B          0B          0B"
    )


def _fmt_free_m():
    """free -m."""
    return (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:            1910         210         892           2         807        1526\n"
        "Swap:              0           0           0"
    )


def _fmt_free():
    """free (KB)."""
    return (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:         1956368      215300      914024        2752      827044     1562832\n"
        "Swap:              0           0           0"
    )


def _fmt_lsof_i(client_ip, client_port=0):
    """lsof -i showing SSH."""
    port_str = str(client_port) if client_port else "54312"
    return (
        "COMMAND  PID     USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
        "sshd     376     root    3u  IPv4  15234      0t0  TCP *:ssh (LISTEN)\n"
        "sshd     376     root    4u  IPv6  15236      0t0  TCP *:ssh (LISTEN)\n"
        f"sshd     501     root    4u  IPv4  18492      0t0  TCP ip-172-31-37-204:ssh->{client_ip}:{port_str} (ESTABLISHED)\n"
        f"sshd     538  ubuntu    4u  IPv4  18492      0t0  TCP ip-172-31-37-204:ssh->{client_ip}:{port_str} (ESTABLISHED)"
    )


def _fmt_lsof_i_22(client_ip, client_port=0):
    """lsof -i :22."""
    return _fmt_lsof_i(client_ip, client_port)


def _fmt_lsof(client_ip):
    """lsof with no args — needs root."""
    return "lsof: WARNING: can't stat() fuse.lxcfs file system /proc/cpuinfo"


# ===== Generic netstat / ss =====
_NETSTAT_IFACES = 'Kernel Interface table\nIface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\nens5      9001    37126      0      0 0         39223      0      0      0 BMRU\nlo       65536      386      0      0 0           386      0      0      0 LRU'  # [real] `netstat -i` on 22.04
_NETSTAT_IFACES_E = 'Kernel Interface table\nens5: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001\n        inet 172.31.37.204  netmask 255.255.240.0  broadcast 172.31.47.255\n        inet6 fe80::45e:23ff:fe8d:81f1  prefixlen 64  scopeid 0x20<link>\n        ether 06:5e:23:8d:81:f1  txqueuelen 1000  (Ethernet)\n        RX packets 37134  bytes 52137958 (52.1 MB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets 39298  bytes 2244152 (2.2 MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n        RX packets 418  bytes 49189 (49.1 KB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets 418  bytes 49189 (49.1 KB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0'  # [real] `netstat -ie` on 22.04
_NETSTAT_STATS = 'Ip:\n    Forwarding: 2\n    5626 total packets received\n    4 with invalid addresses\n    0 forwarded\n    0 incoming packets discarded\n    5622 incoming packets delivered\n    4217 requests sent out\n    8 outgoing packets dropped\n    OutTransmits: 4217\nIcmp:\n    16 ICMP messages received\n    0 input ICMP message failed\n    ICMP input histogram:\n        destination unreachable: 16\n    16 ICMP messages sent\n    0 ICMP messages failed\n    ICMP output histogram:\n        destination unreachable: 16\nIcmpMsg:'  # [real] `netstat -s` on 22.04
_NETSTAT_STATS_UDP = 'IcmpMsg:\n    InType3: 16\n    OutType3: 16\nUdp:\n    992 packets received\n    16 packets to unknown port received\n    0 packet receive errors\n    1014 packets sent\n    0 receive buffer errors\n    0 send buffer errors\nUdpLite:\nIpExt:\n    InOctets: 50556105\n    OutOctets: 776364\n    InNoECTPkts: 37783\nMPTcpExt:'  # [real] `netstat -su` on 22.04
_NETSTAT_STATS_TCP = 'IcmpMsg:\n    InType3: 16\n    OutType3: 16\nTcp:\n    120 active connection openings\n    5 passive connection openings\n    0 failed connection attempts\n    8 connection resets received\n    1 connections established\n    4638 segments received\n    3344 segments sent out\n    5 segments retransmitted\n    0 bad segments received\n    10 resets sent\nUdpLite:\nTcpExt:\n    16 TCP sockets finished time wait in fast timer\n    15 delayed acks sent\n    232 packet headers predicted\n    502 acknowledgments not containing data payload received\n    430 predicted acknowledgments\n    TCPSackRecovery: 4\n    Detected reordering 2 times using SACK\n    TCPDSACKUndo: 1\n    4 fast retransmits\n    TCPLossProbes: 1\n    TCPBacklogCoalesce: 5\n    TCPDSACKOfoRecv: 1\n    3 connections reset due to unexpected data\n    4 connections reset due to early user close\n    TCPSackMerged: 3\n    TCPSackShiftFallback: 14\n    TCPRcvCoalesce: 812\n    TCPAutoCorking: 16\n    TCPFromZeroWindowAdv: 96\n    TCPToZeroWindowAdv: 96\n    TCPWantZeroWindowAdv: 13\n    TCPOrigDataSent: 1410\n    TCPKeepAlive: 5\n    TCPDelivered: 1522\n    TCPDSACKRecvSegs: 1\nIpExt:\n    InOctets: 50556105\n    OutOctets: 776364\n    InNoECTPkts: 37783\nMPTcpExt:'  # [real] `netstat -st` on 22.04
_NETSTAT_GROUPS = 'IPv6/IPv4 Group Memberships\nInterface       RefCnt Group\n--------------- ------ ---------------------\nlo              1      all-systems.mcast.net\nens5            1      all-systems.mcast.net\nlo              1      ip6-allnodes\nlo              1      ff01::1\nens5            1      ff02::1:ff8d:81f1\nens5            2      ip6-allnodes\nens5            1      ff01::1'  # [real] `netstat -g` on 22.04
_NETSTAT_USAGE_TAIL = "usage: netstat [-vWeenNcCF] [<Af>] -r         netstat {-V|--version|-h|--help}\n       netstat [-vWnNcaeol] [<Socket> ...]\n       netstat { [-vWeenNac] -i | [-cnNe] -M | -s [-6tuw] }\n\n        -r, --route              display routing table\n        -i, --interfaces         display interface table\n        -g, --groups             display multicast group memberships\n        -s, --statistics         display networking statistics (like SNMP)\n        -M, --masquerade         display masqueraded connections\n\n        -v, --verbose            be verbose\n        -W, --wide               don't truncate IP addresses\n        -n, --numeric            don't resolve names\n        --numeric-hosts          don't resolve host names\n        --numeric-ports          don't resolve port names\n        --numeric-users          don't resolve user names\n        -N, --symbolic           resolve hardware names\n        -e, --extend             display other/more information\n        -p, --programs           display PID/Program name for sockets\n        -o, --timers             display timers\n        -c, --continuous         continuous listing\n\n        -l, --listening          display listening server sockets\n        -a, --all                display all sockets (default: connected)\n        -F, --fib                display Forwarding Information Base (default)\n        -C, --cache              display routing cache instead of FIB\n        -Z, --context            display SELinux security context for sockets\n\n  <Socket>={-t|--tcp} {-u|--udp} {-U|--udplite} {-S|--sctp} {-w|--raw}\n           {-x|--unix} --ax25 --ipx --netrom\n  <AF>=Use '-6|-4' or '-A <af>' or '--<af>'; default: inet\n  List of possible address families (which support routing):\n    inet (DARPA Internet) inet6 (IPv6) ax25 (AMPR AX.25) \n    netrom (AMPR NET/ROM) ipx (Novell IPX) ddp (Appletalk DDP) \n    x25 (CCITT X.25) "  # [real] `netstat --fake` on 22.04
_SS_SUMMARY = 'Total: 177\nTCP:   17 (estab 0, closed 2, orphaned 0, timewait 1)\n\nTransport Total     IP        IPv6\nRAW\t  1         0         1        \nUDP\t  17        17        0        \nTCP\t  15        13        2        \nINET\t  33        30        3        \nFRAG\t  0         0         0        '  # [real] `ss -s` on 22.04
_SS_USAGE_TAIL = "Usage: ss [ OPTIONS ]\n       ss [ OPTIONS ] [ FILTER ]\n   -h, --help          this message\n   -V, --version       output version information\n   -n, --numeric       don't resolve service names\n   -r, --resolve       resolve host names\n   -a, --all           display all sockets\n   -l, --listening     display listening sockets\n   -o, --options       show timer information\n   -e, --extended      show detailed socket information\n   -m, --memory        show socket memory usage\n   -p, --processes     show process using socket\n   -i, --info          show internal TCP information\n       --tipcinfo      show internal tipc socket information\n   -s, --summary       show socket usage summary\n       --tos           show tos and priority information\n       --cgroup        show cgroup information\n   -b, --bpf           show bpf filter socket information\n   -E, --events        continually display sockets as they are destroyed\n   -Z, --context       display process SELinux security contexts\n   -z, --contexts      display process and socket SELinux security contexts\n   -N, --net           switch to the specified network namespace name\n\n   -4, --ipv4          display only IP version 4 sockets\n   -6, --ipv6          display only IP version 6 sockets\n   -0, --packet        display PACKET sockets\n   -t, --tcp           display only TCP sockets\n   -M, --mptcp         display only MPTCP sockets\n   -S, --sctp          display only SCTP sockets\n   -u, --udp           display only UDP sockets\n   -d, --dccp          display only DCCP sockets\n   -w, --raw           display only RAW sockets\n   -x, --unix          display only Unix domain sockets\n       --tipc          display only TIPC sockets\n       --vsock         display only vsock sockets\n   -f, --family=FAMILY display sockets of type FAMILY\n       FAMILY := {inet|inet6|link|unix|netlink|vsock|tipc|xdp|help}\n\n   -K, --kill          forcibly close sockets, display what was closed\n   -H, --no-header     Suppress header line\n   -O, --oneline       socket's data printed on a single line\n       --inet-sockopt  show various inet socket options\n\n   -A, --query=QUERY, --socket=QUERY\n       QUERY := {all|inet|tcp|mptcp|udp|raw|unix|unix_dgram|unix_stream|unix_seqpacket|packet|netlink|vsock_stream|vsock_dgram|tipc}[,QUERY]\n\n   -D, --diag=FILE     Dump raw information about TCP sockets to FILE\n   -F, --filter=FILE   read filter information from FILE\n       FILTER := [ state STATE-FILTER ] [ EXPRESSION ]\n       STATE-FILTER := {all|connected|synchronized|bucket|big|TCP-STATES}\n         TCP-STATES := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|closed|close-wait|last-ack|listening|closing}\n          connected := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}\n       synchronized := {established|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}\n             bucket := {syn-recv|time-wait}\n                big := {established|syn-sent|fin-wait-{1,2}|closed|close-wait|last-ack|listening|closing}"  # [real] `ss --invalidflag` on 22.04
# One socket table, consistent with ps (PIDs) and the persona's network.
# The persona user owns none of these processes except the session's sshd
# (538), so -p shows other owners as "-" / nothing, as for a real non-root user.
_SOCK_INODES = {"dns_tcp": 17245, "dns_udp": 17244, "ssh4": 18210, "ssh6": 18221, "session": 7297,
                "chrony4": 16954, "chrony6": 16955}


def _sockets(client_ip: str, client_port: int, username: str) -> list:
    port = client_port or 54312
    return [
        {"proto": "tcp", "fam": 4, "local": ("127.0.0.53", "53"), "peer": ("0.0.0.0", "*"),
         "state": "LISTEN", "sendq": 4096, "pid": 401, "prog": "systemd-resolve", "owner": "systemd-resolve",
         "uid": 101, "fd": 14, "inode": _SOCK_INODES["dns_tcp"], "dev": "lo"},
        {"proto": "tcp", "fam": 4, "local": ("0.0.0.0", "22"), "peer": ("0.0.0.0", "*"),
         "state": "LISTEN", "sendq": 128, "pid": 376, "prog": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
         "owner": "root", "uid": 0, "fd": 3, "inode": _SOCK_INODES["ssh4"]},
        {"proto": "tcp", "fam": 4, "local": ("172.31.37.204", "22"), "peer": (client_ip, str(port)),
         "state": "ESTABLISHED", "sendq": 0, "pid": _SESSION_SSHD_PID, "prog": f"sshd: {username}@pts/0",
         "owner": "root", "uid": 0, "fd": 4, "inode": _SOCK_INODES["session"], "visible": True},
        {"proto": "tcp6", "fam": 6, "local": ("::", "22"), "peer": ("::", "*"),
         "state": "LISTEN", "sendq": 128, "pid": 376, "prog": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
         "owner": "root", "uid": 0, "fd": 4, "inode": _SOCK_INODES["ssh6"]},
        {"proto": "udp", "fam": 4, "local": ("127.0.0.53", "53"), "peer": ("0.0.0.0", "*"),
         "state": "", "sendq": 0, "pid": 401, "prog": "systemd-resolve", "owner": "systemd-resolve",
         "uid": 101, "fd": 13, "inode": _SOCK_INODES["dns_udp"], "dev": "lo"},
        # chronyd's command port, loopback only (the capture shows 127.0.0.1:323)
        {"proto": "udp", "fam": 4, "local": ("127.0.0.1", "323"), "peer": ("0.0.0.0", "*"),
         "state": "", "sendq": 0, "pid": 234, "prog": "chronyd", "owner": "_chrony",
         "uid": 109, "fd": 5, "inode": _SOCK_INODES["chrony4"]},
        {"proto": "udp6", "fam": 6, "local": ("::1", "323"), "peer": ("::", "*"),
         "state": "", "sendq": 0, "pid": 234, "prog": "chronyd", "owner": "_chrony",
         "uid": 109, "fd": 6, "inode": _SOCK_INODES["chrony6"]},
    ]


# (type, state, inode, path, peer inode) — a short slice of a real box's list
_UNIX_SOCKETS = [
    ("STREAM", "LISTENING", 12847, "/run/systemd/private", 0),
    ("STREAM", "LISTENING", 12849, "/run/systemd/journal/stdout", 0),
    ("DGRAM", "", 15751, "/run/systemd/notify", 0),
    ("DGRAM", "CONNECTED", 15778, "/run/systemd/journal/dev-log", 0),
    ("DGRAM", "CONNECTED", 15780, "/run/systemd/journal/socket", 0),
    ("DGRAM", "CONNECTED", 19130, "", 15780),
    ("STREAM", "CONNECTED", 20691, "", 22570),
    ("STREAM", "CONNECTED", 22900, "/run/systemd/journal/stdout", 0),
    ("STREAM", "CONNECTED", 16272, "", 21744),
]

_SERVICES = {"22": "ssh", "53": "domain"}
_HOST_NAMES = {"127.0.0.53": "_localdnsstub", "172.31.37.204": "ip-172-31-37-204.eu-central-1.compute.internal"}  # [verify]
_NETSTAT_NOTE = ("(Not all processes could be identified, non-owned process info\n"
                 " will not be shown, you would have to be root to see it all.)")  # [verify]
_NETSTAT_ROUTES_N = (
    "Kernel IP routing table\n"
    "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n"
    "0.0.0.0         172.31.32.1     0.0.0.0         UG        0 0          0 ens5\n"
    "172.31.0.2      172.31.32.1     255.255.255.255 UGH       0 0          0 ens5\n"
    "172.31.32.0     0.0.0.0         255.255.240.0   U         0 0          0 ens5\n"
    "172.31.32.1     0.0.0.0         255.255.255.255 UH        0 0          0 ens5"
)  # [real] `netstat -rn`
# Without -n, systemd-resolved names the gateway "_gateway".  [verify]
_NETSTAT_ROUTES = (
    "Kernel IP routing table\n"
    "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n"
    "default         _gateway        0.0.0.0         UG        0 0          0 ens5\n"
    "172.31.0.2      _gateway        255.255.255.255 UGH       0 0          0 ens5\n"
    "172.31.32.0     0.0.0.0         255.255.240.0   U         0 0          0 ens5\n"
    "_gateway        0.0.0.0         255.255.255.255 UH        0 0          0 ens5"
)


def _netstat_addr(host: str, port: str, fam: int, numeric: bool) -> str:
    if not numeric:
        host = _HOST_NAMES.get(host, host)
        port = _SERVICES.get(port, port)
    text = f"{host}:{port}"
    if len(text) > 23:  # net-tools shortens the host part to fit the column
        text = host[:23 - len(port) - 1] + ":" + port
    return text


def _fmt_netstat_generic(argv: list, username: str, client_ip: str, client_port: int) -> str | None:
    shorts = set("altuwxnpeorigsWcv46")
    longs = {"all": "a", "listening": "l", "tcp": "t", "udp": "u", "raw": "w", "unix": "x",
             "numeric": "n", "program": "p", "extend": "e", "timers": "o", "route": "r",
             "interfaces": "i", "groups": "g", "statistics": "s", "wide": "W", "continuous": "c",
             "verbose": "v", "inet": "4", "inet6": "6"}
    flags = set()
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("--"):
            name, eq, value = tok[2:].partition("=")
            if name == "protocol":
                if value not in ("inet", "inet6", "unix"):
                    return f"Unknown address family `{value}'."  # [real]
                flags.add({"inet": "4", "inet6": "6", "unix": "x"}[value])
            elif name in longs:
                flags.add(longs[name])
            else:
                return f"netstat: unrecognized option '{tok}'\n{_NETSTAT_USAGE_TAIL}"  # [real]
        elif tok.startswith("-") and len(tok) > 1:
            for c in tok[1:]:
                if c not in shorts:
                    return f"netstat: invalid option -- '{c}'\n{_NETSTAT_USAGE_TAIL}"  # [real]
                flags.add(c)
        elif tok != "-":
            pass  # net-tools ignores stray words
        i += 1

    if "c" in flags:
        return None  # continuous mode (refreshing every second) is not modelled
    numeric = "n" in flags
    if "r" in flags:
        return _NETSTAT_ROUTES_N if numeric else _NETSTAT_ROUTES
    if "i" in flags:
        return _NETSTAT_IFACES_E if "e" in flags else _NETSTAT_IFACES
    if "g" in flags:
        return _NETSTAT_GROUPS
    if "s" in flags:
        if "t" in flags and "u" not in flags:
            return _NETSTAT_STATS_TCP
        if "u" in flags and "t" not in flags:
            return _NETSTAT_STATS_UDP
        return _NETSTAT_STATS

    picked = flags & set("tuwx")
    want_inet = not picked or bool(picked & set("tuw"))
    want_unix = (not picked and not flags & set("46")) or "x" in flags
    if "a" in flags:
        scope, keep = "servers and established", lambda listening: True
    elif "l" in flags:
        scope, keep = "only servers", lambda listening: listening
    else:
        scope, keep = "w/o servers", lambda listening: not listening

    out = []
    if "p" in flags:
        out.append(_NETSTAT_NOTE)
    if want_inet:
        hdr = "Proto Recv-Q Send-Q Local Address           Foreign Address         State      "
        if "e" in flags:
            hdr += " User       Inode     "
        if "p" in flags:
            hdr += " PID/Program name    "
        out += [f"Active Internet connections ({scope})", hdr]
        for s in _sockets(client_ip, client_port, username):
            if picked and not ({"tcp": "t", "tcp6": "t", "udp": "u", "udp6": "u"}[s["proto"]] in picked):
                continue
            if flags & set("46") and not (f"{s['fam']}" in flags):
                continue
            listening = s["state"] in ("LISTEN", "")
            if not keep(listening):
                continue
            row = (f"{s['proto']:<5} {0:>6} {0:>6} "
                   f"{_netstat_addr(*s['local'], s['fam'], numeric):<23} "
                   f"{_netstat_addr(*s['peer'], s['fam'], True):<23} {s['state']:<11}")
            if "e" in flags:
                user = str(s["uid"]) if numeric else s["owner"]
                row += f" {user:<10} {s['inode']:<10}"
            if "p" in flags:
                prog = f"{s['pid']}/{s['prog']}"[:19] if s.get("visible") else "-"
                row += f" {prog:<20}"
            out.append(row)
    if want_unix:
        out.append(f"Active UNIX domain sockets ({scope})")
        out.append("Proto RefCnt Flags       Type       State         I-Node   "
                   + ("PID/Program name    " if "p" in flags else "") + "Path")
        for typ, state, inode, path, _peer in _UNIX_SOCKETS:
            listening = state == "LISTENING"
            if not keep(listening):
                continue
            acc = "[ ACC ]" if listening else "[ ]    "
            refs = 2 if listening or not path else 3
            row = f"unix  {refs:<6} {acc}     {typ:<10} {state:<13} {inode:<8} "
            if "p" in flags:
                row += f"{'-':<20}"
            out.append(row + path)
    return "\n".join(out)  # real net-tools pads every column, trailing spaces included


def _ss_cols(rows: list, netid: bool, procs: bool) -> str:
    """iproute2 ss layout: address right-aligned, port left-aligned, auto widths."""
    head = (["Netid"] if netid else []) + ["State", "Recv-Q", "Send-Q"]
    lw = max(len("Local Address"), *(len(r["laddr"]) for r in rows)) if rows else len("Local Address")
    lp = max(len("Port"), *(len(r["lport"]) for r in rows)) if rows else 4
    pw = max(len("Peer Address"), *(len(r["paddr"]) for r in rows)) if rows else len("Peer Address")
    pp = max(len("Port"), *(len(r["pport"]) for r in rows)) if rows else 4
    widths = [max(len(h), *(len(r["cells"][k]) for r in rows)) if rows else len(h) for k, h in enumerate(head)]
    line = " ".join(h.ljust(w) for h, w in zip(head, widths))
    lines = [f"{line} {'Local Address'.rjust(lw)}:{'Port'.ljust(lp)} {'Peer Address'.rjust(pw)}:{'Port'.ljust(pp)}Process"]
    for r in rows:
        pre = " ".join(c.ljust(w) for c, w in zip(r["cells"], widths))
        lines.append(
            f"{pre} {r['laddr'].rjust(lw)}{r['sep']}{r['lport'].ljust(lp)} "
            f"{r['paddr'].rjust(pw)}{r['sep']}{r['pport'].ljust(pp)}{r['proc'] if procs else ''}".rstrip())
    return "\n".join(lines)


def _fmt_ss_generic(argv: list, username: str, client_ip: str, client_port: int) -> str | None:
    longs = {"tcp": "t", "udp": "u", "unix": "x", "raw": "w", "listening": "l", "all": "a",
             "numeric": "n", "processes": "p", "ipv4": "4", "ipv6": "6", "summary": "s",
             "no-header": "H", "extended": "e", "info": "i", "memory": "m", "options": "o", "resolve": "r"}
    flags, words = set(), []
    for tok in argv[1:]:
        if tok.startswith("--"):
            name = tok[2:].split("=", 1)[0]
            if name not in longs:
                return f"ss: unrecognized option '{tok}'\n{_SS_USAGE_TAIL}"  # [real]
            flags.add(longs[name])
        elif tok.startswith("-") and len(tok) > 1:
            for c in tok[1:]:
                # every short option iproute2 5.15 accepts; the unmodelled ones are ignored
                if c not in "hVnraloempisbEZzN460tMSudwxfKHOADF":
                    return f"ss: invalid option -- '{c}'\n{_SS_USAGE_TAIL}"  # [real]
                flags.add(c)
        else:
            words.append(tok)
    if "h" in flags:
        return _SS_USAGE_TAIL
    if "s" in flags:
        return _SS_SUMMARY
    state_filter = None
    if words:
        if words[0] == "state" and len(words) == 2:
            state_filter = words[1].lower()
        elif words[0].startswith("-") or not words[0].isalpha():
            return (f'Error: an inet prefix is expected rather than "{words[0]}".\n'
                    "Cannot parse dst/src address.")  # [real]
        else:
            return None  # other filter expressions are not modelled

    numeric = "n" in flags
    picked = flags & set("tuxw")
    rows = []
    for s in _sockets(client_ip, client_port, username):
        kind = "tcp" if s["proto"].startswith("tcp") else "udp"
        if picked and kind[0] not in picked:
            continue
        if flags & set("46") and str(s["fam"]) not in flags:
            continue
        listening = s["state"] in ("LISTEN", "")
        state = {"LISTEN": "LISTEN", "ESTABLISHED": "ESTAB", "": "UNCONN"}[s["state"]]
        if state_filter and state_filter not in (state.lower(), s["state"].lower()):
            continue
        if not state_filter and not ("a" in flags or ("l" in flags) == listening):
            continue
        host, port = s["local"]
        laddr = "[::]" if host == "::" else host + (f"%{s['dev']}" if s.get("dev") else "")
        lport = port if numeric else _SERVICES.get(port, port)
        phost, pport = s["peer"]
        rows.append({"cells": [kind, state, "0", str(s["sendq"] if listening else 0)],
                     "laddr": laddr, "lport": lport, "sep": ":",
                     "paddr": "[::]" if phost == "::" else phost, "pport": pport,
                     "proc": f'users:(("sshd",pid={s["pid"]},fd={s["fd"]}))' if s.get("visible") else ""})
    if not picked or "x" in picked:
        if not flags & set("46"):
            for typ, ustate, inode, path, peer in _UNIX_SOCKETS:
                listening = ustate == "LISTENING"
                st = "LISTEN" if listening else "ESTAB"
                if state_filter and state_filter not in (st.lower(), "established" if st == "ESTAB" else ""):
                    continue
                if not state_filter and not ("a" in flags or ("l" in flags) == listening):
                    continue
                rows.append({"cells": ["u_str" if typ == "STREAM" else "u_dgr", st, "0", "0"],
                             "laddr": path or "*", "lport": str(inode), "sep": " ",
                             "paddr": "*", "pport": str(peer), "proc": ""})
    netid = len({r["cells"][0] for r in rows}) > 1 or len(picked) != 1
    if not netid:
        for r in rows:
            r["cells"] = r["cells"][1:]
    out = _ss_cols(rows, netid, "p" in flags)
    if "H" in flags:
        out = "\n".join(out.split("\n")[1:])
    return out


def _fmt_systemctl_status():
    """systemctl status (no args) — unit listing."""
    return (
        "* ip-172-31-37-204\n"
        "    State: running\n"
        "     Jobs: 0 queued\n"
        "   Failed: 0 units\n"
        "    Since: " + FAKE_BOOT_TIME.astimezone(_TZ_EET).strftime("%a %Y-%m-%d %H:%M:%S %Z") + "; " + _fmt_uptime_since_short() + " ago\n"
        "   CGroup: /\n"
        "           |-init.scope\n"
        "           | `-1 /sbin/init\n"
        "           `-system.slice\n"
        "             |-cron.service\n"
        "             | `-382 /usr/sbin/cron -f -P\n"
        "             `-ssh.service\n"
        "               `-376 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"
    )


def _fmt_uptime_since_short():
    """Short uptime like '27 days'."""
    delta = _uptime_delta()
    days = int(delta.total_seconds()) // 86400
    return f"{days} days"


def _fmt_service_status_all():
    """service --status-all."""
    return (
        " [ + ]  chrony\n"
        " [ + ]  cron\n"
        " [ + ]  dbus\n"
        " [ - ]  keyboard-setup.sh\n"
        " [ - ]  kmod\n"
        " [ - ]  procps\n"
        " [ + ]  rsyslog\n"
        " [ + ]  ssh\n"
        " [ + ]  udev\n"
        " [ - ]  ufw"
    )


def _fmt_systemctl_ssh():
    """systemctl status ssh / sshd."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    boot_str = boot_eet.strftime("%a %Y-%m-%d %H:%M:%S %Z")
    days_ago = _fmt_uptime_since_short()
    return (
        "* ssh.service - OpenBSD Secure Shell server\n"
        "     Loaded: loaded (/lib/systemd/system/ssh.service; enabled; vendor preset: enabled)\n"
        "     Active: active (running) since " + boot_str + "; " + days_ago + " ago\n"
        "       Docs: man:sshd(8)\n"
        "             man:sshd_config(5)\n"
        "    Process: 374 ExecStartPre=/usr/sbin/sshd -t (code=exited, status=0/SUCCESS)\n"
        "   Main PID: 376 (sshd)\n"
        "      Tasks: 1 (limit: 2337)\n"
        "     Memory: 3.2M\n"
        "        CPU: 248ms\n"
        "     CGroup: /system.slice/ssh.service\n"
        "             `-376 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"
    )


def _fmt_systemctl_cron():
    """systemctl status cron / crond."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    boot_str = boot_eet.strftime("%a %Y-%m-%d %H:%M:%S %Z")
    days_ago = _fmt_uptime_since_short()
    return (
        "* cron.service - Regular background program processing daemon\n"
        "     Loaded: loaded (/lib/systemd/system/cron.service; enabled; vendor preset: enabled)\n"
        "     Active: active (running) since " + boot_str + "; " + days_ago + " ago\n"
        "       Docs: man:cron(8)\n"
        "   Main PID: 382 (cron)\n"
        "      Tasks: 1 (limit: 2337)\n"
        "     Memory: 1.2M\n"
        "        CPU: 8ms\n"
        "     CGroup: /system.slice/cron.service\n"
        "             `-382 /usr/sbin/cron -f -P"
    )


# ===== Generic systemctl / service =====
# One table of the persona's units. PIDs and command lines must match ps
# (`_fmt_ps_aux`) and netstat (systemd-resolved owns 127.0.0.53:53).
# Anything not listed "could not be found", like a missing package.
#   name: (description, unit file path, enable state, main pid, process, cmdline,
#          tasks, memory, cpu, docs)
_UNITS = {
    "ssh.service": ("OpenBSD Secure Shell server", "/lib/systemd/system/ssh.service", "enabled",
                    376, "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
                    1, "3.2M", "248ms", "man:sshd(8)"),
    "cron.service": ("Regular background program processing daemon", "/lib/systemd/system/cron.service",
                     "enabled", 382, "cron", "/usr/sbin/cron -f -P", 1, "1.2M", "8ms", "man:cron(8)"),
    "systemd-journald.service": ("Journal Service", "/lib/systemd/system/systemd-journald.service",
                                 "static", 102, "systemd-journal", "/lib/systemd/systemd-journald",
                                 1, "9.8M", "1.304s", "man:systemd-journald.service(8)"),
    "systemd-udevd.service": ("Rule-based Manager for Device Events and Files",
                              "/lib/systemd/system/systemd-udevd.service", "static", 131,
                              "systemd-udevd", "/lib/systemd/systemd-udevd", 1, "3.9M", "612ms",
                              "man:systemd-udevd.service(8)"),
    "chrony.service": ("chrony, an NTP client/server", "/lib/systemd/system/chrony.service",
                       "enabled", 234, "chronyd", "/usr/sbin/chronyd -F 1",
                       2, "1.7M", "121ms", "man:chronyd(8) man:chronyc(1) man:chrony.conf(5)"),
    # [verify] memory/CPU not captured; chronyd replaces timesyncd (Malak, 2026-11-11)
    "systemd-resolved.service": ("Network Name Resolution", "/lib/systemd/system/systemd-resolved.service",
                                 "enabled", 401, "systemd-resolve", "/lib/systemd/systemd-resolved",
                                 1, "4.6M", "211ms", "man:systemd-resolved.service(8)"),
    "rsyslog.service": ("System Logging Service", "/lib/systemd/system/rsyslog.service", "enabled",
                        384, "rsyslogd", "/usr/sbin/rsyslogd -n -iNONE", 4, "2.6M", "312ms",
                        "man:rsyslogd(8)"),  # [derived] stock 22.04 unit; memory/CPU values not captured
    "getty@tty1.service": ("Getty on tty1", "/lib/systemd/system/getty@.service", "enabled", 388,
                           "agetty", "/sbin/agetty -o -p -- \\u --noclear tty1 linux",
                           1, "212.0K", "3ms", "man:agetty(8)"),
    # Added 2026-11-11 (Malak; PERSONA_ISSUES 15). Descriptions/paths are the stock units;
    # tasks, memory and CPU are [verify] (not captured). Tasks = processes + pstree threads.
    "dbus.service": ("D-Bus System Message Bus", "/lib/systemd/system/dbus.service", "static",
                     453, "dbus-daemon", _DBUS_CMD, 1, "2.1M", "1.012s", "man:dbus-daemon(1)"),
    "snapd.service": ("Snap Daemon", "/lib/systemd/system/snapd.service", "enabled",
                      457, "snapd", "/usr/lib/snapd/snapd", 9, "41.6M", "21.894s", ""),
    "systemd-logind.service": ("User Login Management", "/lib/systemd/system/systemd-logind.service",
                               "static", 460, "systemd-logind", "/lib/systemd/systemd-logind",
                               1, "1.8M", "1.317s",
                               "man:sd-login(3) man:systemd-logind.service(8) man:logind.conf(5) "
                               "man:org.freedesktop.login1(5)"),
    "snap.amazon-ssm-agent.amazon-ssm-agent.service": (
        "Service for snap application amazon-ssm-agent.amazon-ssm-agent",
        "/etc/systemd/system/snap.amazon-ssm-agent.amazon-ssm-agent.service", "enabled",
        1151, "amazon-ssm-agen", _SSM_DIR + "/amazon-ssm-agent", 17, "39.4M", "3min 35.208s", ""),
}
_UNIT_ALIASES = {"sshd.service": "ssh.service"}
# Other processes in a unit's cgroup (shown under CGroup in `systemctl status`).
_UNIT_CHILDREN = {"chrony.service": [235], "snap.amazon-ssm-agent.amazon-ssm-agent.service": [1166]}
# Socket activation line (systemd 249 prints "TriggeredBy:").  [verify]
_UNIT_TRIGGERS = {"dbus.service": "dbus.socket", "snapd.service": "snapd.socket"}

# Verbs that change state need root; polkit asks for the admin's password
# on the terminal and refuses it. (action id, message)  [verify]
_POLKIT_UNIT_VERBS = {
    "start": "start", "stop": "stop", "restart": "restart", "reload": "reload",
    "try-restart": "restart", "reload-or-restart": "restart", "condrestart": "restart",
    "force-reload": "reload", "kill": "send a UNIX signal to the processes of",
}
_POLKIT_FILE_VERBS = {"enable", "disable", "mask", "unmask", "reenable", "preset", "link", "revert"}
_SYSTEMCTL_UNMODELLED = {
    "show", "cat", "list-timers", "list-sockets", "list-dependencies", "list-jobs",
    "get-default", "help", "edit", "reboot", "poweroff", "halt", "isolate", "set-default",
}
PASSWORD_SENTINEL = "\x00__PASSWORD__\x00"


def _unit_name(arg: str) -> str:
    # systemctl adds ".service" unless the name ends in a unit type
    # (snap.amazon-ssm-agent.amazon-ssm-agent has dots but no type).
    types = ("service", "socket", "target", "timer", "mount", "automount", "swap", "path",
             "slice", "scope", "device")
    name = arg if arg.rsplit(".", 1)[-1] in types and "." in arg else arg + ".service"
    return _UNIT_ALIASES.get(name, name)


def _polkit_refusal(action_id: str, message: str, failure: str) -> str:
    """Password prompt on the terminal (see PASSWORD_SENTINEL), then refusal."""
    return (
        f"==== AUTHENTICATING FOR {action_id} ===\n"
        f"{message}\n"
        "Authenticating as: Ubuntu (ubuntu)\n"
        "Password: " + PASSWORD_SENTINEL +
        "polkit-agent-helper-1: pam_authenticate failed: Authentication failure\n"
        "==== AUTHENTICATION FAILED ===\n"
        f"{failure}"
    )


def _fmt_unit_status(name: str) -> str:
    if name == "ssh.service":
        return _fmt_systemctl_ssh()
    if name == "cron.service":
        return _fmt_systemctl_cron()
    desc, path, enabled, pid, proc, cmd, tasks, mem, cpu, docs = _UNITS[name]
    boot_str = FAKE_BOOT_TIME.astimezone(_TZ_EET).strftime("%a %Y-%m-%d %H:%M:%S %Z")
    preset = "" if enabled == "static" else "; vendor preset: enabled"
    args = {p: a for p, _u, _c, a in _PROCS}
    members = [pid] + _UNIT_CHILDREN.get(name, [])
    cgroup = "\n".join(f"             {'`-' if i == len(members) - 1 else '|-'}{p} {args[p]}"
                       for i, p in enumerate(members))
    trigger = f"TriggeredBy: * {_UNIT_TRIGGERS[name]}\n" if name in _UNIT_TRIGGERS else ""
    return (
        f"* {name} - {desc}\n"
        f"     Loaded: loaded ({path}; {enabled}{preset})\n"
        f"     Active: active (running) since {boot_str}; {_fmt_uptime_since_short()} ago\n"
        f"{trigger}"
        + (f"       Docs: {docs}\n" if docs else "") +
        f"   Main PID: {pid} ({proc})\n"
        f"      Tasks: {tasks} (limit: 2337)\n"
        f"     Memory: {mem}\n"
        f"        CPU: {cpu}\n"
        f"     CGroup: /system.slice/{name}\n"
        f"{cgroup}"
    )


def _fmt_list_units(units: list) -> str:
    if not units:
        return "  UNIT LOAD ACTIVE SUB DESCRIPTION\n0 loaded units listed."  # [real]
    w = max(len("UNIT"), *(len(u) for u in units))
    lines = [f"  {'UNIT':<{w}} LOAD   ACTIVE SUB     DESCRIPTION"]
    lines += [f"  {u:<{w}} loaded active running {_UNITS[u][0]}" for u in units]
    lines += [
        "",
        "LOAD   = Reflects whether the unit definition was properly loaded.",
        "ACTIVE = The high-level unit activation state, i.e. generalization of SUB.",
        "SUB    = The low-level unit activation state, values depend on unit type.",
        f"{len(units)} loaded units listed. Pass --all to see loaded but inactive units, too.",
        "To show all installed unit files use 'systemctl list-unit-files'.",
    ]
    return "\n".join(lines)


def _fmt_list_unit_files(units: list) -> str:
    files = sorted({_UNITS[u][1].rsplit("/", 1)[-1]: _UNITS[u][2] for u in units}.items())
    if not files:
        return "UNIT FILE STATE VENDOR PRESET\n\n0 unit files listed."
    w = max(len("UNIT FILE"), *(len(f) for f, _ in files))
    lines = [f"{'UNIT FILE':<{w}} STATE   VENDOR PRESET"]
    lines += [f"{f:<{w}} {s:<7} {'-' if s == 'static' else 'enabled'}" for f, s in files]
    lines += ["", f"{len(files)} unit files listed."]
    return "\n".join(lines)


def _fmt_systemctl_generic(argv: list) -> str | None:
    """systemctl with any verb / options the exact tables don't pin."""
    opts, words = {}, []
    for tok in argv[1:]:
        if tok.startswith("--"):
            name, _eq, value = tok[2:].partition("=")
            if name not in ("type", "state", "all", "no-pager", "full", "no-legend", "quiet",
                            "lines", "plain", "now", "user", "system", "version", "help"):
                return f"systemctl: unrecognized option '{tok}'"  # [real]
            opts[name] = value
        elif tok.startswith("-") and len(tok) > 1:
            for c in tok[1:]:
                if c not in "atlqn":
                    return f"systemctl: invalid option -- '{c}'"  # [verify]
            opts.setdefault("all" if "a" in tok else "short", "")
        else:
            words.append(tok)
    if "version" in opts or "help" in opts:
        return None

    verb = words[0] if words else "list-units"
    units = [_unit_name(w) for w in words[1:]]
    running = sorted(_UNITS)

    if verb == "list-units":
        state = opts.get("state", "")
        utype = opts.get("type", "")
        sel = [u for u in running if (not utype or u.endswith("." + utype))
               and (not state or state in ("running", "active", "loaded"))]
        return _fmt_list_units(sel)
    if verb == "list-unit-files":
        state = opts.get("state", "")
        utype = opts.get("type", "")
        sel = [u for u in running if (not utype or u.endswith("." + utype))
               and (not state or state == _UNITS[u][2])]
        return _fmt_list_unit_files(sel)
    if verb == "status":
        if not units:
            return _fmt_systemctl_status()
        out = [_fmt_unit_status(u) if u in _UNITS else f"Unit {u} could not be found." for u in units]  # [real]
        return "\n\n".join(out)
    if verb in ("is-active", "is-failed"):
        if not units:
            return "Too few arguments."
        return "\n".join("active" if u in _UNITS else "inactive" for u in units)
    if verb == "is-enabled":
        if not units:
            return "Too few arguments."
        return "\n".join(
            _UNITS[u][2] if u in _UNITS else
            f"Failed to get unit file state for {u}: No such file or directory" for u in units)  # [verify]
    if verb in _POLKIT_UNIT_VERBS:
        if not units:
            return "Too few arguments."
        u = units[0]
        return _polkit_refusal(
            "org.freedesktop.systemd1.manage-units",
            f"Authentication is required to {_POLKIT_UNIT_VERBS[verb]} '{u}'.",
            f"Failed to {verb} {u}: Access denied\n"
            f"See system logs and 'systemctl status {u}' for details.",
        )
    if verb in _POLKIT_FILE_VERBS:
        if not units:
            return "Too few arguments."
        return _polkit_refusal(
            "org.freedesktop.systemd1.manage-unit-files",
            "Authentication is required to manage system service or unit files.",
            f"Failed to {verb} unit: Access denied",
        )
    if verb == "daemon-reload":
        return _polkit_refusal(
            "org.freedesktop.systemd1.reload-daemon",
            "Authentication is required to reload the systemd state.",
            "Failed to reload daemon: Access denied",
        )
    if verb == "list-timers":
        return system_tools.list_timers()
    if verb in _SYSTEMCTL_UNMODELLED:
        return None
    return f"Unknown command verb {verb}."  # [real]


_SERVICE_USAGE = "Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]"  # [real]


def _fmt_service_generic(argv: list) -> str | None:
    """SysV `service NAME ACTION`, forwarded to systemctl like the real script."""
    if len(argv) == 1:
        return _SERVICE_USAGE
    name, action = argv[1], (argv[2] if len(argv) > 2 else "")
    if name == "--status-all":
        return _fmt_service_status_all()
    unit = _unit_name(name)
    if action == "status":
        return _fmt_systemctl_generic(["systemctl", "status", unit])
    if action in ("start", "stop", "restart", "reload", "force-reload", "try-restart"):
        return _fmt_systemctl_generic(["systemctl", action, unit])
    if unit not in _UNITS:
        return f"{name}: unrecognized service"  # [real]
    return None


_JOURNALCTL_FALLBACK = (
    "Feb 28 04:13:22 ip-172-31-37-204 systemd[1]: Starting OpenBSD Secure Shell server...\n"
    "Feb 28 04:13:23 ip-172-31-37-204 sshd[376]: Server listening on 0.0.0.0 port 22.\n"
    "Feb 28 04:13:23 ip-172-31-37-204 sshd[376]: Server listening on :: port 22.\n"
    "Feb 28 04:13:23 ip-172-31-37-204 systemd[1]: Started OpenBSD Secure Shell server.\n"
    "Feb 28 04:13:24 ip-172-31-37-204 systemd[1]: Started Run anacron jobs.\n"
    "Feb 28 04:13:24 ip-172-31-37-204 systemd[1]: Started Daily apt download activities.\n"
    "Feb 28 04:13:25 ip-172-31-37-204 systemd[1]: Reached target Multi-User System.\n"
    "Feb 28 04:13:25 ip-172-31-37-204 systemd[1]: Reached target Graphical Interface.\n"
    "Feb 28 10:38:47 ip-172-31-37-204 CRON[1204]: (root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))\n"
    "Feb 28 10:55:01 ip-172-31-37-204 systemd[1]: Starting Daily apt download activities...\n"
    "Feb 28 10:56:03 ip-172-31-37-204 systemd[1]: Finished Daily apt download activities.\n"
    "Feb 28 14:05:18 ip-172-31-37-204 sshd[1452]: Failed password for invalid user admin from 185.224.128.47 port 43218 ssh2\n"
    "Feb 28 14:05:21 ip-172-31-37-204 sshd[1452]: Failed password for invalid user admin from 185.177.92.134 port 43218 ssh2\n"
    "Feb 28 14:05:24 ip-172-31-37-204 sshd[1452]: Failed password for invalid user admin from 185.191.46.203 port 43218 ssh2\n"
    "Feb 28 16:43:01 ip-172-31-37-204 CRON[1583]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)\n"
    "Feb 28 16:59:42 ip-172-31-37-204 sshd[501]: Accepted password for ubuntu from 10.0.0.5 port 54312 ssh2\n"
    "Feb 28 16:59:42 ip-172-31-37-204 sshd[501]: pam_unix(sshd:session): session opened for user ubuntu(uid=1000) by (uid=0)\n"
    "Feb 28 16:59:42 ip-172-31-37-204 systemd-logind[460]: New session 2 of user ubuntu."
)


def _make_brute_noise(rng):
    """Generate 3 deterministic brute-force noise IPs from a seeded RNG."""
    return [f"185.{rng.randint(100,254)}.{rng.randint(1,254)}.{rng.randint(1,254)}" for _ in range(3)]


def _append_brute_noise(lines, now_eet):
    """Append deterministic brute-force sshd noise entries to *lines*."""
    rng = random.Random(int(FAKE_BOOT_TIME.timestamp()) + 99)
    noise_ips = _make_brute_noise(rng)
    noise_time = now_eet - timedelta(hours=2, minutes=47)
    for ip in noise_ips:
        lines.append(f"{noise_time.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[1452]: Failed password for invalid user admin from {ip} port 43218 ssh2")
        noise_time = noise_time + timedelta(seconds=rng.randint(3, 15))


def _fmt_journalctl(username, client_ip):
    """Last ~20 lines of a realistic systemd journal."""
    try:
        boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
        now_eet = datetime.now(_TZ_EET)
        # Boot-time entries (seconds after boot)
        b = boot_eet
        lines = []
        lines.append(f"{b.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Starting OpenBSD Secure Shell server...")
        b1 = b + timedelta(seconds=1)
        lines.append(f"{b1.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[376]: Server listening on 0.0.0.0 port 22.")
        b2 = b + timedelta(seconds=1)
        lines.append(f"{b2.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[376]: Server listening on :: port 22.")
        b3 = b + timedelta(seconds=1)
        lines.append(f"{b3.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Started OpenBSD Secure Shell server.")
        b4 = b + timedelta(seconds=2)
        lines.append(f"{b4.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Started Run anacron jobs.")
        b5 = b + timedelta(seconds=2)
        lines.append(f"{b5.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Started Daily apt download activities.")
        b6 = b + timedelta(seconds=3)
        lines.append(f"{b6.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Reached target Multi-User System.")
        b7 = b + timedelta(seconds=3)
        lines.append(f"{b7.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Reached target Graphical Interface.")
        # Some cron activity a few hours after boot
        cron1 = b + timedelta(hours=6, minutes=25)
        lines.append(f"{cron1.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 CRON[1204]: (root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))")
        # Daily apt check
        apt1 = b + timedelta(hours=6, minutes=42)
        lines.append(f"{apt1.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Starting Daily apt download activities...")
        apt2 = b + timedelta(hours=6, minutes=43)
        lines.append(f"{apt2.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Finished Daily apt download activities.")
        # Some recent sshd activity (brute-force noise a few hours ago)
        _append_brute_noise(lines, now_eet)
        # Cron near current time
        cron2 = now_eet - timedelta(minutes=17)
        lines.append(f"{cron2.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 CRON[1583]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)")
        # Current attacker login
        login_t = now_eet - timedelta(seconds=30)
        lines.append(f"{login_t.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[501]: Accepted password for {username} from {client_ip} port 54312 ssh2")
        lines.append(f"{login_t.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[501]: pam_unix(sshd:session): session opened for user {username}(uid=1000) by (uid=0)")
        lines.append(f"{login_t.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd-logind[460]: New session 2 of user {username}.")
        # Trim to last 20
        return "\n".join(lines[-20:])
    except Exception as e:
        print(f"[_fmt_journalctl error] {e}", file=sys.stderr)
        return _JOURNALCTL_FALLBACK


def _fmt_journalctl_ssh(username, client_ip):
    """Journal entries filtered to ssh/sshd unit."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    now_eet = datetime.now(_TZ_EET)
    b = boot_eet
    lines = []
    lines.append(f"{b.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Starting OpenBSD Secure Shell server...")
    b1 = b + timedelta(seconds=1)
    lines.append(f"{b1.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[376]: Server listening on 0.0.0.0 port 22.")
    lines.append(f"{b1.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[376]: Server listening on :: port 22.")
    b2 = b + timedelta(seconds=1)
    lines.append(f"{b2.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 systemd[1]: Started OpenBSD Secure Shell server.")
    # Some failed login noise
    _append_brute_noise(lines, now_eet)
    # Current session
    login_t = now_eet - timedelta(seconds=30)
    lines.append(f"{login_t.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[501]: Accepted password for {username} from {client_ip} port 54312 ssh2")
    lines.append(f"{login_t.strftime('%b %d %H:%M:%S')} ip-172-31-37-204 sshd[501]: pam_unix(sshd:session): session opened for user {username}(uid=1000) by (uid=0)")
    return "\n".join(lines)


def _fmt_journalctl_list_boots():
    """journalctl --list-boots — single boot entry."""
    boot_eet = FAKE_BOOT_TIME.astimezone(_TZ_EET)
    now_eet = datetime.now(_TZ_EET)
    boot_str = boot_eet.strftime("%a %Y-%m-%d %H:%M:%S %Z")
    now_str = now_eet.strftime("%a %Y-%m-%d %H:%M:%S %Z")
    boot_id = persona_boot_id()
    return f" 0 {boot_id} {boot_str}--{now_str}"


# Simple static command→response (no computation needed)
_IPINFO_JSON = (
    """{
  "ip": "18.157.152.143",
  "hostname": "ec2-18-157-152-143.eu-central-1.compute.amazonaws.com",
  "city": "Frankfurt am Main",
  "region": "Hesse",
  "country": "DE",
  "loc": "50.1155,8.6842",
  "org": "AS16509 Amazon.com, Inc.",
  "postal": "60306",
  "timezone": "Europe/Berlin",
  "readme": "https://ipinfo.io/missingauth"
}"""
)

_IFCONFIG_ME_ALL = (
    """ip_addr: 18.157.152.143
remote_host: ec2-18-157-152-143.eu-central-1.compute.amazonaws.com
user_agent: curl/7.81.0
port: 57052
language:
referer:
connection:
keep_alive:
method: GET
encoding:
mime: */*
charset:
via: 1.1 google
forwarded: 18.157.152.143,34.160.111.145"""
)

STATIC_RESPONSES = {
    # Public IP lookups
    "curl -s ifconfig.me": "18.157.152.143",
    "curl icanhazip.com": "18.157.152.143",
    "curl ipinfo.io/ip": "18.157.152.143",
    "wget -qO- ifconfig.me": "18.157.152.143",
    "curl checkip.amazonaws.com": "18.157.152.143",
    "curl -s ifconfig.me/all": _IFCONFIG_ME_ALL,
    "curl -s ipinfo.io": _IPINFO_JSON,
    "curl ipinfo.io/json": _IPINFO_JSON,
    # Python / pip
    "python3 --version": "Python 3.10.12",
    "python3 -V": "Python 3.10.12",
    "python --version": "bash: python: command not found",
    "python -V": "bash: python: command not found",
    "pip3 --version": "pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10)",
    "pip --version": "bash: pip: command not found",
    # which
    "which python3": "/usr/bin/python3",
    "which python": "",
    "which pip3": "/usr/bin/pip3",
    "which pip": "",
    "which bash": "/usr/bin/bash",
    "which sh": "/usr/bin/sh",
    "which sudo": "/usr/bin/sudo",
    "which wget": "/usr/bin/wget",
    "which curl": "/usr/bin/curl",
    "which perl": "/usr/bin/perl",
    "which nc": "/usr/bin/nc",
    "which ncat": "/usr/bin/ncat",
    "which netcat": "/usr/bin/nc.openbsd",
}

_IMDS_401 = (
    '<?xml version="1.0" encoding="iso-8859-1"?>\n'
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"\n'
    '\t"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
    '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">\n'
    ' <head>\n'
    '  <title>401 - Unauthorized</title>\n'
    ' </head>\n'
    ' <body>\n'
    '  <h1>401 - Unauthorized</h1>\n'
    ' </body>\n'
    '</html>'
)  # [verify] IMDS 401 body

_IMDS_RESPONSES = {
    "/latest/api/token":                              "AQAAAXNlY3JldFRva2VuRmFrZUV4YW1wbGUx",
    "/latest/meta-data/":                             "ami-id\nami-launch-index\nami-manifest-path\nblock-device-mapping/\nevents/\nhostname\nidentity-credentials/\ninstance-action\ninstance-id\ninstance-life-cycle\ninstance-type\nlocal-hostname\nlocal-ipv4\nmac\nmetrics/\nnetwork/\nplacement/\nprofile\npublic-hostname\npublic-ipv4\npublic-keys/\nreservation-id\nsecurity-groups\nservices/\nsystem",
    "/latest/meta-data/instance-id":                 "i-0a1b2c3d4e5f67890",
    "/latest/meta-data/local-ipv4":                  "172.31.37.204",
    "/latest/meta-data/public-ipv4":                 "18.157.152.143",
    "/latest/meta-data/hostname":                    "ip-172-31-37-204.eu-central-1.compute.internal",
    "/latest/user-data":                             "",
    "/latest/dynamic/instance-identity/document":    '{\n  "accountId" : "123456789012",\n  "architecture" : "x86_64",\n  "availabilityZone" : "eu-central-1b",\n  "billingProducts" : null,\n  "devpayProductCodes" : null,\n  "marketplaceProductCodes" : null,\n  "imageId" : "ami-027066fb16fc18634",\n  "instanceId" : "i-0a1b2c3d4e5f67890",\n  "instanceType" : "t3.small",\n  "kernelId" : null,\n  "pendingTime" : "2026-04-14T19:01:39Z",\n  "privateIp" : "172.31.37.204",\n  "ramdiskId" : null,\n  "region" : "eu-central-1",\n  "version" : "2017-09-30"\n}',
    "/latest/meta-data/iam/security-credentials/":   "",
    "/latest/meta-data/ami-id":                      "ami-027066fb16fc18634",
    "/metadata/instance?api-version=2021-02-01":     "",
}

# FIX 1: Pipe-aware fingerprinting responses — identity-critical commands
# that must not fall through to the generic fallback (would look wrong).
_LSCPU_CPU_LINES = "\n".join(
    line for line in PERSONA_DATA["lscpu"].split("\n")
    if "cpu" in line.lower()
)

_PIPED_RESPONSES = {
    # lscpu pipes
    "lscpu | grep Model name": 'Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz',
    "lscpu | grep 'Model name'": 'Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz',
    'lscpu | grep "Model name"': 'Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz',
    "lscpu | grep -i cpu": _LSCPU_CPU_LINES,
    "lscpu | grep Architecture": "Architecture:                            x86_64",
    "lscpu | grep Hypervisor": """Flags:                                   fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke
Hypervisor vendor:                       KVM
Vulnerability Gather data sampling:      Unknown: Dependent on hypervisor status""",
    "lscpu | grep -i hypervisor": """Flags:                                   fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke
Hypervisor vendor:                       KVM
Vulnerability Gather data sampling:      Unknown: Dependent on hypervisor status""",
    # dmidecode pipes
    "dmidecode | grep -i vendor": """Vendor: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Intel(R) Corporation
	Manufacturer: Not Specified""",
    "dmidecode | grep -i vendor | head -n 1": """Vendor: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Amazon EC2
	Manufacturer: Intel(R) Corporation
	Manufacturer: Not Specified""",
    # lspci pipes
    "lspci | grep -i ethernet": '00:05.0 Ethernet controller: Amazon.com, Inc. Elastic Network Adapter (ENA)',
    # lsblk pipes
    "lsblk | grep disk": 'nvme0n1      259:0    0   20G  0 disk ',
    "lsblk -d | grep -v NAME": 'nvme0n1      259:0    0   20G  0 disk ',
    # lsmod pipes
    "lsmod | grep -i vbox": "",
    "lsmod | grep -i vmw": "",
    "lsmod | grep -i hyperv": "",
    "lsmod | grep -i hv_": "",
    "lsmod | grep ena": 'ena                   151552  0',
    "lsmod | grep nvidia": '',
    "lsmod | grep nvme": '',
    # dmesg pipes
    "dmesg | grep -i virtual": "[    0.012381] Booting paravirtualized kernel on KVM",
    "dmesg | grep irtual": "[    0.012381] Booting paravirtualized kernel on KVM",
    "dmesg | grep -i hypervisor": "[    0.000000] Hypervisor detected: KVM\n[    0.182755] GDS: Unknown: Dependent on hypervisor status",
    "dmesg | grep -i hypervisor | head -1": "[    0.000000] Hypervisor detected: KVM",
    # /proc grep pipes
    "grep MemTotal /proc/meminfo": 'MemTotal:        1956368 kB',
    "grep -i memtotal /proc/meminfo": 'MemTotal:        1956368 kB',
    "grep -c ^processor /proc/cpuinfo": '2',
    "grep 'model name' /proc/cpuinfo | head -1": 'model name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz',
    "grep 'model name' /proc/cpuinfo | head -n 1": 'model name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz',
    "cat /proc/cpuinfo | grep 'model name'": "\n".join(
        line for line in PERSONA_DATA["proc_cpuinfo"].split("\n") if "model name" in line
    ),
    # cat /proc piped through head (for verification)
    "cat /proc/cpuinfo | head -5": "\n".join(PERSONA_DATA["proc_cpuinfo"].split("\n")[:5]),
    "cat /proc/meminfo | head -5": "\n".join(PERSONA_DATA["proc_meminfo"].split("\n")[:5]),
}

# Map of dynamic command strings
DYNAMIC_COMMANDS = {
    # Time-sensitive
    "uptime", "uptime -p", "uptime -s",
    "date", "date -R", "date -u", "date +%s", "date +%Y-%m-%d",
    "date +%H:%M:%S", "date '+%Y-%m-%d %H:%M:%S'", 'date "+%Y-%m-%d %H:%M:%S"',
    "date --iso-8601", "date --iso-8601=seconds",
    "w", "w -h", "w -s",
    "who", "who am i", "who -b",
    "last", "last -n 5", "last -n 10", "last ubuntu", "last root",
    # Process and resource
    "ps", "ps aux", "ps -ef", "ps aux --forest",
    "pstree",
    "df -h", "df -H", "df",
    "free -h", "free -m", "free",
    "lsof", "lsof -i", "lsof -i :22",
    "systemctl status", "service --status-all",
    "systemctl status ssh", "systemctl status sshd", "service ssh status",
    "systemctl status cron",
    "journalctl", "journalctl -xe", "journalctl -n 20", "journalctl --no-pager -n 20",
    "journalctl -u ssh", "journalctl -u sshd", "journalctl --list-boots",
    # Recon (static + history)
    "history", "cat ~/.bash_history",
} | set(STATIC_RESPONSES.keys()) | set(_PIPED_RESPONSES.keys())


def _handle_history(stripped, vfs):
    """Handle history, history N, history -c, history | grep, cat ~/.bash_history."""
    home = vfs._get_dir("/home/ubuntu")
    if not home or ".bash_history" not in home.files:
        return ""
    seed_content = home.contents.get(".bash_history", "")
    seed_lines = [l for l in seed_content.split("\n") if l] if seed_content else []
    # session_history contains the current command as its last entry; exclude it for display
    session_lines = list(getattr(vfs, 'session_history', []))
    if session_lines:
        session_lines = session_lines[:-1]

    # history -c: clear display (set offset past all current lines including current cmd)
    if stripped == "history -c":
        vfs.history_clear_index = len(seed_lines) + len(session_lines) + 1
        return ""

    # cat ~/.bash_history: return only seeded content (real bash only writes history on exit)
    if stripped == "cat ~/.bash_history":
        return "\n".join(seed_lines)

    # Combined list for history display
    all_lines = seed_lines + session_lines

    # Apply history -c offset
    if vfs.history_clear_index > 0:
        all_lines = all_lines[vfs.history_clear_index:]

    # Build numbered list
    numbered = [f"  {i+1:3d}  {l}" for i, l in enumerate(all_lines)]

    # history | grep PATTERN
    if "|" in stripped:
        pipe_cmd = stripped.split("|", 1)[1].strip()
        if pipe_cmd.startswith("grep "):
            pattern = pipe_cmd[5:].strip().strip("'\"")
            return "\n".join(line for line in numbered if pattern in line)

    # history N: show last N entries
    parts = stripped.split()
    if len(parts) == 2 and parts[0] == "history":
        try:
            n = int(parts[1])
            return "\n".join(numbered[-n:])
        except ValueError:
            pass

    # Plain history: show all numbered entries
    return "\n".join(numbered)


_DYNAMIC_DISPATCH = {
    # Time-sensitive
    "uptime":       lambda s, u, c, p: _fmt_uptime(),
    "uptime -p":    lambda s, u, c, p: _fmt_uptime_pretty(),
    "uptime -s":    lambda s, u, c, p: _fmt_uptime_since(),
    "w":            lambda s, u, c, p: _fmt_w(u, c),
    "w -h":         lambda s, u, c, p: _fmt_w_no_header(u, c),
    "w -s":         lambda s, u, c, p: _fmt_w_short(u, c),
    "who":          lambda s, u, c, p: _fmt_who(u, c),
    "who am i":     lambda s, u, c, p: _fmt_who(u, c),
    "who -b":       lambda s, u, c, p: _fmt_who_boot(),
    "last root":    lambda s, u, c, p: _fmt_last_root(),
    "last -n 5":    lambda s, u, c, p: _fmt_last(u, c, count=5),
    "last ubuntu":  lambda s, u, c, p: _fmt_last(u, c, count=5),
    "last -n 10":   lambda s, u, c, p: _fmt_last(u, c, count=10),
    "last":         lambda s, u, c, p: _fmt_last(u, c, count=10),
    # Process listing
    "ps aux":           lambda s, u, c, p: _fmt_ps_aux(u),
    "ps -ef":           lambda s, u, c, p: _fmt_ps_ef(u),
    "ps":               lambda s, u, c, p: _fmt_ps_short(u),
    "ps aux --forest":  lambda s, u, c, p: _fmt_ps_forest(u),
    "pstree":           lambda s, u, c, p: _fmt_pstree(u),
    # Disk and memory
    "df -h":    lambda s, u, c, p: _fmt_df_h(),
    "df -H":    lambda s, u, c, p: _fmt_df_H(),
    "df":       lambda s, u, c, p: _fmt_df(),
    "free -h":  lambda s, u, c, p: _fmt_free_h(),
    "free -m":  lambda s, u, c, p: _fmt_free_m(),
    "free":     lambda s, u, c, p: _fmt_free(),
    # Network
    "lsof -i :22":      lambda s, u, c, p: _fmt_lsof_i_22(c, p),
    "lsof -i":          lambda s, u, c, p: _fmt_lsof_i(c, p),
    "lsof":             lambda s, u, c, p: _fmt_lsof(c),
    # Service/systemctl
    "systemctl status":         lambda s, u, c, p: _fmt_systemctl_status(),
    "service --status-all":     lambda s, u, c, p: _fmt_service_status_all(),
    "systemctl status ssh":     lambda s, u, c, p: _fmt_systemctl_ssh(),
    "systemctl status sshd":    lambda s, u, c, p: _fmt_systemctl_ssh(),
    "service ssh status":       lambda s, u, c, p: _fmt_systemctl_ssh(),
    "systemctl status cron":    lambda s, u, c, p: _fmt_systemctl_cron(),
    # Journalctl
    "journalctl":                   lambda s, u, c, p: _fmt_journalctl(u, c),
    "journalctl -xe":               lambda s, u, c, p: _fmt_journalctl(u, c),
    "journalctl -n 20":             lambda s, u, c, p: _fmt_journalctl(u, c),
    "journalctl --no-pager -n 20":  lambda s, u, c, p: _fmt_journalctl(u, c),
    "journalctl -u ssh":            lambda s, u, c, p: _fmt_journalctl_ssh(u, c),
    "journalctl -u sshd":           lambda s, u, c, p: _fmt_journalctl_ssh(u, c),
    "journalctl --list-boots":      lambda s, u, c, p: _fmt_journalctl_list_boots(),
}


def _get_dynamic_response(cmdline, username, client_ip, vfs, client_port=0):
    """Return dynamic response for time-sensitive, process/resource, and recon commands, or None."""
    stripped = cmdline.strip()

    # ── History commands (variable pipes/args, checked before DYNAMIC_COMMANDS gate) ──
    if stripped == "history" or stripped == "cat ~/.bash_history" or \
       stripped.startswith("history ") or stripped.startswith("history|"):
        _hstages = text_tools.split_pipeline(stripped)
        if _hstages and len(_hstages) > 1:
            # history | any filter: the list flows through the normal pipeline
            _ctx_h = _ctx(username, client_ip, client_port, vfs)
            _res = sys_tools.run_pipeline(_hstages[1:], _ctx_h,
                                          stdin=sys_tools.as_file(_handle_history(_hstages[0], vfs)))
            if _res is not None:
                vfs.last_status, vfs._status_set = _res[1], True
                return _res[0]
        return _handle_history(stripped, vfs)

    # ── IMDS responses (IMDSv2 token, IMDSv2 GET, IMDSv1 GET) ──
    if "169.254.169.254" in stripped:
        if "curl -X PUT" in stripped and "169.254.169.254/latest/api/token" in stripped:
            return _IMDS_RESPONSES.get("/latest/api/token", "")
        # IMDSv2 required (Malak, 2026-11-11): a GET without a token gets HTTP 401.
        # curl prints the body unless -f/--fail is given.  [verify] body text
        if "X-aws-ec2-metadata-token" not in stripped:
            _toks = stripped.split()
            _fail = any(t == "--fail" or (t.startswith("-") and not t.startswith("--") and "f" in t[1:])
                        for t in _toks[1:] if t.startswith("-"))
            if _toks and _toks[0] == "curl" and _fail:
                _silent_err = any(t.startswith("-") and not t.startswith("--") and "s" in t and "S" not in t
                                  for t in _toks[1:])
                vfs.last_status, vfs._status_set = 22, True
                return "" if _silent_err else "curl: (22) The requested URL returned error: 401"
            if _toks and _toks[0] == "curl":
                return _IMDS_401
            return ""
        _imds_idx = stripped.find("169.254.169.254") + len("169.254.169.254")
        _path_end = len(stripped)
        for _delim in (" ", "'", '"'):
            _pos = stripped.find(_delim, _imds_idx)
            if _pos != -1 and _pos < _path_end:
                _path_end = _pos
        _imds_path = stripped[_imds_idx:_path_end]
        return _IMDS_RESPONSES.get(_imds_path, "")

    # ── Generic wget download simulation (pre-gate: arbitrary URLs not in DYNAMIC_COMMANDS) ──
    try:
        _wget_parts = shlex.split(stripped)
    except ValueError:
        _wget_parts = stripped.split()
    if _wget_parts and _wget_parts[0] == "wget":
        if stripped in STATIC_RESPONSES:
            return STATIC_RESPONSES[stripped]
        _wget_url = None
        _wget_invalid_url = None
        _wget_output = None
        _wget_quiet = False
        _wi = 1
        while _wi < len(_wget_parts):
            _tok = _wget_parts[_wi]
            if _tok in ("-q", "--quiet"):
                _wget_quiet = True
            elif _tok in ("-O", "--output-document") and _wi + 1 < len(_wget_parts):
                _wget_output = _wget_parts[_wi + 1]
                _wi += 1
            elif _tok.startswith("--output-document="):
                _wget_output = _tok.split("=", 1)[1]
            elif _tok.startswith("-O") and len(_tok) > 2:
                _wget_output = _tok[2:]
            elif _tok in ("-U", "--user-agent") and _wi + 1 < len(_wget_parts):
                _wi += 1
            elif _tok.startswith("-") and not _tok.startswith("--"):
                _short_flags = _tok[1:]
                if "q" in _short_flags:
                    _wget_quiet = True
                if "O" in _short_flags:
                    _o_idx = _short_flags.find("O")
                    _o_value = _short_flags[_o_idx + 1:]
                    if _o_value:
                        _wget_output = _o_value
                    elif _wi + 1 < len(_wget_parts):
                        _wget_output = _wget_parts[_wi + 1]
                        _wi += 1
            elif any(_tok.startswith(p) for p in ("http://", "https://", "ftp://")):
                _wget_url = _tok
            elif re.match(r'^https?:/[^/]|^ftp:/[^/]', _tok):
                _wget_invalid_url = _tok
            _wi += 1
        if _wget_invalid_url and not _wget_url:
            return f"wget: not a valid URL — '{_wget_invalid_url}'"
        # wget -O - pipes to stdout — fall through to the deterministic fallback
        if _wget_url and _wget_output != "-":
            _log_net_request({"tool": "wget", "url": _wget_url, "output": _wget_output}, client_ip, client_port)
            _after_scheme = _wget_url.split("://", 1)[1] if "://" in _wget_url else _wget_url
            _host_port = _after_scheme.split("/")[0]
            _host = _host_port.split(":")[0]
            if ":" in _host_port:
                try:
                    _port = int(_host_port.split(":", 1)[1])
                except ValueError:
                    return None
            else:
                _port = 443 if _wget_url.startswith("https://") else 80
            _url_path = "/" + "/".join(_after_scheme.split("/")[1:]) if "/" in _after_scheme else "/"
            _url_filename = _url_path.rstrip("/").split("/")[-1] or "index.html"
            _save_path = _wget_output if _wget_output else _url_filename
            _save_display = _save_path
            # Same reachability and body as curl (net_cmds/net_tools); wget 1.21 in
            # a UTF-8 locale quotes names as ‘…’ (gnulib quote(), as xargs does).
            _ts = datetime.now(_TZ_EET).strftime("%Y-%m-%d %H:%M:%S")
            _head = f"--{_ts}--  {_wget_url}\n"
            _ips = net_cmds.resolve(_host)
            if not _ips:
                vfs.last_status, vfs._status_set = 4, True
                return "" if _wget_quiet else (
                    _head + f"Resolving {_host} ({_host})... failed: Name or service not known.\n"
                    f"wget: unable to resolve host address ‘{_host}’")  # [verify]
            _ip = _ips[0]
            _kind = net_cmds._kind(_ip)
            _connect = f"Connecting to {_host} ({_host})|{_ip}|:{_port}... "
            _resolving = "" if _host == _ip else f"Resolving {_host} ({_host})... {', '.join(_ips)}\n"
            if _kind in ("loop", "own", "subnet"):
                vfs.last_status, vfs._status_set = 4, True
                why = "No route to host" if _kind == "subnet" else "Connection refused"
                return "" if _wget_quiet else _head + _resolving + _connect + f"failed: {why}."
            if _kind == "private":
                return ("" if _wget_quiet else _head + _resolving + _connect) + _HANG_SENTINEL
            _hp = (_host + _url_path).rstrip("/")
            _body = _PERSONA_PUBLIC_IP if _hp in net_tools._IP_ECHO else ""
            _size = len(_body)
            _ctype = "text/plain" if _body else "application/octet-stream"
            _werr = _redirect_target_error(_save_path, vfs, username)
            if _werr is None:
                sys_tools.write_file(_ctx(username, client_ip, client_port, vfs), _save_path, _body)
            if _wget_quiet:
                if _werr:
                    vfs.last_status, vfs._status_set = 3, True
                    return f"{_save_display}: {_werr}\n\nCannot write to ‘{_save_display}’ ({_werr})."
                return ""
            _out = (_head + _resolving + _connect + "connected.\n"
                    "HTTP request sent, awaiting response... 200 OK\n"
                    f"Length: {_size} [{_ctype}]\n"
                    f"Saving to: ‘{_save_display}’\n")
            if _werr:
                vfs.last_status, vfs._status_set = 3, True
                return _out + f"\n{_save_display}: {_werr}\n\nCannot write to ‘{_save_display}’ ({_werr})."  # [verify]
            _speed = f"{_size / 0.000011 / 1e6:.2f} MB/s" if _size else "0.00 B/s"
            return (
                _out + "\n"
                f"{_url_filename:<20}100%[===================>] {_size:>7}  --.-KB/s    in 0s      \n"
                "\n"
                f"{_ts} ({_speed}) - ‘{_save_display}’ saved [{_size}/{_size}]"
            )  # [verify] bar layout for an 80-column terminal

    # ── Deterministic nc/ncat/netcat listen simulation (pre-gate) ──
    _nc_parts = stripped.split()
    if _nc_parts and _nc_parts[0] in ("nc", "ncat", "netcat"):
        if stripped in STATIC_RESPONSES:
            return STATIC_RESPONSES[stripped]
        _nc_flags_str = ""
        _nc_port = None
        for _tok in _nc_parts[1:]:
            if _tok.startswith("-") and not _tok.startswith("--"):
                _nc_flags_str += _tok[1:]
            elif _tok.isdigit():
                _nc_port = _tok
        _nc_listen = "l" in _nc_flags_str
        _nc_verbose = "v" in _nc_flags_str
        if _nc_listen and _nc_port:
            _hang = "\x00__HANG__\x00"
            if _nc_verbose:
                return f"Listening on [0.0.0.0] (family 0, port {_nc_port}){_hang}"
            else:
                return _hang

    # ── Normalize curl silent/location flags so "curl -s <url>" == "curl <url>" ──
    _curl_lookup = stripped
    if stripped.startswith("curl "):
        _CURL_BENIGN_FLAGS = {'-s', '-S', '-sS', '-Ss', '-L', '--silent', '--location',
                               '-sL', '-Ls', '-SL', '-LS', '-sSL', '-sLS'}
        _parts = stripped.split()
        _filtered = [_parts[0]] + [p for p in _parts[1:] if p not in _CURL_BENIGN_FLAGS]
        _curl_lookup = ' '.join(_filtered)

    if stripped not in DYNAMIC_COMMANDS and _curl_lookup not in DYNAMIC_COMMANDS:
        # ── Generic emulation for whole command families (anything the exact
        #    tables above don't pin) ──
        _base = _wget_parts[0] if _wget_parts else ""
        if _base == "curl" and text_tools.split_pipeline(stripped) == [stripped]:
            return net_tools.curl(
                stripped, vfs=vfs, username=username, public_ip=_PERSONA_PUBLIC_IP,
                on_request=lambda ev: _log_net_request(ev, client_ip, client_port),
            )
        if _base == "df" and text_tools.split_pipeline(stripped) == [stripped]:
            return _fmt_df_generic(stripped, vfs)
        if _base in ("kill", "pgrep", "pkill", "pidof"):
            _line = _substitute_pids(stripped, username)
            if text_tools.split_pipeline(_line) != [_line]:
                return None
            if _base == "kill":
                return _fmt_kill(_line, username, vfs)
            _pp = text_tools.strip_redirects(_line)
            if _pp is None:
                return None
            _resp = {"pgrep": _fmt_pgrep, "pkill": _fmt_pkill, "pidof": _fmt_pidof}[_base](_pp[0], username)
            if _pp[1]:  # 2>/dev/null hides the tool's own error lines
                _keep = [ln for ln in _resp.split("\n") if not ln.startswith(_base + ":")]
                _resp = "\n".join(_keep)
            return _resp
        if _base in ("netstat", "ss") and text_tools.split_pipeline(stripped) == [stripped]:
            _ns = text_tools.strip_redirects(stripped)
            if _ns is None:
                return None
            _fn = _fmt_netstat_generic if _base == "netstat" else _fmt_ss_generic
            _resp = _fn(_ns[0], username, client_ip, client_port)
            if _resp is not None and _ns[1]:
                # 2>/dev/null hides errors and netstat's "Not all processes" note
                if _resp.startswith((_base + ": ", "Unknown address family", "Error: ")):
                    return ""
                _resp = _resp.replace(_NETSTAT_NOTE + "\n", "")
            return _resp
        if _base in ("systemctl", "service") and text_tools.split_pipeline(stripped) == [stripped]:
            _sc = text_tools.strip_redirects(stripped)
            if _sc is None:
                return None
            _resp = (_fmt_systemctl_generic if _base == "systemctl" else _fmt_service_generic)(_sc[0])
            if _resp is not None and _sc[1] and PASSWORD_SENTINEL not in _resp and \
                    _resp.startswith(("Unit ", "Unknown command", "systemctl: ", "Failed to", "Too few")):
                return ""  # error text went to stderr, which 2>/dev/null hides
            return _resp
        return None

    # ── Static recon responses (simple lookup) ──
    # Try exact command first (preserves -s requirement for specific commands),
    # then fall back to flag-normalized form for other curl variants.
    static = STATIC_RESPONSES.get(stripped)
    if static is None:
        static = STATIC_RESPONSES.get(_curl_lookup)
    if static is not None:
        return static

    # ── Pipe-aware fingerprinting responses ──
    piped = _PIPED_RESPONSES.get(stripped)
    if piped is not None:
        return piped

    # ── date commands (prefix match — can't be in dispatch dict) ──
    if stripped.startswith("date"):
        return _fmt_date(stripped, username)

    # ── Dictionary dispatch for all other dynamic commands ──
    handler = _DYNAMIC_DISPATCH.get(stripped)
    if handler is not None:
        return handler(stripped, username, client_ip, client_port)

    return None


COMMAND_MAP = {
    "uname": "uname",
    "uname -a": "uname_a",
    "uname -r": "uname_r",
    "uname -s": "uname_s",
    "uname -m": "uname_m",
    "uname -v": "uname_v",
    "uname -n": "uname_n",
    "uname -o": "uname_o",
    "uname -sr": "uname_sr",
    "uname -mr": "uname_mr",
    "uname -smr": "uname_smr",
    "uname --all": "uname_all",
    "/bin/uname -a": "bin_uname_a",
    "/usr/bin/uname -a": "usr_bin_uname_a",
    "/bin/uname -smr": "bin_uname_smr",
    "hostname": 'ip-172-31-37-204',
    "hostname -f": "hostname_f",
    "hostname -s": "hostname_s",
    "hostname -I": "hostname_I",
    "hostname -i": "hostname_i",
    "hostname -A": "hostname_A",
    "hostname -d": "hostname_d",
    "whoami": "whoami",
    "clear": "clear",
    "id": "id",
    "id -u": "id_u",
    "id -g": "id_g",
    "id -un": "id_un",
    "id -gn": "id_gn",
    "id -Gn": "id_Gn",
    "cat /etc/os-release": "etc_os_release",
    "cat /etc/lsb-release": "etc_lsb_release",
    "cat /etc/issue": "etc_issue",
    "cat /etc/issue.net": "etc_issue_net",
    "cat /proc/version": "proc_version",
    "cat /proc/1/cgroup": "proc_1_cgroup",
    "cat /proc/self/cgroup": "proc_self_cgroup",
    "cat /proc/swaps": "proc_swaps",
    "cat /etc/hostname": "etc_hostname",
    "cat /etc/hosts": "etc_hosts",
    "cat /etc/passwd": "etc_passwd",
    "cat /etc/group": "etc_group",
    "cat /etc/shells": "etc_shells",
    "cat /etc/resolv.conf": "etc_resolv_conf",
    "cat /etc/ssh/ssh_config": "etc_ssh_ssh_config",
    "cat /proc/sys/kernel/hostname": "proc_sys_kernel_hostname",
    "cat /proc/sys/kernel/osrelease": "proc_sys_kernel_osrelease",
    "cat /proc/sys/kernel/version": "proc_sys_kernel_version",
    "lsb_release -a": "lsb_release_a",
    "lsb_release -d": "lsb_release_d",
    "lsb_release -r": "lsb_release_r",
    "lsb_release -ds": "lsb_release_ds",
    "lsb_release -rs": "lsb_release_rs",
    "arch": "arch",
    "lscpu": """Architecture:                            x86_64
CPU op-mode(s):                          32-bit, 64-bit
Address sizes:                           46 bits physical, 48 bits virtual
Byte Order:                              Little Endian
CPU(s):                                  2
On-line CPU(s) list:                     0,1
Vendor ID:                               GenuineIntel
Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
CPU family:                              6
Model:                                   85
Thread(s) per core:                      2
Core(s) per socket:                      1
Socket(s):                               1
Stepping:                                7
BogoMIPS:                                4999.99
Flags:                                   fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke
Hypervisor vendor:                       KVM
Virtualization type:                     full
L1d cache:                               32 KiB (1 instance)
L1i cache:                               32 KiB (1 instance)
L2 cache:                                1 MiB (1 instance)
L3 cache:                                35.8 MiB (1 instance)
NUMA node(s):                            1
NUMA node0 CPU(s):                       0,1
Vulnerability Gather data sampling:      Unknown: Dependent on hypervisor status
Vulnerability Indirect target selection: Vulnerable
Vulnerability Itlb multihit:             KVM: Mitigation: VMX unsupported
Vulnerability L1tf:                      Mitigation; PTE Inversion
Vulnerability Mds:                       Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown
Vulnerability Meltdown:                  Mitigation; PTI
Vulnerability Mmio stale data:           Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown
Vulnerability Reg file data sampling:    Not affected
Vulnerability Retbleed:                  Vulnerable
Vulnerability Spec rstack overflow:      Not affected
Vulnerability Spec store bypass:         Vulnerable
Vulnerability Spectre v1:                Mitigation; usercopy/swapgs barriers and __user pointer sanitization
Vulnerability Spectre v2:                Mitigation; Retpolines; STIBP disabled; RSB filling; PBRSB-eIBRS Not affected; BHI Retpoline
Vulnerability Srbds:                     Not affected
Vulnerability Tsa:                       Not affected
Vulnerability Tsx async abort:           Not affected
Vulnerability Vmscape:                   Not affected""",
    "nproc": '2',
    "nproc --all": "nproc_all",
    "lastlog": "lastlog",
    "groups": "groups",
    "id root": "id_root",
    "id ubuntu": "id_ubuntu",
    "getent passwd": "getent_passwd",
    "getent group": "getent_group",
    "sudo -l": "sudo_l",
    "sudo -ln": "sudo_ln",
    "sudo -h": "sudo_h",
    "sudo --help": "sudo_h",
    "sudo -k": "sudo_k",
    "sudo -K": "sudo_K",
    "export": "export",
    "sudo -V": "sudo_V",
    "sudo --version": "sudo_version",
    "ifconfig": """ens5: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001
        inet 172.31.37.204  netmask 255.255.240.0  broadcast 172.31.47.255
        inet6 fe80::45e:23ff:fe8d:81f1  prefixlen 64  scopeid 0x20<link>
        ether 06:5e:23:8d:81:f1  txqueuelen 1000  (Ethernet)
        RX packets 37110  bytes 52133964 (52.1 MB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3718  bytes 748370 (748.3 KB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loop  txqueuelen 1000  (Local Loopback)
        RX packets 342  bytes 40097 (40.0 KB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 342  bytes 40097 (40.0 KB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0""",
    "ifconfig -a": "ifconfig_a",
    "ifconfig eth0": "ifconfig_eth0",
    "ifconfig ens5": "ifconfig_ens5",
    "ip addr": "ip_addr",
    "ip addr show": "ip_addr_show",
    "ip addr show ens5": "ip_addr_show_ens5",
    "ip addr show eth0": "ip_addr_show_eth0",
    "ip -4 addr": "ip_4_addr",
    "ip a": "ip_a",
    "ip a show ens5": "ip_addr_show_ens5",
    "ip link": "ip_link",
    "ip link show ens5": "ip_link_show_ens5",
    "ip route": "ip_route",
    "ip route show": "ip_route_show",
    "ip r": "ip_r",
    "ip -4 route": "ip_4_route",
    "ip neigh": "ip_neigh",
    "lspci": """00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma]
00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]
00:01.3 Non-VGA unclassified device: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 08)
00:03.0 VGA compatible controller: Amazon.com, Inc. Device 1111
00:04.0 Non-Volatile memory controller: Amazon.com, Inc. NVMe EBS Controller
00:05.0 Ethernet controller: Amazon.com, Inc. Elastic Network Adapter (ENA)""",
    "lsblk": """NAME         MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS
loop0          7:0    0 27.8M  1 loop /snap/amazon-ssm-agent/12322
loop1          7:1    0   74M  1 loop /snap/core22/2292
loop2          7:2    0 63.8M  1 loop /snap/core20/2686
loop3          7:3    0 91.4M  1 loop /snap/lxd/36918
loop4          7:4    0 48.1M  1 loop /snap/snapd/25935
nvme0n1      259:0    0   20G  0 disk 
├─nvme0n1p1  259:1    0 19.9G  0 part /
├─nvme0n1p14 259:2    0    4M  0 part 
└─nvme0n1p15 259:3    0  106M  0 part /boot/efi""",
    "lsblk -d": "lsblk_d",
    "lsblk -f": "lsblk_f",
    "lsblk -o NAME,SIZE,TYPE,MOUNTPOINT": "lsblk",
    "lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT": "lsblk_f",
    "lsmod": """Module                  Size  Used by
nfnetlink              20480  0
udp_diag               12288  0
raw_diag               12288  0
unix_diag              12288  0
af_packet_diag         12288  0
netlink_diag           12288  0
tcp_diag               12288  0
inet_diag              32768  3 tcp_diag,raw_diag,udp_diag
tls                   155648  0
binfmt_misc            24576  1
nls_iso8859_1          12288  1
ppdev                  24576  0
crct10dif_pclmul       12288  1
crc32_pclmul           12288  0
polyval_clmulni        12288  0
polyval_generic        12288  1 polyval_clmulni
ghash_clmulni_intel    16384  0
sha256_ssse3           32768  0
sha1_ssse3             32768  0
aesni_intel           356352  0
crypto_simd            16384  1 aesni_intel
cryptd                 24576  2 crypto_simd,ghash_clmulni_intel
parport_pc             53248  0
input_leds             12288  0
psmouse               217088  0
parport                73728  2 parport_pc,ppdev
ena                   151552  0
serio_raw              20480  0
dm_multipath           45056  0
scsi_dh_rdac           16384  0
scsi_dh_emc            12288  0
scsi_dh_alua           24576  0
sch_fq_codel           24576  3
nf_conntrack          196608  0
nf_defrag_ipv6         24576  1 nf_conntrack
nf_defrag_ipv4         12288  1 nf_conntrack
libcrc32c              12288  1 nf_conntrack
efi_pstore             12288  0
ip_tables              32768  0
x_tables               65536  1 ip_tables
autofs4                57344  2""",
    "lsusb": "lsusb",
    "lsusb -v": "lsusb_v",
    "lshw": "lshw",
    "lshw -short": "lshw_short",
    "lshw -c storage": "lshw_short",
    "lshw -c network": "lshw_short",
    "env": "env",
    "printenv": "printenv",
    "cat /proc/net/dev": "proc_net_dev",
    "cat /proc/net/arp": "proc_net_arp",
    "cat /proc/net/if_inet6": "proc_net_if_inet6",
    "cat /proc/sys/kernel/domainname": "proc_sys_kernel_domainname",
    "cat /proc/self/exe": "proc_self_exe",
    "cat /proc/self/status": "proc_self_status",
    "cat /proc/cpuinfo": "proc_cpuinfo",
    "/bin/cat /proc/cpuinfo": "proc_cpuinfo",
    "cat /proc/meminfo": "proc_meminfo",
    "cat /proc/net/route": "proc_net_route",
    "cat /proc/self/cgroup": "proc_self_cgroup",
    "cat /proc/swaps": "proc_swaps",
    "cat /etc/login.defs": "etc_login_defs",
    "dmidecode": """# dmidecode 3.3
Getting SMBIOS data from sysfs.
SMBIOS 2.7 present.
13 structures occupying 568 bytes.
Table at 0x7885A000.

Handle 0x0000, DMI type 0, 24 bytes
BIOS Information
	Vendor: Amazon EC2
	Version: 1.0
	Release Date: 10/16/2017
	Address: 0xF0000
	Runtime Size: 64 kB
	ROM Size: 64 kB
	Characteristics:
		PCI is supported
		EDD is supported
		ACPI is supported
		System is a virtual machine
	BIOS Revision: 1.0

Handle 0x0001, DMI type 1, 27 bytes
System Information
	Manufacturer: Amazon EC2
	Product Name: t3.small
	Version: Not Specified
	Serial Number: ec2312cc-637f-b468-ff56-c2b5082d3eb2
	UUID: ec2312cc-637f-b468-ff56-c2b5082d3eb2
	Wake-up Type: Power Switch
	SKU Number: Not Specified
	Family: Not Specified

Handle 0x0002, DMI type 2, 15 bytes
Base Board Information
	Manufacturer: Amazon EC2
	Product Name: Not Specified
	Version: Not Specified
	Serial Number: Not Specified
	Asset Tag: i-0a1b2c3d4e5f67890
	Features: None
	Location In Chassis: Not Specified
	Chassis Handle: 0x0003
	Type: Other
	Contained Object Handles: 0

Handle 0x0003, DMI type 3, 21 bytes
Chassis Information
	Manufacturer: Amazon EC2
	Type: Other
	Lock: Not Present
	Version: Not Specified
	Serial Number: Not Specified
	Asset Tag: Amazon EC2
	Boot-up State: Safe
	Power Supply State: Safe
	Thermal State: Safe
	Security Status: None
	OEM Information: 0x00000000
	Height: Unspecified
	Number Of Power Cords: 1
	Contained Elements: 0

Handle 0x0004, DMI type 4, 42 bytes
Processor Information
	Socket Designation: CPU 0
	Type: Central Processor
	Family: Xeon
	Manufacturer: Intel(R) Corporation
	ID: 57 06 05 00 FF FB EB BF
	Signature: Type 0, Family 6, Model 85, Stepping 7
	Flags:
		FPU (Floating-point unit on-chip)
		VME (Virtual mode extension)
		DE (Debugging extension)
		PSE (Page size extension)
		TSC (Time stamp counter)
		MSR (Model specific registers)
		PAE (Physical address extension)
		MCE (Machine check exception)
		CX8 (CMPXCHG8 instruction supported)
		APIC (On-chip APIC hardware supported)
		SEP (Fast system call)
		MTRR (Memory type range registers)
		PGE (Page global enable)
		MCA (Machine check architecture)
		CMOV (Conditional move instruction supported)
		PAT (Page attribute table)
		PSE-36 (36-bit page size extension)
		CLFSH (CLFLUSH instruction supported)
		DS (Debug store)
		ACPI (ACPI supported)
		MMX (MMX technology supported)
		FXSR (FXSAVE and FXSTOR instructions supported)
		SSE (Streaming SIMD extensions)
		SSE2 (Streaming SIMD extensions 2)
		SS (Self-snoop)
		HTT (Multi-threading)
		TM (Thermal monitor supported)
		PBE (Pending break enabled)
	Version: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
	Voltage: 1.6 V
	External Clock: 100 MHz
	Max Speed: 3500 MHz
	Current Speed: 2500 MHz
	Status: Populated, Enabled
	Upgrade: Socket LGA3647-1
	L1 Cache Handle: 0x0005
	L2 Cache Handle: 0x0006
	L3 Cache Handle: 0x0007
	Serial Number: Not Specified
	Asset Tag: Not Specified
	Part Number: Not Specified
	Core Count: 1
	Core Enabled: 1
	Thread Count: 2
	Characteristics:
		64-bit capable
		Multi-Core
		Hardware Thread
		Execute Protection

Handle 0x0005, DMI type 7, 19 bytes
Cache Information
	Socket Designation: L1-Cache
	Configuration: Enabled, Not Socketed, Level 1
	Operational Mode: Write Back
	Location: Internal
	Installed Size: 1536 kB
	Maximum Size: 1536 kB
	Supported SRAM Types:
		Synchronous
	Installed SRAM Type: Synchronous
	Speed: Unknown
	Error Correction Type: Single-bit ECC
	System Type: Instruction
	Associativity: 8-way Set-associative

Handle 0x0006, DMI type 7, 19 bytes
Cache Information
	Socket Designation: L2-Cache
	Configuration: Enabled, Not Socketed, Level 2
	Operational Mode: Varies With Memory Address
	Location: Internal
	Installed Size: 24 MB
	Maximum Size: 24 MB
	Supported SRAM Types:
		Synchronous
	Installed SRAM Type: Synchronous
	Speed: Unknown
	Error Correction Type: Single-bit ECC
	System Type: Unified
	Associativity: 16-way Set-associative

Handle 0x0007, DMI type 7, 19 bytes
Cache Information
	Socket Designation: L3-Cache
	Configuration: Enabled, Not Socketed, Level 3
	Operational Mode: Varies With Memory Address
	Location: Internal
	Installed Size: 36608 kB
	Maximum Size: 36608 kB
	Supported SRAM Types:
		Synchronous
	Installed SRAM Type: Synchronous
	Speed: Unknown
	Error Correction Type: Single-bit ECC
	System Type: Unified
	Associativity: Fully Associative

Handle 0x0008, DMI type 16, 23 bytes
Physical Memory Array
	Location: System Board Or Motherboard
	Use: System Memory
	Error Correction Type: Unknown
	Maximum Capacity: 2 GB
	Error Information Handle: Not Provided
	Number Of Devices: 1

Handle 0x0009, DMI type 17, 34 bytes
Memory Device
	Array Handle: 0x0008
	Error Information Handle: Not Provided
	Total Width: 72 bits
	Data Width: 64 bits
	Size: 2 GB
	Form Factor: DIMM
	Set: None
	Locator: Not Specified
	Bank Locator: Not Specified
	Type: DDR4
	Type Detail: Static Column Pseudo-static Synchronous Window DRAM
	Speed: 2933 MT/s
	Manufacturer: Not Specified
	Serial Number: Not Specified
	Asset Tag: Not Specified
	Part Number: Not Specified
	Rank: Unknown
	Configured Memory Speed: Unknown

Handle 0x000A, DMI type 19, 31 bytes
Memory Array Mapped Address
	Starting Address: 0x0000000000000000k
	Ending Address: 0x000000007FFFFFFFk
	Range Size: 2 GB
	Physical Array Handle: 0x0008
	Partition Width: 1

Handle 0x000B, DMI type 20, 35 bytes
Memory Device Mapped Address
	Starting Address: 0x0000000000000000k
	Ending Address: 0x000000007FFFFFFFk
	Range Size: 2 GB
	Physical Device Handle: 0x0009
	Memory Array Mapped Address Handle: 0x000A
	Partition Row Position: 1

Handle 0xFEFF, DMI type 127, 4 bytes
End Of Table""",
    "dmidecode -t bios": "dmidecode_bios",
    "dmidecode -t system": "dmidecode_system",
    "dmidecode -t processor": "dmidecode_processor",
    "dmidecode -s system-product-name": "dmidecode_product",
}

def create_session_vfs():
    """Create a fresh VFS instance for a new SSH session."""
    return VirtualFileSystem()


# ===== Phase 4: Unknown-executable deterministic handler =====

# Derived at module load from all deterministic dispatch tables.
# Any command whose base executable is in this set is handled before the
# unknown-executable check, so the check never sees it.
def _build_known_deterministic() -> frozenset:
    bases = set()
    for key in COMMAND_MAP:
        b = extract_base_cmd(key)
        if b:
            bases.add(b)
    for key in STATIC_RESPONSES:
        b = extract_base_cmd(key)
        if b:
            bases.add(b)
    for key in _DYNAMIC_DISPATCH:
        b = extract_base_cmd(key)
        if b:
            bases.add(b)
    # VFS-handled commands
    bases.update({
        "cd", "ls", "pwd", "mkdir", "touch", "rm", "cp", "mv",
        "ln", "cat", "echo", "find", "chmod", "chown",
    })
    # Privilege-simulated commands
    bases.update({"sudo", "su", "passwd"})
    # Whole families answered by the generic handlers in _get_dynamic_response
    bases.update({"curl", "df", "systemctl", "service", "kill", "pgrep", "pkill",
                  "pidof", "netstat", "ss"})
    return frozenset(bases)

_KNOWN_DETERMINISTIC = _build_known_deterministic()
# (the Batch C/D tools join _FALLBACK_BINARIES below)

# Binaries that do NOT exist on this persona (a stock Ubuntu 22.04 EC2 image).
# Always answered with "command not found", whatever the arguments.
# The second group were LLM-simulated before the LLM tier was removed; without
# a model to fake their output they are more convincing as not installed.
_ABSENT_BINARIES = frozenset({
    "python", "pip", "docker", "mysql", "node", "java", "npm",
    "yum", "dnf", "pacman", "nvidia-smi", "kubectl", "traceroute",
    "whois", "locate", "7z", "masscan",
    # attacker / third-party tools not shipped with Ubuntu Server
    "nmap", "ncat", "zmap", "arp-scan", "amicontained", "hashcat", "john",
    "unshadow", "msfconsole", "mysqldump", "psql", "redis-cli",
    # non-Ubuntu or not-installed-by-default tools
    "rpm", "chkconfig", "firewall-cmd", "getenforce", "sestatus",
    "virt-what", "ntpdate", "finger", "cmake", "php", "ruby",
})

# Binaries that exist on the persona but have no full deterministic handler.
# Argument forms not covered by the tables above reach
# _deterministic_fallback() instead of "command not found".
_FALLBACK_BINARIES = frozenset({
    # Package management
    "adduser", "apt-cache", "apt-config", "apt-get", "apt-key",
    "apt", "chage", "dpkg", "dpkg-query", "groupadd", "ldconfig",
    "useradd", "userdel", "usermod",
    # Text processing
    "awk", "cut", "grep", "head", "less", "sed", "tail",
    "xargs",
    # File and archive tools
    "base64", "blkid", "bunzip2", "bzip2", "dir", "du", "fdisk",
    "file", "findmnt", "gzip", "gunzip", "md5sum", "mount",
    "rmdir", "sha1sum", "sha256sum", "shred", "stat", "strings",
    "tar", "umount", "unzip", "xxd", "xz", "unxz", "zip",
    # Editors / pagers
    "nano", "vi",
    # Networking
    "arp", "dig", "dmesg", "ftp", "host", "ifconfig",
    "ip6tables", "iptables", "mtr", "nc", "nft",
    "nslookup", "ping", "ping6", "route", "rsync", "scp", "ssh",
    "sysctl", "tcpdump", "tracepath", "ufw",
    # System monitoring
    "chgrp", "getcap", "iostat", "kill", "lastb", "ltrace",
    "nproc", "pgrep", "pidof", "pkexec", "pkill", "sleep",
    "strace", "systemd-detect-virt",
    # Build / scripting
    "bash", "eval", "exec", "for", "gcc", "install", "make",
    "nsenter", "openssl", "perl",
    "set", "sh", "stty", "timeout", "type", "ulimit",
    # Misc shell builtins / tools
    "command", "unset",
    # Security tooling present on Ubuntu Server
    "aa-status", "capsh", "sudoedit",
    # Shutdown / power
    "shutdown",
    # User/session inspection
    "users",
})

# Batch C/D handlers return None for forms they do not model (ldd on an unknown
# program, update-alternatives --display, diff -r, ...): those reach the fallback.
_FALLBACK_BINARIES = _FALLBACK_BINARIES | frozenset({
    "ldd", "update-alternatives", "systemd-analyze", "resolvectl", "systemd-resolve",
    "cloud-init", "mpstat", "getconf", "locale", "hexdump", "hd", "diff", "b2sum",
    "vmstat", "fuser", "renice", "lsof", "loginctl",
})


USER_SENSITIVE_COMMANDS = {
    "whoami", "id", "id_un", "id_gn", "id_Gn",
    "groups", "lastlog",
    "echo_USER", "echo_HOME", "env", "printenv", "sudo_l", "sudo_ln", "export",
}

_PLACEHOLDER_COMMANDS = {"env", "export", "printenv", "sudo_l", "sudo_ln"}


def get_persona_response(command, username="user", client_ip="0.0.0.0", client_port=0):
    stripped = command.strip()
    label = COMMAND_MAP.get(stripped)
    if label is None:
        return None
    resp = PERSONA_DATA.get(label, label)
    if label in USER_SENSITIVE_COMMANDS:
        if label in _PLACEHOLDER_COMMANDS:
            resp = (resp
                .replace("__USERNAME__", username)
                .replace("__ATTACKER_IP__", client_ip)
                .replace("__ATTACKER_PORT__", str(client_port) if client_port else "54321"))
        else:
            resp = resp.replace("ubuntu", username)
    return resp

def _expand_variables(cmdline: str, vfs, username: str = "ubuntu") -> str:
    """Substitute shell variables with persona values before dispatch."""
    _vars = {
        "HOME":         "/home/ubuntu",
        "USER":         username,
        "LOGNAME":      "ubuntu",
        "HOSTNAME":     "ip-172-31-37-204",
        "SHELL":        "/bin/bash",
        "PATH":         "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin",
        "PWD":          vfs.cwd,
        "OLDPWD":       vfs.oldpwd,
        "TERM":         "xterm-256color",
        "LANG":         "C.UTF-8",   # PERSONA_ISSUES 10.6 (Malak, 2026-11-11)
        "UID":          "1000",
        "EUID":         "1000",
        "GROUPS":       "1000 4 20 24 25 27 29 30 44 46 115 116",
        "PPID":         str(_SESSION_SSHD_PID),  # the shell's parent in ps -ef
        "$":            str(_SESSION_SHELL_PID),
        "BASH_VERSION": "5.1.16(1)-release",
        "BASH":         "/bin/bash",
        "0":            "-bash",
        "PS1":          r'\[\e]0;\u@\h: \w\a\]${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ ',
    }

    _vars["?"] = str(getattr(vfs, "last_status", 0))
    # The login shell's other variables: the persona's environment plus
    # shell-only ones set by bash and ~/.bashrc [derived].
    _base = {}
    for _ln in PERSONA_DATA.get("env", "").split("\n"):
        _k, _sep, _v = _ln.partition("=")
        if _sep and "__" not in _v and _k != "_":
            _base[_k] = _v
    _base.update({
        "HISTFILE": "/home/ubuntu/.bash_history", "HISTSIZE": "1000", "HISTFILESIZE": "2000",
        "HISTCONTROL": "ignoreboth", "IFS": " \t\n", "HOSTTYPE": "x86_64", "OSTYPE": "linux-gnu",
        "MACHTYPE": "x86_64-pc-linux-gnu", "SHLVL": "1", "#": "0", "@": "", "*": "",
        "-": "himBHs", "RANDOM": str(random.randint(0, 32767)),
    })
    _vars = {**_base, **_vars}
    _vars["?"] = str(getattr(vfs, "last_status", 0))
    _vars.update(getattr(vfs, "shell_vars", {}))

    def _replacer(m):
        if m.group(1) is not None:
            return _param_expansion(m.group(1), _vars, vfs)
        return _vars.get(m.group(2), "")   # unset variables expand to nothing

    # Not inside single quotes (awk '{print $1}' keeps its $1), nor after a backslash.
    expanded = _outside_single_quotes(
        cmdline, lambda piece: re.sub(r'(?<!\\)\$\{([^}]+)\}|(?<!\\)\$(\w+|\$|\?|#|@|\*|!)',
                                      _replacer, piece))

    # Quote-aware tilde expansion: ~ or ~/ at a word boundary, not inside quotes
    result = []
    in_single = False
    in_double = False
    i = 0
    while i < len(expanded):
        c = expanded[i]
        if c == "'" and not in_double:
            in_single = not in_single
            result.append(c)
        elif c == '"' and not in_single:
            in_double = not in_double
            result.append(c)
        elif c == '~' and not in_single and not in_double:
            at_word_start = (i == 0 or expanded[i - 1] in (' ', '\t', '=', ':'))
            next_c = expanded[i + 1] if i + 1 < len(expanded) else ''
            if at_word_start and (next_c == '' or next_c == '/' or next_c in (' ', '\t')):
                result.append('/home/ubuntu')
            else:
                result.append(c)
        else:
            result.append(c)
        i += 1

    return "".join(result)


def _outside_single_quotes(text: str, fn) -> str:
    """Apply fn to the parts of text that are not inside '...' (a ' inside
    "..." does not start a quote)."""
    out, buf, i, in_d, n = [], [], 0, False, len(text)

    def flush():
        if buf:
            out.append(fn("".join(buf)))
            buf.clear()
    while i < n:
        c = text[i]
        if c == "\\" and i + 1 < n:
            buf.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not in_d:
            flush()
            j = text.find("'", i + 1)
            j = n - 1 if j == -1 else j
            out.append(text[i:j + 1])
            i = j + 1
            continue
        if c == '"':
            in_d = not in_d
        buf.append(c)
        i += 1
    flush()
    return "".join(out)


_PARAM_MAX = 4096   # longer values skip pattern operations (bounded work)


def _strip_pattern(val: str, pat: str, op: str) -> str:
    if len(val) > _PARAM_MAX:
        return val
    n = len(val)
    if op == "#":
        rng = range(0, n + 1)
    elif op == "##":
        rng = range(n, -1, -1)
    elif op == "%":
        rng = range(n, -1, -1)
    else:  # %%
        rng = range(0, n + 1)
    for i in rng:
        if op in ("#", "##") and fnmatch.fnmatchcase(val[:i], pat):
            return val[i:]
        if op in ("%", "%%") and fnmatch.fnmatchcase(val[i:], pat):
            return val[:i]
    return val


def _param_expansion(expr: str, variables: dict, vfs) -> str:
    """${...}: ${#v}, ${v:-w} ${v-w} ${v:=w} ${v:+w} ${v:?w}, ${v#p} ${v##p}
    ${v%p} ${v%%p}, ${v/p/r} ${v//p/r}, ${v:off:len}, ${v^^} ${v,,}."""
    def sub(word):
        return re.sub(r'(?<!\\)\$\{([^}]+)\}|(?<!\\)\$(\w+|\$|\?|#|@|\*|!)',
                      lambda m: _param_expansion(m.group(1), variables, vfs) if m.group(1) is not None
                      else variables.get(m.group(2), ""), word).strip("\"'")
    m = re.fullmatch(r"#(\w+|[@*])", expr)
    if m:
        return str(len(variables.get(m.group(1), "")))
    m = re.match(r"^(\w+|[@*#?$!-])(.*)$", expr, re.S)
    if not m:
        return ""
    name, op = m.groups()
    val = variables.get(name)
    if not op:
        return val or ""
    for o in (":-", ":=", ":+", ":?", "-", "=", "+", "?"):
        if op.startswith(o):
            word = op[len(o):]
            empty = val is None or (o.startswith(":") and val == "")
            if o in (":-", "-"):
                return sub(word) if empty else val
            if o in (":=", "="):
                if empty:
                    val = sub(word)
                    vfs.shell_vars[name] = val
                return val
            if o in (":+", "+"):
                return "" if empty else sub(word)
            return val or ""
    val = val or ""
    for o in ("##", "#", "%%", "%"):
        if op.startswith(o):
            return _strip_pattern(val, sub(op[len(o):]), o)
    if op.startswith("/"):
        body = op[1:]
        every = body.startswith("/")
        body = body[1:] if every or body[:1] in "#%" else body
        anchor = op[1] if op[1:2] in "#%" else ""
        pat, _s, rep = body.partition("/")
        pat, rep = sub(pat), sub(rep)
        if not pat or len(val) > _PARAM_MAX:
            return val
        rx = fnmatch.translate(pat)[4:-3] if fnmatch.translate(pat).startswith("(?s:") else re.escape(pat)
        if anchor == "#":
            rx = "^(?:" + rx + ")"
        elif anchor == "%":
            rx = "(?:" + rx + ")$"
        try:
            return re.sub(rx, lambda _m: rep, val, count=0 if every else 1)
        except re.error:
            return val
    if op in ("^^", ",,", "^", ","):
        if op == "^^":
            return val.upper()
        if op == ",,":
            return val.lower()
        return (val[:1].upper() if op == "^" else val[:1].lower()) + val[1:]
    m = re.fullmatch(r":\s*(-?\d+)(?::\s*(-?\d+))?", op)
    if m:
        off = int(m.group(1))
        off = max(len(val) + off, 0) if off < 0 else off
        if m.group(2) is None:
            return val[off:]
        ln = int(m.group(2))
        end = len(val) + ln if ln < 0 else off + ln
        return val[off:end]
    return ""


def parse_command(cmdline: str) -> dict | None:
    """
    Parse a command line into base command, flags, and positional arguments.
    Returns None for empty or unparseable input.
    """
    cmdline = cmdline.strip()
    if not cmdline:
        return None

    try:
        parts = shlex.split(cmdline)
    except ValueError:
        return None

    base = parts[0]
    flags = []
    args = []

    for token in parts[1:]:
        if token.startswith("--"):
            flags.append(token)
        elif token.startswith("-") and len(token) > 2:
            # Expand combined short flags: -la → ["-l", "-a"]
            for ch in token[1:]:
                flags.append(f"-{ch}")
        elif token.startswith("-") and len(token) == 2:
            flags.append(token)
        else:
            args.append(token)

    return {"base": base, "flags": flags, "args": args, "raw": cmdline}


_PERMISSION_DENIED_FILES = {
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
    "/etc/sudoers", "/etc/sudoers.d", "/etc/.pwd.lock",
    "/var/log/auth.log", "/var/log/syslog", "/var/log/kern.log",
    "/var/log/btmp",
    "/root/.bash_history", "/root/.ssh/authorized_keys", "/root/.ssh/id_rsa",
    # root-readable-only files added to the VFS (deny on read AND on invocation
    # so they never cat to a misleading blank)
    "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
    "/var/backups/shadow.bak", "/var/backups/gshadow.bak",
}

_UNKNOWN_CMD_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "unknown_commands.log")


_FALLBACK_CMD_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "fallback_commands.log")

# URLs the attacker tried to fetch with curl/wget. A separate downloader
# (outside the honeypot, never executing anything) will pick these up; the
# honeypot itself makes no outbound connection.
_NET_REQUEST_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "download_requests.log")

# Must match the public IP the persona reports everywhere else.
_PERSONA_PUBLIC_IP = "18.157.152.143"


def _log_net_request(event: dict, client_ip: str, client_port: int) -> None:
    """Append one JSONL record per outbound fetch the attacker attempted."""
    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "client_ip": client_ip,
        "client_port": client_port,
        **event,
    }
    try:
        os.makedirs(os.path.dirname(_NET_REQUEST_LOG), exist_ok=True)
        with open(_NET_REQUEST_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    except OSError:
        pass  # logging failure must never affect the honeypot response


def _log_unknown_command(raw: str, base: str, client_ip: str, client_port: int, log_path: str = _UNKNOWN_CMD_LOG) -> None:
    """Append a JSONL record to unknown_commands.log (Phase 5a — minimal in-process log)."""
    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "client_ip": client_ip,
        "client_port": client_port,
        "raw": raw,
        "base": base,
    }
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    except OSError:
        pass  # logging failure must never affect the honeypot response


# ===== Deterministic fallback (replaces the removed LLM tier) =====
# Reached only after every deterministic table missed. Policy:
#   1. Root-only tools run as the non-root session user -> fixed permission error.
#   2. Anything else -> empty output, like a command that succeeded silently.
# ("command not found" for absent binaries is decided earlier, in the
# unknown-executable check.) Each hit is logged to logs/fallback_commands.log
# so the most frequent commands can get a real handler later.
#
# The error strings follow Ubuntu 22.04 for a non-root user; verify each one
# against a real 22.04 VM before relying on them.
_APT_LOCK_ERROR = (
    "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
    "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?"
)
_APT_UPDATE_ERROR = (
    "Reading package lists... Done\n"
    "E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\n"
    "E: Unable to lock directory /var/lib/apt/lists/\n"
    "W: Problem unlinking the file /var/cache/apt/pkgcache.bin - RemoveCaches (13: Permission denied)\n"
    "W: Problem unlinking the file /var/cache/apt/srcpkgcache.bin - RemoveCaches (13: Permission denied)"
)
_APT_LOCKING_SUBCOMMANDS = {
    "install", "remove", "purge", "upgrade", "full-upgrade",
    "dist-upgrade", "autoremove", "reinstall",
}

_ROOT_ONLY_ERRORS = {
    "useradd": "useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.",
    "userdel": "userdel: Permission denied.\nuserdel: cannot lock /etc/passwd; try again later.",
    "usermod": "usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.",
    "groupadd": "groupadd: Permission denied.\ngroupadd: cannot lock /etc/group; try again later.",
    "adduser": "adduser: Only root may add a user or group to the system.",
    "iptables": "iptables v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)",
    "ip6tables": "ip6tables v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)",
    "ufw": "ERROR: You need to be root to run this script",
    "tcpdump": "tcpdump: ens5: You don't have permission to capture on that device\n(socket: Operation not permitted)",
    "dmesg": "dmesg: read kernel buffer failed: Operation not permitted",
    "lastb": "lastb: cannot open /var/log/btmp: Permission denied",
}


def _deterministic_fallback(cmdline: str, client_ip: str, client_port: int) -> str:
    """Fixed response for a command no specific handler covers. Never returns None."""
    base = extract_base_cmd(cmdline) or ""
    _log_unknown_command(cmdline, base, client_ip, client_port, log_path=_FALLBACK_CMD_LOG)

    response = ""
    if base in ("apt", "apt-get"):
        try:
            tokens = shlex.split(cmdline)
        except ValueError:
            tokens = []
        sub = next((t for t in tokens[1:] if not t.startswith("-")), "")
        if sub == "update":
            response = _APT_UPDATE_ERROR
        elif sub in _APT_LOCKING_SUBCOMMANDS:
            response = _APT_LOCK_ERROR
    elif base in _ROOT_ONLY_ERRORS:
        response = _ROOT_ONLY_ERRORS[base]

    # All fallback responses are stderr-style errors; hide them like bash would.
    if response and _stderr_redirected_to_devnull(cmdline):
        return ""
    return response


def _stderr_redirected_to_devnull(cmdline: str) -> bool:
    """Best-effort check for shell forms that hide stderr command-not-found output."""
    return bool(
        re.search(r'(^|\s)(?:2>>?|&>)\s*/dev/null\b', cmdline)
        or re.search(r'(^|\s)>+\s*/dev/null\b.*(^|\s)2>&1\b', cmdline)
    )


def _split_command_sequence(cmdline: str) -> list | None:
    """Split cmdline on unquoted ;, && and || separators.

    Returns [(operator_before_part, part), ...] (None for the first part),
    or None when there is no separator.
    """
    parts = []
    ops = [None]
    current = []
    in_single = False
    in_double = False
    i = 0
    depth = 0  # inside ( ... ) or $( ... ): separators belong to the group
    has_separator = False
    in_cond = False  # inside [[ ... ]]: && and || are part of the test
    bg = [False]
    while i < len(cmdline):
        c = cmdline[i]
        if not in_single and not in_double and not depth:
            at_word = i == 0 or cmdline[i - 1] in " \t;&|("
            if not in_cond and cmdline.startswith("[[", i) and at_word:
                in_cond = True
            elif in_cond and cmdline.startswith("]]", i):
                in_cond = False
        if in_cond and c in ";&|" and not in_single and not in_double:
            current.append(c)
            i += 1
            continue
        if c in "()" and not in_single and not in_double:
            depth = depth + 1 if c == "(" else max(depth - 1, 0)
            current.append(c)
        elif depth:
            if c == "\\" and i + 1 < len(cmdline):
                current.append(cmdline[i:i + 2])
                i += 2
                continue
            if c == "'" or c == '"':
                q = cmdline.find(c, i + 1)
                q = len(cmdline) - 1 if q == -1 else q
                current.append(cmdline[i:q + 1])
                i = q + 1
                continue
            current.append(c)
        elif c == "'" and not in_double:
            in_single = not in_single
            current.append(c)
        elif c == '"' and not in_single:
            in_double = not in_double
            current.append(c)
        elif c == '\\' and not in_single and i + 1 < len(cmdline):
            current.append(c)
            current.append(cmdline[i + 1])
            i += 2
            continue
        elif c == ';' and not in_single and not in_double:
            has_separator = True
            parts.append("".join(current).strip())
            ops.append(";")
            bg.append(False)
            current = []
            i += 1
            continue
        elif (c in '&|' and not in_single and not in_double
              and i + 1 < len(cmdline) and cmdline[i + 1] == c):
            has_separator = True
            parts.append("".join(current).strip())
            ops.append(c * 2)
            bg.append(False)
            current = []
            i += 2
            continue
        elif (c == '&' and not in_single and not in_double
              and not (i > 0 and cmdline[i - 1] in "<>|")
              and not (i + 1 < len(cmdline) and cmdline[i + 1] == ">")):
            # `cmd &`: a background job; the next command follows at once
            has_separator = True
            parts.append("".join(current).strip())
            bg[-1] = True
            ops.append(";")
            bg.append(False)
            current = []
            i += 1
            continue
        else:
            current.append(c)
        i += 1
    parts.append("".join(current).strip())
    if not has_separator:
        return None
    return [(op, p, b) for op, p, b in zip(ops, parts, bg) if p]


# File commands whose unquoted wildcard arguments are expanded shell-style.
# Scoped deliberately: fallback-bound and security-guard paths are never touched.
_GLOB_COMMANDS = {"ls", "cat", "rm", "cp", "mv", "echo", "find", "grep", "head", "tail", "wc"}


def _glob_tokenize(cmdline: str) -> list:
    """Split a command line into tokens, tracking quoting per token.

    Each token is {"raw": original substring incl. quotes, "text": unquoted
    text, "quoted": whether any part was quoted}. Lets us expand only unquoted
    wildcard tokens while leaving quoted patterns (e.g. find -name "*.py") intact.
    """
    tokens = []
    raw, text = [], []
    quoted = started = False
    in_single = in_double = False
    i, n = 0, len(cmdline)

    def flush():
        nonlocal raw, text, quoted, started
        if started:
            tokens.append({"raw": "".join(raw), "text": "".join(text), "quoted": quoted})
        raw, text, quoted, started = [], [], False, False

    while i < n:
        c = cmdline[i]
        if c == "'" and not in_double:
            in_single = not in_single
            quoted = started = True
            raw.append(c)
        elif c == '"' and not in_single:
            in_double = not in_double
            quoted = started = True
            raw.append(c)
        elif c == "\\" and not in_single and i + 1 < n:
            raw.append(c)
            raw.append(cmdline[i + 1])
            text.append(cmdline[i + 1])
            started = True
            i += 2
            continue
        elif c.isspace() and not in_single and not in_double:
            flush()
        else:
            raw.append(c)
            text.append(c)
            started = True
        i += 1
    flush()
    return tokens


def _expand_globs(cmdline: str, vfs) -> str:
    """Expand unquoted filename globs for shell-style file commands.

    Mirrors the shell: only unquoted tokens containing *, ? or [ are expanded,
    against the VFS relative to cwd; a token with no match is left literal
    (no nullglob). A command line with no wildcard character, or whose base is
    not a file command, is returned unchanged — so all other behaviour is a
    provable no-op.
    """
    if not any(ch in cmdline for ch in "*?["):
        return cmdline
    toks = _glob_tokenize(cmdline)
    if not toks or toks[0]["text"] not in _GLOB_COMMANDS:
        return cmdline
    out = [toks[0]["raw"]]
    for t in toks[1:]:
        if (not t["quoted"]) and any(ch in t["text"] for ch in "*?["):
            matches = vfs.glob(t["text"])
            out.extend(matches if matches else [t["raw"]])
        else:
            out.append(t["raw"])
    return " ".join(out)


# ===== Text tools over the VFS =====
_HANG_SENTINEL = "\x00__HANG__\x00"


def _text_source(vfs, username: str, client_ip: str, client_port: int) -> "text_tools.FileSource":
    """FileSource that applies the same read rules as `cat` in this module."""
    def denied(full: str) -> bool:
        return (full in _PERMISSION_DENIED_FILES or full in ("/root", "/lost+found")
                or full.startswith("/root/"))

    def special(full: str):
        # Files the VFS does not hold (e.g. /proc/*) but `cat` answers from the persona.
        d, name, _ = vfs._resolve_file(full)
        if d is not None and name in d.files:
            return None
        return get_persona_response("cat " + full, username, client_ip, client_port)

    return text_tools.FileSource(vfs, denied, special)


def _append_grep_process(ps_out: str, ps_cmd: str, grep_argv: list) -> str:
    """Real `ps ... | grep x` also lists the grep process itself; add that row."""
    lines = ps_out.split("\n")
    last = lines[-1]
    if not last.endswith(ps_cmd):
        return ps_out
    row = last[:-len(ps_cmd)]
    row = re.sub(r"^(\S+\s+)(\d+)",
                 lambda m: m.group(1) + str(int(m.group(2)) + 1).rjust(len(m.group(2))),
                 row, count=1)
    row = row.replace(" R+ ", " S+ ")
    shown = [grep_argv[0], "--color=auto"] + grep_argv[1:]
    return ps_out + "\n" + row + " ".join(shown)


def _run_text_pipeline(cmdline: str, username: str, client_ip: str, client_port: int, *, vfs, in_chain: bool) -> str | None:
    """Answer grep/head/tail/wc, alone or at the end of a pipeline.

    Returns None when the command line is not of that shape, so the normal
    routing continues. The first stage of a pipeline may be any command; its
    output comes from the regular deterministic routing.
    """
    stages = text_tools.split_pipeline(cmdline)
    if stages is None:
        return None
    first_base = extract_base_cmd(stages[0])
    if len(stages) > 1 and first_base != "ps" and first_base in sys_tools.HANDLERS:
        return None  # sys_tools.run_pipeline keeps the first stage's stderr out of the pipe
    parsed = [text_tools.strip_redirects(st) for st in stages]
    if any(p is None or not p[0] for p in parsed):
        return None
    first_argv, first_hidden = parsed[0]
    first_is_tool = first_argv[0] in text_tools.TEXT_TOOLS
    filters_ok = all(
        argv[0] in text_tools.TEXT_TOOLS or (argv[0] == "cat" and all(a == "-" for a in argv[1:]))
        for argv, _ in parsed[1:]
    )
    if not filters_ok or (len(stages) == 1 and not first_is_tool):
        return None

    fs = _text_source(vfs, username, client_ip, client_port)
    errors = []
    if first_is_tool:
        res = text_tools.run(first_argv, None, fs)
        if res.hang:
            # No file operand: the tool waits on the terminal until Ctrl+C.
            shown = "\n".join(res.out) if len(stages) == 1 else ""
            return shown if in_chain else shown + _HANG_SENTINEL
        data, stage_err = "\n".join(res.out), res.err
    else:
        _snap, data = update_state_and_snapshot(
            stages[0], username, client_ip, client_port, vfs=vfs, _record_history=False, _in_chain=in_chain
        )
        if data.endswith(_HANG_SENTINEL):
            return data
        stage_err = []
        # Error text from the first command goes to stderr, not into the pipe
        # (unless the stage sends stderr into the pipe with 2>&1).
        if "2>&1" in stages[0].split():
            pass
        elif data.startswith(("bash: ", first_argv[0] + ": ")):
            stage_err, data = [data], ""
        elif first_argv[0] == "ps" and parsed[1][0][0] in ("grep", "egrep", "fgrep"):
            data = _append_grep_process(data, stages[0], parsed[1][0])
    if not first_hidden:
        errors.extend(stage_err)

    last = res if first_is_tool else None
    for argv, hidden in parsed[1:]:
        if argv[0] == "cat":
            continue
        res = last = text_tools.run(argv, data, fs)
        if not hidden:
            errors.extend(res.err)
        data = "\n".join(res.out)
    if last is not None:
        # exit status of the pipeline = status of its last tool ($?, && and ||)
        vfs.last_status = last.status if last.status is not None else (0 if data else 1)
        vfs._status_set = True
    return "\n".join(errors + ([data] if data else []))


def update_state_and_snapshot(cmdline: str, username: str = "user", client_ip: str = "0.0.0.0", client_port: int = 0, *, vfs, _record_history: bool = True, _in_chain: bool = False) -> tuple[dict, str]:
    """
    Parse the command, update the virtual filesystem if it is a
    filesystem command, and return (snapshot, response).

    The response is always a string built by deterministic code. Commands
    that no specific handler covers go to _deterministic_fallback().
    Sets vfs.last_status ($?) for &&, || and $?.
    """
    cmdline = cmdline.strip()
    if not cmdline:
        return vfs.snapshot(), ""
    if _record_history:
        # Live session commands (not written to the .bash_history file)
        vfs.session_history.append(cmdline)

    # if/while/until/for/case/{ }/functions (compound.py); leaves come back here
    if compound.wants(cmdline, compound.functions(vfs)):
        text = compound.run(cmdline, _compound_env(username, client_ip, client_port, vfs))
        return vfs.snapshot(), text

    # Quote-aware command sequence detection (; && ||)
    _chain_parts = _split_command_sequence(cmdline)
    if _chain_parts is not None:
        combined_output = []
        status = 0
        _alone = len(_chain_parts) == 1
        for op, part, background in _chain_parts:
            if (op == "&&" and status != 0) or (op == "||" and status == 0):
                continue
            _wait_before = getattr(vfs, "wait_seconds", 0.0)
            _snap, result = update_state_and_snapshot(
                part, username, client_ip, client_port, vfs=vfs, _record_history=False,
                _in_chain=not (_alone and background)
            )
            status = vfs.last_status
            if background:
                vfs.wait_seconds = _wait_before   # `sleep 5 &` does not block the prompt
                _bctx = _ctx(username, client_ip, client_port, vfs)
                result = shell_builtins.start_job(
                    vfs, part, result, status, lambda p: sys_tools.exists(_bctx, p))
                status = vfs.last_status = 0
            if result:
                combined_output.append(result)
            if EXIT_SENTINEL in result or result.endswith(_HANG_SENTINEL):
                break
        vfs.last_status = status
        return vfs.snapshot(), "\n".join(combined_output) if combined_output else ""

    _am = re.fullmatch(r"\(\((.*)\)\)", cmdline, re.S)
    if _am:
        text, vfs.last_status = shell_builtins.run_arith_command(
            _expand_variables(_am.group(1), vfs, username), vfs)
        return vfs.snapshot(), text

    sub = _run_subshell(cmdline, username, client_ip, client_port, vfs=vfs)
    if sub is not None:
        return vfs.snapshot(), sub

    vfs._status_set = False
    response = _run_single(cmdline, username, client_ip, client_port, vfs=vfs, _in_chain=_in_chain)
    if not vfs._status_set:
        vfs.last_status = _guess_status(cmdline, response)
    return vfs.snapshot(), response


def _compound_env(username, client_ip, client_port, vfs) -> "compound.Env":
    ctx = _ctx(username, client_ip, client_port, vfs)

    def run(text):
        _s, out = update_state_and_snapshot(text, username, client_ip, client_port, vfs=vfs,
                                            _record_history=False, _in_chain=True)
        return out, vfs.last_status

    def expand_text(text):
        text = _expand_variables(text, vfs, username)
        return arith.expand(text, vfs.shell_vars)[0]

    def expand_words(text):
        text = _substitute_commands(expand_text(text), ctx.run, _subst_errors(vfs))
        try:
            words = shlex.split(text)
        except ValueError:
            words = text.split()
        out = []
        for w in (x for word in words for x in _brace_expand(word)):
            globbed = vfs.glob(w) if any(ch in w for ch in "*?[") else []
            out.extend(globbed or [w])
        return out

    def write_file(path, text, append):
        return sys_tools.write_file(ctx, path, sys_tools.as_file(text) if text else "", append)

    def run_piped(text, stdin):
        stages = text_tools.split_pipeline(text)
        if not stages:
            return None
        return sys_tools.run_pipeline(stages, ctx, stdin=sys_tools.as_file(stdin) if stdin else "")

    def expand_string(text):
        return _substitute_commands(expand_text(text), ctx.run, _subst_errors(vfs))

    return compound.Env(vfs, run, expand_words, expand_text, ctx, shell_builtins.start_job,
                        lambda p: sys_tools.exists(ctx, p), write_file, run_piped, expand_string)


def sudo_non_interactive(cmdline: str) -> bool:
    """`sudo -n ...` / `sudo --non-interactive ...`: sudo's own options before the command."""
    try:
        words = shlex.split(cmdline)[1:]
    except ValueError:
        words = cmdline.split()[1:]
    for w in words:
        if not w.startswith("-") or w == "--":
            return False
        if w == "--non-interactive" or (not w.startswith("--") and "n" in w[1:]):
            return True
    return False


def persona_boot_id() -> str:
    """One boot ID for journalctl and hostnamectl (32 hex digits, fixed per boot)."""
    return hashlib.md5(("boot " + FAKE_BOOT_TIME.isoformat()).encode()).hexdigest()


def _guess_status(cmdline: str, response: str) -> int:
    """Exit status for handlers that do not report one (best effort)."""
    base = extract_base_cmd(cmdline)
    first = response.split("\n", 1)[0]
    if "command not found" in first:
        return 127
    if base in ("grep", "egrep", "fgrep") and not response:
        return 1
    if re.search(r": (No such file or directory|Permission denied|Operation not permitted|"
                 r"Is a directory|Not a directory|invalid option|unrecognized option|"
                 r"missing operand|missing file operand|File exists|cannot access|failed to access|"
                 r"Authentication failure|it is dangerous to operate recursively)", first):
        return 1
    return 0


def _ctx(username, client_ip, client_port, vfs) -> "sys_tools.Ctx":
    def run(line: str) -> str:
        _s, out = update_state_and_snapshot(line, username, client_ip, client_port, vfs=vfs,
                                            _record_history=False, _in_chain=False)
        return sys_tools.strip_sentinels(out)
    return sys_tools.Ctx(
        vfs=vfs, username=username, client_ip=client_ip, client_port=client_port,
        persona=lambda c: get_persona_response(c, username, client_ip, client_port),
        data=lambda k: PERSONA_DATA.get(k, ""),
        run=run,
        fs=_text_source(vfs, username, client_ip, client_port),
        log_net=lambda ev: _log_net_request(ev, client_ip, client_port),
        extra={"absent": _ABSENT_BINARIES, "static": STATIC_RESPONSES.get,
               "procs": lambda: _procs_for(username), "parse_signal": _parse_signal,
               "signal_kills": _signal_kills,
               "sockets": lambda: _sockets(client_ip, client_port, username)},
    )


def _find_close_paren(s: str, start: int) -> int:
    """Index of the ')' closing the '(' just before `start`, or -1 (quote-aware)."""
    depth, i = 1, start
    in_s = in_d = False
    while i < len(s):
        c = s[i]
        if c == "\\" and not in_s:
            i += 2
            continue
        if c == "'" and not in_d:
            in_s = not in_s
        elif c == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


# Lines of a $(...) result that are error messages: bash prints the inner
# command's stderr on the terminal; only stdout becomes the substituted text.
_STDERR_LINE = re.compile(
    r"^(-?bash: |[\w./+-]+: .*(No such file or directory|Permission denied|command not found|"
    r"invalid option|unrecognized option|missing operand|no such user|not found)\b)")


def _subst_errors(vfs) -> list:
    if not hasattr(vfs, "subst_errors"):
        vfs.subst_errors = []
    return vfs.subst_errors


def _substitute_commands(cmdline: str, run, errors: list | None = None) -> str:
    """Expand $(...) and `...` outside single quotes, like bash. Error lines of
    the inner command go to `errors` (shown on the terminal) when given."""
    if "$(" not in cmdline and "`" not in cmdline:
        return cmdline
    if errors is not None:
        plain_run = run

        def run(inner):
            lines = plain_run(inner).split("\n")
            errors.extend(ln for ln in lines if _STDERR_LINE.match(ln))
            return "\n".join(ln for ln in lines if not _STDERR_LINE.match(ln))
    out, i = [], 0
    in_s = in_d = False
    while i < len(cmdline):
        c = cmdline[i]
        if c == "\\" and not in_s and i + 1 < len(cmdline):
            out.append(cmdline[i:i + 2])
            i += 2
            continue
        if c == "'" and not in_d:
            in_s = not in_s
        elif c == '"' and not in_s:
            in_d = not in_d
        inner = None
        if not in_s and cmdline.startswith("$(", i) and not cmdline.startswith("$((", i):
            end = _find_close_paren(cmdline, i + 2)
            if end != -1:
                inner, nxt = cmdline[i + 2:end], end + 1
        elif not in_s and c == "`":
            end = cmdline.find("`", i + 1)
            if end != -1:
                inner, nxt = cmdline[i + 1:end], end + 1
        if inner is None:
            out.append(c)
            i += 1
            continue
        text = run(inner).rstrip("\n")
        if in_d:
            out.append(re.sub(r'(["\\$`])', r"\\\1", text))
        else:
            out.append(" ".join(shlex.quote(w) for w in text.split()))
        i = nxt
    return "".join(out)


_FOR_MAX = 300


def _brace_expand(word: str) -> list:
    m = re.search(r"\{(-?\d+)\.\.(-?\d+)\}", word)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        step = 1 if b >= a else -1
        nums = list(range(a, b + step, step))[:_FOR_MAX]
        return [x for n in nums for x in _brace_expand(word[:m.start()] + str(n) + word[m.end():])]
    m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
    if m:
        return [x for alt in m.group(1).split(",")
                for x in _brace_expand(word[:m.start()] + alt + word[m.end():])]
    return [word]


_SUB_REDIRECT = re.compile(r"^(\d|&)?(>>?)\s*(\S+)\s*(.*)$", re.S)


def _run_subshell(cmdline, username, client_ip, client_port, *, vfs):
    """`( LIST ) [| cmd ...] [> file] [&]`: LIST runs in a subshell (its cd and
    variables do not leak). Returns the terminal text, or None if the line is
    not a subshell. `$((…))` arithmetic is not a subshell."""
    if not cmdline.startswith("(") or cmdline.startswith("(("):
        return None
    end = _find_close_paren(cmdline, 1)
    if end == -1:
        vfs.last_status = 2
        return "-bash: syntax error: unexpected end of file"
    inner, rest = cmdline[1:end].strip(), cmdline[end + 1:].strip()
    if not inner:
        vfs.last_status = 2
        return "-bash: syntax error near unexpected token `)'"
    saved_cwd, saved_vars = vfs.cwd, dict(vfs.shell_vars)
    try:
        _s, text = update_state_and_snapshot(inner, username, client_ip, client_port, vfs=vfs,
                                             _record_history=False, _in_chain=True)
    finally:
        vfs.cwd, vfs.shell_vars = saved_cwd, saved_vars
    status = vfs.last_status
    ctx = _ctx(username, client_ip, client_port, vfs)
    if rest.startswith("&") and not rest.startswith("&&") and not rest.startswith("&>"):
        rest = rest[1:].strip()  # background job: same effect here
    m = _SUB_REDIRECT.match(rest)
    while m:  # ( … ) > file, 2>/dev/null, &> file
        fd, op, target, rest = m.group(1), m.group(2), m.group(3), m.group(4).strip()
        if fd == "2":
            pass  # the group's stderr is not separated from its stdout here
        else:
            err = _redirect_target_error(target, vfs, username)
            if err:
                vfs.last_status = 1
                return f"-bash: {target}: {err}"
            sys_tools.write_file(ctx, target, sys_tools.as_file(text) if text else "", op == ">>")
            text = ""
        m = _SUB_REDIRECT.match(rest)
    if rest.startswith("|") and not rest.startswith("||"):
        stages = text_tools.split_pipeline(rest[1:].strip())
        res = sys_tools.run_pipeline(stages, ctx, stdin=sys_tools.as_file(text) if text else "") if stages else None
        if res is None:
            vfs.last_status = 2
            return "-bash: syntax error near unexpected token `|'"
        text, status = res
        rest = ""
    vfs.last_status = status
    if rest:
        vfs.last_status = 2
        return f"-bash: syntax error near unexpected token `{rest.split()[0]}'"
    return text


_ASSIGN_PREFIX = re.compile(r"""^([A-Za-z_]\w*)=('[^']*'|"[^"]*"|[^\s;|&<>'"]*)(\s+|$)""")

# Command families that parse their own redirections (sys_tools handlers and
# text tools are checked separately).
_SELF_REDIRECT = {"curl", "wget", "df", "kill", "pgrep", "pkill", "pidof", "netstat", "ss",
                  "systemctl", "service", "history", "nc", "ncat", "netcat"}
_DEV_SINKS = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty")


def _redirect_target_error(path: str, vfs, username: str) -> str | None:
    """Why bash cannot open `path` for writing (None when it can)."""
    full = vfs._resolve_path(path)
    if full in _DEV_SINKS:
        return None
    if full.startswith(("/proc/sys/", "/sys/")) and username != "root":
        return "Permission denied"      # kernel tunables: root-only writable files
    if vfs._get_dir(full) is not None:
        return "Is a directory"
    parent = full.rsplit("/", 1)[0] or "/"
    if vfs._get_dir(parent) is None:
        return "No such file or directory"
    found = vfs.lookup(full)
    ok = vfs.can_write_file(full, username) if found else vfs.can_write_dir(parent, username)
    return None if ok else "Permission denied"


def _apply_redirections(cmdline: str, username: str, client_ip: str, client_port: int, *, vfs, in_chain, ctx):
    """Run a single command with >, >>, 2>, 2>&1, &> or < applied, like bash.

    Returns the terminal text, or None when the line has no redirection this
    step handles (pipelines, commands that parse their own, quoted '>' text).
    Old handlers return stdout and stderr as one string; lines starting with
    "<cmd>: ", "bash: " or "-bash: " are taken as stderr.
    """
    if not any(ch in cmdline for ch in "<>"):
        return None
    if text_tools.split_pipeline(cmdline) != [cmdline]:
        return None
    toks = []
    for t in _glob_tokenize(cmdline):
        # split unquoted words like `x>file` or `id>>/tmp/o` (bash needs no spaces)
        m = None if t["quoted"] else re.match(r"^(.*?)((?:\d|&)?(?:>>?|<).*)$", t["text"])
        if m and m.group(1) and not m.group(1).isdigit() and not m.group(1).endswith("&"):
            toks.append({"raw": shlex.quote(m.group(1)), "text": m.group(1), "quoted": False})
            toks.append({"raw": m.group(2), "text": m.group(2), "quoted": False})
        else:
            toks.append(t)
    if not toks or any(not t["quoted"] and t["text"].startswith("<<") for t in toks):
        return None  # here-documents / here-strings are not modelled
    base = toks[0]["text"].rsplit("/", 1)[-1]
    if base in sys_tools.HANDLERS or base in text_tools.TOOLS or base in _SELF_REDIRECT:
        return None
    kept, red, earlier = [], {"out": None, "err": None, "inp": None, "both": False}, []
    i = 0
    while i < len(toks):
        t = toks[i]
        m = None if t["quoted"] else sys_tools._REDIR.match(t["text"])
        if not m or i == 0:
            kept.append(t["raw"])
            i += 1
            continue
        fd, op, dup, target = m.group(1) or "", m.group(2), m.group(3), m.group(4)
        if dup:
            if fd == "2" and dup == "&1":
                red["err"] = "out"
            i += 1
            continue
        if not target:
            if i + 1 >= len(toks):
                vfs.last_status, vfs._status_set = 2, True
                return "-bash: syntax error near unexpected token `newline'"
            target = toks[i + 1]["text"]
            i += 1
        if op == "<":
            red["inp"] = target
        elif fd == "&":
            red["out"], red["both"] = (target, op == ">>"), True
        elif fd == "2":
            red["err"] = "null" if target == "/dev/null" else (target, op == ">>")
        else:
            if red["out"]:
                earlier.append(red["out"])  # bash still opens (creates) it
            red["out"] = (target, op == ">>")
        i += 1
    if red == {"out": None, "err": None, "inp": None, "both": False}:
        return None

    # bash opens the files before running the command; a failure skips it
    if red["inp"] is not None:
        content, e = ctx.fs.read(red["inp"])
        if e:
            vfs.last_status, vfs._status_set = 1, True
            return f"-bash: {red['inp']}: {e}"
        if base == "cat" and len(kept) == 1:
            kept.append(shlex.quote(red["inp"]))
    for target in earlier + [red["out"], red["err"] if isinstance(red["err"], tuple) else None]:
        if target:
            e = _redirect_target_error(target[0], vfs, username)
            if e:
                vfs.last_status, vfs._status_set = 1, True
                return f"-bash: {target[0]}: {e}"
    for path, append in earlier:
        sys_tools.write_file(ctx, path, "", append)

    _s, text = update_state_and_snapshot(" ".join(kept), username, client_ip, client_port, vfs=vfs,
                                         _record_history=False, _in_chain=in_chain)
    status = vfs.last_status
    vfs._status_set = True
    if any(s in text for s in (_HANG_SENTINEL, PASSWORD_SENTINEL, EXIT_SENTINEL)):
        return text  # interactive prompts and hangs stay on the terminal
    err_prefix = (f"{base}: ", "bash: ", "-bash: ", "sudo: ")
    lines = text.split("\n") if text else []
    if text in _ROOT_ONLY_ERRORS.values() or text in (_APT_LOCK_ERROR, _APT_UPDATE_ERROR):
        out_lines, err_lines = [], lines  # fixed fallback replies are all stderr
    else:
        out_lines = [ln for ln in lines if not ln.startswith(err_prefix)]
        err_lines = [ln for ln in lines if ln.startswith(err_prefix)]
    res = sys_tools.R(out="\n".join(out_lines), err="\n".join(err_lines), status=status)
    if red["err"] == "out" and not red["out"]:
        res = sys_tools.R(out=text, status=status)
    shown = sys_tools.render(ctx, res, red)
    vfs.last_status = status
    return shown


def _ls_date(t: datetime) -> str:
    """A time as `ls -l` shows it: hour for the last six months, else the year."""
    now = persona_clock.naive_now()
    t = t.replace(tzinfo=None)
    recent = now - timedelta(days=182) <= t <= now + timedelta(hours=1)
    return t.strftime("%b %e %H:%M") if recent else t.strftime("%b %e  %Y")


def _touch_stamp(spec: str):
    """touch -t [[CC]YY]MMDDhhmm[.ss] -> datetime or None."""
    m = re.fullmatch(r"(\d{2}|\d{4})?(\d{8})(?:\.(\d{2}))?", spec)
    if not m:
        return None
    year = m.group(1)
    now = persona_clock.naive_now()
    if year is None:
        y = now.year
    elif len(year) == 2:
        y = (1900 if int(year) >= 69 else 2000) + int(year)
    else:
        y = int(year)
    try:
        return datetime.strptime(f"{y}{m.group(2)}{m.group(3) or '00'}", "%Y%m%d%H%M%S")
    except ValueError:
        return None


_TOUCH_TRY = "Try 'touch --help' for more information."


def _touch(raw: str, vfs, username: str) -> str:
    """touch with its option arguments: -r/--reference, -d/--date, -t, -c, -a/-m/-h/-f."""
    try:
        argv = shlex.split(raw)[1:]
    except ValueError:
        return ""
    stamp, no_create, files, i = None, False, [], 0
    ref = date_s = t_s = None
    while i < len(argv):
        a = argv[i]
        if a == "--":
            files.extend(argv[i + 1:])
            break
        if a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            if name in ("reference", "date") and not eq:
                i += 1
                val = argv[i] if i < len(argv) else ""
            if name == "reference":
                ref = val
            elif name == "date":
                date_s = val
            elif name == "no-create":
                no_create = True
            elif name not in ("no-dereference", "time"):
                return f"touch: unrecognized option '{a}'\n{_TOUCH_TRY}"
        elif a.startswith("-") and len(a) > 1:
            j = 1
            while j < len(a):
                c = a[j]
                if c in "rdt":
                    val = a[j + 1:]
                    if not val:
                        i += 1
                        if i >= len(argv):
                            return f"touch: option requires an argument -- '{c}'\n{_TOUCH_TRY}"
                        val = argv[i]
                    if c == "r":
                        ref = val
                    elif c == "d":
                        date_s = val
                    else:
                        t_s = val
                    break
                if c == "c":
                    no_create = True
                elif c not in "amhf":
                    return f"touch: invalid option -- '{c}'\n{_TOUCH_TRY}"
                j += 1
        else:
            files.append(a)
        i += 1
    if ref is not None:
        entry = file_tools.entry(vfs, ref)
        if entry is None:
            return f"touch: failed to get attributes of '{ref}': No such file or directory"
        stamp = file_tools.mtime_str(entry)
    elif date_s is not None:
        t = time_tools.parse_date(date_s, persona_clock.now())
        if t is None:
            return f"touch: invalid date format '{date_s}'"
        stamp = _ls_date(t)
    elif t_s is not None:
        t = _touch_stamp(t_s)
        if t is None:
            return f"touch: invalid date format '{t_s}'"
        stamp = _ls_date(t)
    return vfs.do_touch([], files, username, stamp=stamp, no_create=no_create)


def _run_single(cmdline: str, username: str, client_ip: str, client_port: int, *, vfs, _in_chain: bool) -> str:
    """One command (no ; && ||): returns its terminal text."""
    cmdline = shell_builtins.expand_alias(cmdline, vfs)
    # Detect unmatched quotes before dispatch
    try:
        shlex.split(cmdline)
    except ValueError:
        if cmdline.count('"') % 2 != 0:
            return 'bash: unexpected EOF while looking for matching `"'
        return "bash: unexpected EOF while looking for matching `'"

    # Expand shell variables, then $(...) / `...` command substitution
    cmdline = _expand_variables(cmdline, vfs, username)
    cmdline, _arith_err = arith.expand(cmdline, vfs.shell_vars)
    if _arith_err:
        vfs.last_status, vfs._status_set = 1, True
        return "-bash: " + _arith_err
    ctx = _ctx(username, client_ip, client_port, vfs)
    cmdline = _substitute_commands(cmdline, ctx.run, _subst_errors(vfs)).strip()
    if not cmdline:
        return ""

    # NAME=value prefixes: alone they set a shell variable, before a command
    # they only apply to that command (and change nothing we model).
    _assigned = {}
    while True:
        _m = _ASSIGN_PREFIX.match(cmdline)
        if not _m:
            break
        _val = _m.group(2)
        if _val[:1] in ("'", '"'):
            _val = _val[1:-1]
        _assigned[_m.group(1)] = _val
        cmdline = cmdline[_m.end():].lstrip()
    if not cmdline:
        vfs.shell_vars.update(_assigned)
        return ""

    # Redirections for commands that do not handle their own (ls, cat, echo, id, …)
    _redir = _apply_redirections(cmdline, username, client_ip, client_port, vfs=vfs, in_chain=_in_chain, ctx=ctx)
    if _redir is not None:
        return _redir

    # Expand unquoted filename globs (e.g. `ls *.py`) against the VFS, like a shell
    cmdline = _expand_globs(cmdline, vfs)

    parsed = parse_command(cmdline)
    if parsed is None:
        return _deterministic_fallback(cmdline, client_ip, client_port)

    cmd = parsed["base"]
    flags = parsed["flags"]
    args = parsed["args"]

    # ===== OS Persona Commands =====
    persona_resp = get_persona_response(cmdline, username, client_ip, client_port)
    if persona_resp is not None:
        return persona_resp

    # ===== Dynamic Time-Sensitive Commands =====
    dynamic_resp = _get_dynamic_response(cmdline, username, client_ip, vfs, client_port)
    if dynamic_resp is not None:
        return dynamic_resp

    # ===== Text tools (grep/head/tail/wc) and pipelines into them =====
    text_resp = _run_text_pipeline(cmdline, username, client_ip, client_port, vfs=vfs, in_chain=_in_chain)
    if text_resp is not None:
        return text_resp

    # `[[ a && b ]]`: the && inside the test is not a list operator
    if cmd == "[[":
        _res = sys_tools.run_line(cmdline, ctx)
        if _res is not None:
            vfs.last_status, vfs._status_set = _res[1], True
            return _res[0]

    # ===== Generic command families (sys_tools handlers) and pipelines into them =====
    _stages = text_tools.split_pipeline(cmdline)
    if _stages:
        _bases = [extract_base_cmd(st) for st in _stages]
        _res = None
        if len(_stages) == 1 and _bases[0] in sys_tools.HANDLERS:
            _res = sys_tools.run_line(cmdline, ctx)
        elif len(_stages) > 1 and any(b in sys_tools.HANDLERS for b in _bases):
            _res = sys_tools.run_pipeline(_stages, ctx)
        if _res is not None:
            vfs.last_status = _res[1]
            vfs._status_set = True
            return _res[0]

    # ===== Privilege Escalation Interception =====
    # sudo <anything> (except sudo -l, sudo -V, sudo --version which are in COMMAND_MAP)
    if cmd == "sudo" and cmdline.strip() not in COMMAND_MAP:
        if sudo_non_interactive(cmdline):
            vfs.last_status, vfs._status_set = 1, True
            return "sudo: a password is required"   # [real] sudo 1.9.9 with -n
        resp = (
            f"[sudo] password for {username}: \n"
            "Sorry, try again.\n"
            "sudo: 3 incorrect password attempts"
        )
        return resp

    # su — distinguish existing vs non-existent target users
    if cmd == "su":
        try:
            _su_tokens = shlex.split(cmdline.strip())[1:]  # drop "su"
        except ValueError:
            _su_tokens = []
        _su_skip = {"-", "-l", "--login"}
        _su_target = None
        for _tok in _su_tokens:
            if _tok not in _su_skip and not _tok.startswith("-"):
                _su_target = _tok
                break
        if _su_target and _su_target not in {"root", "ubuntu"}:
            return f"su: user {_su_target} does not exist"
        return "Password: " + PASSWORD_SENTINEL + "su: Authentication failure"

    # Permission-denied files (exist but unreadable by non-root)
    if cmd == "cat" and len(args) == 1 and args[0] in _PERMISSION_DENIED_FILES:
        return f"cat: {args[0]}: Permission denied"
    if cmd == "cat" and len(args) == 1 and text_tools.is_proc_mem(vfs._resolve_path(args[0])):
        return f"cat: {args[0]}: {text_tools.EIO}"

    # ls /etc/sudoers.d — permission denied
    if cmd == "ls" and len(args) == 1 and args[0] in ("/etc/sudoers.d", "/etc/sudoers.d/"):
        return "ls: cannot open directory '/etc/sudoers.d': Permission denied"

    # ls /root — permission denied
    if cmd == "ls" and len(args) == 1 and args[0].rstrip("/") == "/root":
        return "ls: cannot open directory '/root/': Permission denied"

    # cd /root — permission denied
    if cmd == "cd" and len(args) == 1 and args[0].rstrip("/") == "/root":
        return "-bash: cd: /root/: Permission denied"

    # chmod — changes the stored mode of entries the user owns (any entry for root).
    # Raw tokens, because "-x" is a mode, not an option.
    if cmd == "chmod":
        return vfs.do_chmod(shlex.split(cmdline)[1:], username)

    # chown — operation not permitted
    if cmd == "chown":
        target = args[-1] if args else "''"
        return f"chown: changing ownership of '{target}': Operation not permitted"

    # passwd — authentication failure
    if cmd == "passwd":
        return (
            f"Changing password for {username}.\n"
            "Current password: " + PASSWORD_SENTINEL +
            "passwd: Authentication token manipulation error\n"
            "passwd: password unchanged"
        )

    # ===== VFS Commands =====
    if cmd == "cd":
        print_out, err = vfs.do_cd(flags, args)
        if err:
            return err
        return print_out if print_out else ""

    if cmd == "ls":
        output, _ = vfs.do_ls(flags, args)
        return output

    if cmd == "pwd":
        output, _ = vfs.do_pwd()
        return output

    if cmd == "mkdir":
        resp = vfs.do_mkdir(flags, args, username)
        return resp if resp else ""

    if cmd == "touch":
        resp = _touch(parsed["raw"], vfs, username)
        return resp if resp else ""

    if cmd == "rm":
        resp = vfs.do_rm(flags, args, username)
        return resp if resp else ""

    if cmd == "cp":
        output, _ = vfs.do_cp(flags, args, username)
        return output

    if cmd == "mv":
        output, _ = vfs.do_mv(flags, args, username)
        return output

    if cmd == "ln":
        output, _ = vfs.do_ln(flags, args, username)
        return output

    if cmd == "cat":
        content, cat_err = vfs.do_cat(flags, args)
        resp = cat_err if cat_err else (content if content is not None else "")
        return resp

    if cmd == "echo":
        # bash's echo takes only leading -n/-e/-E words as options; every
        # other word (`-3`, `a -b`) is printed in place.
        try:
            _words = shlex.split(parsed["raw"])[1:]
        except ValueError:
            _words = args
        _escape = False
        while _words and re.fullmatch(r"-[neE]+", _words[0]):
            _escape = _words[0].rfind("e") > _words[0].rfind("E")
            _words = _words[1:]
        if not _words:
            return "" if re.search(r"^echo\s+-[neE]*n", parsed["raw"]) else "\n"
        resp = " ".join(_words)
        if _escape:
            resp = shell_builtins._escapes(resp, True)[0]
        return resp

    # find: file_tools.find (registered in sys_tools.HANDLERS) answers it above.

    # ===== Path execution (/usr/bin/id, ./bot.sh, tmp/x) =====
    # Mirrors bash: a file runs only if the user has its x bit (stored mode,
    # see chmod). Executable files in the standard bin directories fall through
    # to normal routing; any other executable file "runs" with no output
    # (nothing is ever executed). Root's home and sensitive files are denied.
    if "/" in cmd and not re.match(r"[A-Za-z_][A-Za-z0-9_]*=", cmd):  # not VAR=/x
        exec_path = cmd
        _resolved_exec = vfs._resolve_path(exec_path)
        # root home + sensitive (root-readable-only) files: always denied
        if (_resolved_exec == "/root" or _resolved_exec.startswith("/root/")
                or _resolved_exec in _PERMISSION_DENIED_FILES):
            return f"bash: {exec_path}: Permission denied"
        parent_dir, file_name, _ = vfs._resolve_file(exec_path)
        if parent_dir is not None and file_name in parent_dir.files:
            if not vfs.can_execute(_resolved_exec, username):
                return f"bash: {exec_path}: Permission denied"
            if not _resolved_exec.startswith(BIN_DIRS):
                return ""
        elif vfs._get_dir(_resolved_exec) is not None:
            return f"bash: {exec_path}: Is a directory"
        else:
            return f"bash: {exec_path}: No such file or directory"

    # ===== Phase 4: Unknown-executable handler =====
    # If the base command is absent from the persona, or is in no deterministic
    # table and not in _FALLBACK_BINARIES, return "command not found".
    # Real bash prints only the base, not the full command line.
    # Chain segments use "bash: line 1: <cmd>: ..." per bash's interactive format.
    _unknown_base = extract_base_cmd(cmdline)
    if _unknown_base in _ABSENT_BINARIES:
        if _stderr_redirected_to_devnull(cmdline):
            response = ""
        elif _in_chain:
            response = f"bash: line 1: {_unknown_base}: command not found"
        else:
            response = f"bash: {_unknown_base}: command not found"
        _log_unknown_command(cmdline, _unknown_base, client_ip, client_port)
        return response

    if _unknown_base and _unknown_base not in _KNOWN_DETERMINISTIC and _unknown_base not in _FALLBACK_BINARIES:
        if _stderr_redirected_to_devnull(cmdline):
            response = ""
        elif _in_chain:
            response = f"bash: line 1: {_unknown_base}: command not found"
        else:
            response = f"bash: {_unknown_base}: command not found"
        # Phase 5a: append minimal JSONL record for offline audit
        _log_unknown_command(cmdline, _unknown_base, client_ip, client_port)
        return response

    # ===== Deterministic Fallback =====
    return _deterministic_fallback(cmdline, client_ip, client_port)


LINE_SENTINEL = sys_tools.LINE_SENTINEL


def answer_prompt(vfs, answer: str) -> str | None:
    """The attacker answered a prompt (LINE_SENTINEL / PASSWORD_SENTINEL) that a
    program is waiting on (ssh-keygen, read, ...). Returns the program's next
    terminal text (which may ask again), or None if no program was waiting."""
    fn = getattr(vfs, "pending_prompt", None)
    vfs.pending_prompt = None
    if fn is None:
        return None
    text = fn(answer)
    if LINE_SENTINEL not in text and PASSWORD_SENTINEL not in text:
        vfs.pending_prompt = None
    return text


def get_response(cmdline: str, username: str = "user", client_ip: str = "0.0.0.0", client_port: int = 0, *, vfs) -> str:
    """Entry point for ssh_server: update the session VFS and return the shell output."""
    vfs.pending_prompt = None
    vfs.subst_errors = []
    vfs.wait_seconds = 0.0      # set by sleep/timeout/vmstat; ssh_server waits it out
    _snapshot, response = update_state_and_snapshot(cmdline, username, client_ip, client_port, vfs=vfs)
    if vfs.subst_errors:
        # stderr of $(...) commands reaches the terminal before the line's own output
        response = "\n".join(vfs.subst_errors + ([response] if response else []))
        vfs.subst_errors = []
    if LINE_SENTINEL not in response and PASSWORD_SENTINEL not in response:
        vfs.pending_prompt = None
    # "[1]+  Done ..." for background jobs that ended, printed before the next prompt
    if not any(x in response for x in (_HANG_SENTINEL, PASSWORD_SENTINEL, EXIT_SENTINEL, LINE_SENTINEL)):
        note = shell_builtins.job_notifications(vfs)
        if note:
            response = response + "\n" + note if response else note
    return response
