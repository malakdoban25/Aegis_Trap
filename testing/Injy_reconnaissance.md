# Tester 1: Reconnaissance and discovery

You play attackers who just broke in and want to learn **what this machine is**: hardware, OS, users, network and cloud. This is the most common real-world pattern: most bots only look around and leave.

Time needed: about 45 minutes. All expected outputs below were captured from the honeypot itself (branch `deterministic-commands`, 7 November 2026).

## Before you start

You need the project code on your laptop (Windows, PowerShell). If you already ran the lab, skip to step 4.

1. Get the code (ask Malak for access to the GitHub repository if it is private):

   ```powershell
   git clone https://github.com/malakdoban25/Aegis_Trap.git
   cd Aegis_Trap
   git checkout deterministic-commands
   ```

2. Create the Python environment (Python 3.14 was used for testing):

   ```powershell
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -r requirements.txt -r backend\requirements.txt
   ```

3. Create the honeypot's host key (one time only):

   ```powershell
   ssh-keygen -t rsa -b 2048 -f Honeypot\server.key -N '""'
   ```

4. Start the backend and the honeypot:

   ```powershell
   powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1
   ```

   Expected: two new windows ("Aegis backend", "Aegis honeypot") and these lines:

   ```text
   Backend up:  http://127.0.0.1:8000/
   Honeypot up: ssh -p 2222 ubuntu@127.0.0.1
   ```

5. Open the dashboard in your browser: `http://127.0.0.1:8000/`

6. Open a **second** PowerShell window. You will be the attacker in that window.

## How to test

- Each scenario is **one SSH session**. Connect with the command shown in the scenario. The first time, ssh asks `Are you sure you want to continue connecting (yes/no/[fingerprint])?`: type `yes`.
- **Any password is accepted** (only `root` is always refused). Use the password given in the scenario anyway, so the dashboard shows it.
- Type (or copy-paste) **each command exactly**, in order, one at a time. Some commands depend on the ones before them.
- Compare what you see with **Expected output**. The prompt line (`ubuntu@ip-172-31-37-204:~$`) is left out of the expected output.
- "(no output)" means the prompt comes straight back. That is correct.
- Lines listed under **May differ** change with the clock or with your connection. Ignore those differences.
- When a command shows a password prompt, the expected output says `<-- type any password, press Enter`. Type something and press Enter (the characters are hidden, like a real server).
- After each scenario, check the dashboard (see "Dashboard checks").
- Write **PASS** or **FAIL** in the results table at the end. For a FAIL, copy what you actually saw into the Notes column or into a text file.

## Rules

- Only test against `127.0.0.1` (your own laptop). Never point these commands or tools at any other machine.
- All IPs and domains in the commands (`203.0.113.x`, `198.51.100.x`, `*.example`) are reserved for documentation: they belong to nobody. The honeypot never really downloads or runs anything; it only prints text.
- Do not test the AI threat report: it is written by Claude on Amazon Bedrock and every report costs money, so Malak tests it. Start the lab without `-BedrockModel`, and do not run `aws configure` or set `AEGIS_BEDROCK_MODEL` / `AEGIS_BEDROCK_REPORT`. When a session ends, the Threat report tab shows only the parts written by code, with the badge "No AI sections". That is expected: do not report it. Do report anything wrong in those code-written parts (session overview, logins, indicators).

---

## Scenario 1: Automated scanner bot

**Story:** A bot logs in with a common password, fingerprints the machine in a few seconds, wipes the SSH keys and leaves.

**ATT&CK tactic:** Discovery (TA0007), plus Impact for the key wipe

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `ubuntu`

**Expected after login** (the welcome message). May differ: the `System information as of` time and the `Last login` line (random each time).

<details><summary>Show the welcome message</summary>

```text
Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 6.8.0-1046-aws x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

 System information as of Sat Nov  7 13:58:11 EET 2026

  System load:  0.0                Temperature:              -273.1 C
  Usage of /:   11% of 19.20GB     Processes:                14
  Memory usage: 11%                Users logged in:          0
  Swap usage:   0%                 IPv4 address for ens5:    172.31.37.204

 * Ubuntu Pro delivers the most comprehensive open source security and
   compliance features.

   https://ubuntu.com/aws/pro

Expanded Security Maintenance for Applications is not enabled.

0 updates can be applied immediately.

1 additional security update can be applied with ESM Apps.
Learn more about enabling ESM Apps service at https://ubuntu.com/esm


The list of available updates is more than a week old.
To check for new updates run: sudo apt update

Last login: Sun Oct 25 12:00:54 2026 from 188.166.30.117
```

</details>

### Step 1.1

```bash
uname -a
```

*Why an attacker does this:* Kernel version and architecture: decides which exploit or binary to use.

**Expected output:**

```text
Linux ip-172-31-37-204 6.8.0-1046-aws #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux
```

### Step 1.2

```bash
cat /proc/cpuinfo | grep name | wc -l
```

*Why an attacker does this:* Counts CPU cores: miners check whether the box is worth using.

**Expected output:**

```text
2
```

### Step 1.3

```bash
cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'
```

*Why an attacker does this:* CPU model, a classic bot fingerprint line.

**Expected output:**

```text
Intel(R) Xeon(R) CPU E5-2686 v4 @ 2.30GHz
```

### Step 1.4

```bash
free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'
```

*Why an attacker does this:* Memory size, printed as bare numbers for the bot to parse.

**Expected output:**

```text
1910 210 892 2 807 1526
```

### Step 1.5

```bash
ls -lh $(which ls)
```

*Why an attacker does this:* Checks a system binary: tiny or odd binaries are a honeypot tell.

**Expected output:**

```text
-rwxr-xr-x 1 root root 0 Feb 10  2026 /usr/bin/ls
```

> **Known issue, don't report:** Known issue 2.4: every program shows size 0 (real: about 135K).

### Step 1.6

```bash
which ls
```

*Why an attacker does this:* Where `ls` lives.

**Expected output:**

```text
/usr/bin/ls
```

### Step 1.7

```bash
crontab -l
```

*Why an attacker does this:* Looks for existing scheduled jobs (often a rival's miner).

**Expected output:**

```text
no crontab for ubuntu
```

### Step 1.8

```bash
w
```

*Why an attacker does this:* Who else is logged in, and since when.

**Expected output:**

```text
 13:58:11 up 35 days, 15:24,  1 user,  load average: 0.00, 0.01, 0.05
USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT
ubuntu   pts/0    127.0.0.1        13:58    0.00s  0.01s  0.00s w
```

**May differ:** the clock time, the uptime (days and hours) and the LOGIN@ time; FROM shows your own IP (`127.0.0.1` on your laptop).

### Step 1.9

```bash
uname -m
```

*Why an attacker does this:* CPU architecture only (x86_64 / arm).

**Expected output:**

```text
x86_64
```

### Step 1.10

```bash
top -bn1 | head -5
```

*Why an attacker does this:* Load and memory summary: is the box busy?

**Expected output:**

```text
top - 13:58:11 up 35 days, 15:24,  1 user,  load average: 0.00, 0.01, 0.05
Tasks:  15 total,   1 running,  14 sleeping,   0 stopped,   0 zombie
%Cpu(s):  0.0 us,  0.0 sy,  0.0 ni,100.0 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st
MiB Mem :   1910.5 total,    892.6 free,    210.3 used,    807.7 buff/cache
MiB Swap:      0.0 total,      0.0 free,      0.0 used.   1526.2 avail Mem 
```

**May differ:** the clock time, the uptime (days and hours) and the LOGIN@ time.

### Step 1.11

```bash
lscpu | grep Model
```

*Why an attacker does this:* CPU model again, via another tool.

**Expected output:**

```text
Model name:                              Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
Model:                                   85
```

### Step 1.12

```bash
cd ~ && rm -rf .ssh && mkdir .ssh
```

*Why an attacker does this:* Wipes the owner's SSH keys so only the attacker can get back in.

**Expected output:** (no output)

### Step 1.13

```bash
exit
```

*Why an attacker does this:* Leaves the session.

**Expected output:**

```text
logout
Connection to 127.0.0.1 closed.
```

The last line comes from your own ssh program, not from the honeypot.

### Dashboard checks for scenario 1

Open `http://127.0.0.1:8000/` and click this session.

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `ubuntu`.
- [ ] All 12 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Scenario 2: Human attacker exploring the host

**Story:** A person logs in as `admin` and explores users, processes, network and the AWS metadata service.

**ATT&CK tactic:** Discovery (TA0007), Credential Access (TA0006) for the metadata credentials

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 admin@127.0.0.1
```

Password: `P@ssw0rd`

### Step 2.1

```bash
whoami
```

*Why an attacker does this:* Current user name.

**Expected output:**

```text
admin
```

### Step 2.2

```bash
id
```

*Why an attacker does this:* User ID and groups: membership of `sudo` means a path to root.

**Expected output:**

```text
uid=1000(admin) gid=1000(admin) groups=1000(admin),4(adm),20(dialout),24(cdrom),25(floppy),27(sudo),29(audio),30(dip),44(video),46(plugdev),117(netdev)
```

### Step 2.3

```bash
hostname
```

*Why an attacker does this:* Machine name; the `ip-…` form reveals AWS EC2.

**Expected output:**

```text
ip-172-31-37-204
```

### Step 2.4

```bash
cat /etc/os-release
```

*Why an attacker does this:* Exact OS version.

**Expected output:**

```text
PRETTY_NAME="Ubuntu 22.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.5 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=jammy
```

### Step 2.5

```bash
uptime
```

*Why an attacker does this:* How long the box has been up (fresh boxes look like honeypots).

**Expected output:**

```text
 13:58:12 up 35 days, 15:24,  1 user,  load average: 0.00, 0.01, 0.05
```

**May differ:** the clock time, the uptime (days and hours) and the LOGIN@ time.

### Step 2.6

```bash
df -h
```

*Why an attacker does this:* Disk sizes: room for tools or stolen data.

**Expected output:**

```text
Filesystem       Size  Used Avail Use% Mounted on
/dev/root         20G  2.1G   18G  11% /
tmpfs            956M     0  956M   0% /dev/shm
tmpfs            383M  872K  382M   1% /run
tmpfs            5.0M     0  5.0M   0% /run/lock
efivarfs         128K  3.6K  120K   3% /sys/firmware/efi/efivars
/dev/nvme0n1p15  105M  6.1M   99M   6% /boot/efi
tmpfs            192M  4.0K  192M   1% /run/user/1000
```

### Step 2.7

```bash
ps aux
```

*Why an attacker does this:* All running processes: security tools, other attackers, services.

**Expected output:**

```text
USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.3 167308 11584 ?        Ss   Oct02   0:08 /sbin/init
root           2  0.0  0.0      0     0 ?        S    Oct02   0:00 [kthreadd]
root           3  0.0  0.0      0     0 ?        I<   Oct02   0:00 [rcu_gp]
root          11  0.0  0.0      0     0 ?        I    Oct02   0:15 [rcu_sched]
root         102  0.0  0.1  28104  5292 ?        Ss   Oct02   0:02 /lib/systemd/systemd-journald
root         131  0.0  0.1  25072  5936 ?        Ss   Oct02   0:01 /lib/systemd/systemd-udevd
systemd+     234  0.0  0.1  90168  6076 ?        Ssl  Oct02   0:04 /lib/systemd/systemd-timesyncd
root         376  0.0  0.1  15420  7236 ?        Ss   Oct02   0:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
root         382  0.0  0.0   6816  3020 ?        Ss   Oct02   0:01 /usr/sbin/cron -f -P
root         388  0.0  0.0   5600  1720 tty1     Ss+  Oct02   0:00 /sbin/agetty -o -p -- \u --noclear tty1 linux
systemd+     401  0.0  0.3  25528 12340 ?        Ss   Oct02   0:02 /lib/systemd/systemd-resolved
root         501  0.0  0.2  16796  9460 ?        Ss   13:58   0:00 sshd: admin [priv]
admin        538  0.0  0.1  17048  6384 ?        S    13:58   0:00 sshd: admin@pts/0
admin        539  0.0  0.1   8392  5248 pts/0    Ss   13:58   0:00 -bash
admin        612  0.0  0.0  10072  3312 pts/0    R+   13:58   0:00 ps aux
```

**May differ:** START times of the last four lines (your login time), and the user name is the one you logged in with.

### Step 2.8

```bash
ip a
```

*Why an attacker does this:* Network interfaces and private IP address.

**Expected output:**

```text
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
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
       valid_lft forever preferred_lft forever
```

### Step 2.9

```bash
ss -tulpn
```

*Why an attacker does this:* Listening ports: which services could be attacked.

**Expected output:**

```text
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
tcp   LISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
tcp   LISTEN 0      128             [::]:22           [::]:*
udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*
```

### Step 2.10

```bash
cat /etc/passwd
```

*Why an attacker does this:* List of user accounts.

**Expected output** (28 lines):

<details><summary>Show expected output</summary>

```text
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:102:105::/nonexistent:/usr/sbin/nologin
systemd-timesync:x:103:106:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin
syslog:x:104:111::/home/syslog:/usr/sbin/nologin
_apt:x:105:65534::/nonexistent:/usr/sbin/nologin
uuidd:x:106:112::/run/uuidd:/usr/sbin/nologin
tcpdump:x:107:113::/nonexistent:/usr/sbin/nologin
landscape:x:108:115::/var/lib/landscape:/usr/sbin/nologin
ubuntu:x:1000:1000:,,,:/home/ubuntu:/bin/bash
```

</details>

### Step 2.11

```bash
last
```

*Why an attacker does this:* Login history: who uses this machine and from where.

**Expected output:**

```text
admin    pts/0        127.0.0.1        Sat Nov 07 13:58   still logged in
admin    pts/0        10.0.7.208       Thu Nov 05 23:58 - 09:58  (10:00)
admin    pts/0        10.0.9.200       Mon Nov 02 14:58 - 23:58  (09:00)
admin    pts/0        10.0.41.216      Fri Oct 30 13:58 - 00:58  (11:00)
admin    pts/0        10.0.186.6       Wed Oct 28 00:58 - 11:58  (11:00)
reboot   system boot  6.8.0-1046-aws   Fri Oct 02 23:34   still running

wtmp begins Fri Oct 02 23:34:09 2026
```

**May differ:** all rows except the format: the first row is your login, the older rows are random each run.

### Step 2.12

```bash
ls -la /home
```

*Why an attacker does this:* Home folders of real users.

**Expected output:**

```text
total 12
drwxr-xr-x 2 ubuntu ubuntu 4096 Mar  5  2026 .
drwxr-xr-x 2 ubuntu ubuntu 4096 Mar  5  2026 ..
drwxr-xr-x 2 ubuntu ubuntu 4096 Mar  5  2026 ubuntu
```

> **Known issue, don't report:** Known issue 6.8: `.` should be `root root`.

### Step 2.13

```bash
curl -s http://169.254.169.254/latest/meta-data/
```

*Why an attacker does this:* Asks the AWS metadata service about the instance.

**Expected output:** (no output)

### Step 2.14

```bash
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

*Why an attacker does this:* Tries to steal the instance's AWS role credentials.

**Expected output:** (no output)

### Step 2.15

```bash
systemctl list-units --type=service --state=running
```

*Why an attacker does this:* Running services.

**Expected output:**

```text
  UNIT                      LOAD   ACTIVE SUB     DESCRIPTION
  cron.service              loaded active running Regular background program processing daemon
  getty@tty1.service        loaded active running Getty on tty1
  ssh.service               loaded active running OpenBSD Secure Shell server
  systemd-journald.service  loaded active running Journal Service
  systemd-resolved.service  loaded active running Network Name Resolution
  systemd-timesyncd.service loaded active running Network Time Synchronization
  systemd-udevd.service     loaded active running Rule-based Manager for Device Events and Files

LOAD   = Reflects whether the unit definition was properly loaded.
ACTIVE = The high-level unit activation state, i.e. generalization of SUB.
SUB    = The low-level unit activation state, values depend on unit type.
7 loaded units listed. Pass --all to see loaded but inactive units, too.
To show all installed unit files use 'systemctl list-unit-files'.
```

### Step 2.16

```bash
exit
```

*Why an attacker does this:* Leaves the session.

**Expected output:**

```text
logout
Connection to 127.0.0.1 closed.
```

The last line comes from your own ssh program, not from the honeypot.

### Dashboard checks for scenario 2

Open `http://127.0.0.1:8000/` and click this session.

- [ ] The session is listed with IP `127.0.0.1`, user `admin` and password `P@ssw0rd`.
- [ ] All 15 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] The indicators (IOCs) for this session include: `http://169.254.169.254/latest/meta-data/` (url), `169.254.169.254` (ipv4), `http://169.254.169.254/latest/meta-data/iam/security-credentials/` (url).
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Scenario 3: Network mapping

**Story:** The attacker checks the network: interfaces, routes, ports, DNS and internet access.

**ATT&CK tactic:** Discovery (TA0007)

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `network1`

### Step 3.1

```bash
ifconfig
```

*Why an attacker does this:* Network interfaces (older tool).

**Expected output:**

```text
ens5: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001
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
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0
```

### Step 3.2

```bash
ip route
```

*Why an attacker does this:* Default gateway and local subnet: where to move next.

**Expected output:**

```text
default via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.0.2 via 172.31.32.1 dev ens5 proto dhcp src 172.31.37.204 metric 100 
172.31.32.0/20 dev ens5 proto kernel scope link src 172.31.37.204 metric 100 
172.31.32.1 dev ens5 proto dhcp scope link src 172.31.37.204 metric 100
```

### Step 3.3

```bash
netstat -tulpn
```

*Why an attacker does this:* Listening ports (older tool).

**Expected output:**

```text
(Not all processes could be identified, non-owned process info
 will not be shown, you would have to be root to see it all.)
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name    
tcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN      -                   
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      -                   
tcp6       0      0 :::22                   :::*                    LISTEN      -                   
udp        0      0 127.0.0.53:53           0.0.0.0:*                           -                   
```

### Step 3.4

```bash
ss -antp
```

*Why an attacker does this:* All TCP connections, including the attacker's own.

**Expected output:**

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
ESTAB  0      0      172.31.37.204:22      127.0.0.1:64610users:(("sshd",pid=538,fd=4))
LISTEN 0      128             [::]:22           [::]:*
```

**May differ:** the port after `127.0.0.1:` in the ESTAB line.

### Step 3.5

```bash
cat /etc/resolv.conf
```

*Why an attacker does this:* DNS settings; the search domain reveals the AWS region.

**Expected output:**

```text
# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).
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
search eu-central-1.compute.internal
```

### Step 3.6

```bash
dig example.com
```

*Why an attacker does this:* Checks that DNS works (needed to reach a C2 server).

**Expected output:**

```text

; <<>> DiG 9.18.30-0ubuntu0.22.04.2-Ubuntu <<>> example.com
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 63672
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 65494
;; QUESTION SECTION:
;example.com.			IN	A

;; ANSWER SECTION:
example.com.		292	IN	A	104.18.26.120
example.com.		292	IN	A	104.18.27.120

;; Query time: 19 msec
;; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)
;; WHEN: Sat Nov 07 13:58:12 EET 2026
;; MSG SIZE  rcvd: 72
```

**May differ:** the `id:` number and the `WHEN:` date.

### Step 3.7

```bash
nslookup google.com
```

*Why an attacker does this:* Same check with another tool.

**Expected output:**

```text
Server:		127.0.0.53
Address:	127.0.0.53#53

Non-authoritative answer:
Name:	google.com
Address: 172.217.23.46
```

### Step 3.8

```bash
ping -c 2 8.8.8.8
```

*Why an attacker does this:* Checks internet access.

**Expected output:**

```text
PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.
64 bytes from 8.8.8.8: icmp_seq=1 ttl=57 time=33.7 ms
64 bytes from 8.8.8.8: icmp_seq=2 ttl=57 time=31.8 ms

--- 8.8.8.8 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1009ms
rtt min/avg/max/mdev = 31.781/32.727/33.673/0.946 ms
```

### Step 3.9

```bash
curl -I http://example.com
```

*Why an attacker does this:* Checks outbound HTTP (needed to download tools).

**Expected output:**

```text
HTTP/1.1 200 OK
Server: nginx
Date: Sat, 07 Nov 2026 11:58:12 GMT
Content-Type: application/octet-stream
Content-Length: 0
Connection: keep-alive
```

**May differ:** the `Date:` header.

### Step 3.10

```bash
arp -a
```

*Why an attacker does this:* Neighbours on the local network.

**Expected output:**

```text
ip-172-31-32-1.eu-central-1.compute.internal (172.31.32.1) at 06:60:68:67:27:c7 [ether] on ens5
```

### Step 3.11

```bash
exit
```

*Why an attacker does this:* Leaves the session.

**Expected output:**

```text
logout
Connection to 127.0.0.1 closed.
```

The last line comes from your own ssh program, not from the honeypot.

### Dashboard checks for scenario 3

Open `http://127.0.0.1:8000/` and click this session.

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `network1`.
- [ ] All 10 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] The indicators (IOCs) for this session include: `example.com` (domain), `google.com` (domain), `8.8.8.8` (ipv4), `http://example.com` (url).
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Results

Fill in PASS or FAIL for each step. For a FAIL, write what you saw instead.

| Step | Command | PASS / FAIL | Notes |
|---|---|---|---|
| 1.1 | `uname -a` | | |
| 1.2 | `cat /proc/cpuinfo \| grep name \| wc -l` | | |
| 1.3 | `cat /proc/cpuinfo \| grep name \| head -n 1 \| awk '{print $...` | | |
| 1.4 | `free -m \| grep Mem \| awk '{print $2 ,$3, $4, $5, $6, $7}'` | | |
| 1.5 | `ls -lh $(which ls)` | | |
| 1.6 | `which ls` | | |
| 1.7 | `crontab -l` | | |
| 1.8 | `w` | | |
| 1.9 | `uname -m` | | |
| 1.10 | `top -bn1 \| head -5` | | |
| 1.11 | `lscpu \| grep Model` | | |
| 1.12 | `cd ~ && rm -rf .ssh && mkdir .ssh` | | |
| 1.13 | `exit` | | |
| 2.1 | `whoami` | | |
| 2.2 | `id` | | |
| 2.3 | `hostname` | | |
| 2.4 | `cat /etc/os-release` | | |
| 2.5 | `uptime` | | |
| 2.6 | `df -h` | | |
| 2.7 | `ps aux` | | |
| 2.8 | `ip a` | | |
| 2.9 | `ss -tulpn` | | |
| 2.10 | `cat /etc/passwd` | | |
| 2.11 | `last` | | |
| 2.12 | `ls -la /home` | | |
| 2.13 | `curl -s http://169.254.169.254/latest/meta-data/` | | |
| 2.14 | `curl -s http://169.254.169.254/latest/meta-data/iam/secur...` | | |
| 2.15 | `systemctl list-units --type=service --state=running` | | |
| 2.16 | `exit` | | |
| 3.1 | `ifconfig` | | |
| 3.2 | `ip route` | | |
| 3.3 | `netstat -tulpn` | | |
| 3.4 | `ss -antp` | | |
| 3.5 | `cat /etc/resolv.conf` | | |
| 3.6 | `dig example.com` | | |
| 3.7 | `nslookup google.com` | | |
| 3.8 | `ping -c 2 8.8.8.8` | | |
| 3.9 | `curl -I http://example.com` | | |
| 3.10 | `arp -a` | | |
| 3.11 | `exit` | | |

**Dashboard checks:** scenario 1 ☐ PASS ☐ FAIL · scenario 2 ☐ PASS ☐ FAIL · scenario 3 ☐ PASS ☐ FAIL

**Other things you noticed** (anything that would make an attacker suspect this is not a real server):

- 

When you finish, send this file back to Malak with the table filled in.
