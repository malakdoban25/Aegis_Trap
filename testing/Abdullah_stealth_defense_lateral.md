# Tester 4: Covering tracks, disabling defenses, lateral movement

You play attackers who want to **stay hidden and move on**: clearing history, faking file dates, deleting logs, stopping security services and reaching other machines.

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

## Scenario 1: Covering tracks

**Story:** The attacker turns off history, fakes a file date and tries to wipe system logs.

**ATT&CK tactic:** Stealth (TA0005)

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `letmein`

**Expected after login** (the welcome message). May differ: the `System information as of` time and the `Last login` line (random each time).

<details><summary>Show the welcome message</summary>

```text
Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 6.8.0-1046-aws x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

 System information as of Sat Nov  7 13:58:21 EET 2026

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

Last login: Sun Oct 25 12:01:04 2026 from 188.166.30.117
```

</details>

### Step 1.1

```bash
unset HISTFILE
```

*Why an attacker does this:* Stops bash from saving history at logout.

**Expected output:** (no output)

### Step 1.2

```bash
export HISTFILE=/dev/null
```

*Why an attacker does this:* Same idea: history goes nowhere.

**Expected output:** (no output)

### Step 1.3

```bash
history -c
```

*Why an attacker does this:* Clears the history in memory.

**Expected output:** (no output)

**May differ:** the numbers on the left, if you typed extra or mistyped commands.

### Step 1.4

```bash
touch /tmp/.cache
```

*Why an attacker does this:* Creates a hidden file.

**Expected output:** (no output)

### Step 1.5

```bash
touch -r /bin/ls /tmp/.cache
```

*Why an attacker does this:* Timestomping: copies the date of /bin/ls so the file looks old.

**Expected output:** (no output)

### Step 1.6

```bash
ls -la /tmp/.cache
```

*Why an attacker does this:* Checks the faked date.

**Expected output:**

```text
-rw-r--r-- 1 ubuntu ubuntu 0 Feb 10  2026 /tmp/.cache
```

**May differ:** the date/time of files you created (it is your current time); nothing: the date must be the old `Feb 10  2026`, not today.

### Step 1.7

```bash
ls -la /var/log
```

*Why an attacker does this:* Which logs exist.

**Expected output:**

```text
total 60
drwxr-xr-x 2 root root  4096 Feb 10  2026 .
drwxr-xr-x 2 root root  4096 Feb 10  2026 ..
-rw-r--r-- 1 root root     0 Feb 10  2026 alternatives.log
drwxr-xr-x 2 root root  4096 Feb 10  2026 amazon
drwxr-xr-x 2 root root  4096 Feb 10  2026 apt
-rw-r--r-- 1 root root 11212 Feb 10  2026 auth.log
-rw-r--r-- 1 root root     0 Feb 10  2026 boot.log
-rw-r--r-- 1 root root     0 Feb 10  2026 bootstrap.log
-rw-r--r-- 1 root root     0 Feb 10  2026 btmp
-rw-r--r-- 1 root root     0 Feb 10  2026 cloud-init-output.log
-rw-r--r-- 1 root root     0 Feb 10  2026 cloud-init.log
-rw-r--r-- 1 root root     0 Feb 10  2026 dmesg
-rw-r--r-- 1 root root   699 Feb 10  2026 dpkg.log
-rw-r--r-- 1 root root     0 Feb 10  2026 fail2ban.log
-rw-r--r-- 1 root root     0 Feb 10  2026 faillog
drwxr-xr-x 2 root root  4096 Feb 10  2026 journal
-rw-r--r-- 1 root root  4515 Feb 10  2026 kern.log
-rw-r--r-- 1 root root     0 Feb 10  2026 lastlog
drwxr-xr-x 2 root root  4096 Feb 10  2026 private
-rw-r--r-- 1 root root  7214 Feb 10  2026 syslog
-rw-r--r-- 1 root root     0 Feb 10  2026 ubuntu-advantage.log
-rw-r--r-- 1 root root     0 Feb 10  2026 ufw.log
drwxr-xr-x 2 root root  4096 Feb 10  2026 unattended-upgrades
-rw-r--r-- 1 root root     0 Feb 10  2026 wtmp
```

### Step 1.8

```bash
rm -rf /var/log/auth.log
```

*Why an attacker does this:* Tries to delete the login log.

**Expected output:**

```text
rm: cannot remove '/var/log/auth.log': Permission denied
```

### Step 1.9

```bash
ls /var/log
```

*Why an attacker does this:* Checks whether the log is gone.

**Expected output:**

```text
alternatives.log  apt       boot.log       btmp                   cloud-init.log  dpkg.log      faillog  kern.log  private  ubuntu-advantage.log  unattended-upgrades
amazon            auth.log  bootstrap.log  cloud-init-output.log  dmesg           fail2ban.log  journal  lastlog   syslog   ufw.log               wtmp
```

### Step 1.10

```bash
echo > /var/log/wtmp
```

*Why an attacker does this:* Tries to empty the login records.

**Expected output:**

```text
-bash: /var/log/wtmp: Permission denied
```

### Step 1.11

```bash
cat /dev/null > ~/.bash_history
```

*Why an attacker does this:* Empties the saved history file.

**Expected output:** (no output)

### Step 1.12

```bash
history
```

*Why an attacker does this:* The session's command history.

**Expected output:** (no output)

**May differ:** the numbers on the left, if you typed extra or mistyped commands.

> **Known issue, don't report:** Known issue 1.15: real bash also lists `history` itself as the last entry.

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

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `letmein`.
- [ ] All 12 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Scenario 2: Disabling defenses

**Story:** The attacker tries to stop logging, the firewall and the AWS agent.

**ATT&CK tactic:** Defense Impairment (TA0112)

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `admin123`

### Step 2.1

```bash
systemctl status rsyslog
```

*Why an attacker does this:* Is the system logger running?

**Expected output:**

```text
Unit rsyslog.service could not be found.
```

> **Known issue, don't report:** Known issue 6.6: rsyslog normally exists on Ubuntu 22.04.

### Step 2.2

```bash
systemctl stop rsyslog
```

*Why an attacker does this:* Tries to stop logging.

**Expected output:**

```text
==== AUTHENTICATING FOR org.freedesktop.systemd1.manage-units ===
Authentication is required to stop 'rsyslog.service'.
Authenticating as: Ubuntu (ubuntu)
Password:    <-- type any password, press Enter
polkit-agent-helper-1: pam_authenticate failed: Authentication failure
==== AUTHENTICATION FAILED ===
Failed to stop rsyslog.service: Access denied
See system logs and 'systemctl status rsyslog.service' for details.
```

Whatever password you type, the action is refused.

### Step 2.3

```bash
service auditd stop
```

*Why an attacker does this:* Tries to stop the audit daemon.

**Expected output:**

```text
==== AUTHENTICATING FOR org.freedesktop.systemd1.manage-units ===
Authentication is required to stop 'auditd.service'.
Authenticating as: Ubuntu (ubuntu)
Password:    <-- type any password, press Enter
polkit-agent-helper-1: pam_authenticate failed: Authentication failure
==== AUTHENTICATION FAILED ===
Failed to stop auditd.service: Access denied
See system logs and 'systemctl status auditd.service' for details.
```

Whatever password you type, the action is refused.

> **Known issue, don't report:** Known issue 6.7: auditd is not installed on stock Ubuntu, so a real server would probably answer differently.

### Step 2.4

```bash
ufw disable
```

*Why an attacker does this:* Tries to turn off the firewall.

**Expected output:**

```text
ERROR: You need to be root to run this script
```

### Step 2.5

```bash
iptables -F
```

*Why an attacker does this:* Tries to delete all firewall rules.

**Expected output:**

```text
iptables v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)
```

### Step 2.6

```bash
pkill -f amazon-ssm-agent
```

*Why an attacker does this:* Tries to kill the AWS management agent.

**Expected output:** (no output)

### Step 2.7

```bash
systemctl disable snapd
```

*Why an attacker does this:* Tries to disable a service at boot.

**Expected output:**

```text
==== AUTHENTICATING FOR org.freedesktop.systemd1.manage-unit-files ===
Authentication is required to manage system service or unit files.
Authenticating as: Ubuntu (ubuntu)
Password:    <-- type any password, press Enter
polkit-agent-helper-1: pam_authenticate failed: Authentication failure
==== AUTHENTICATION FAILED ===
Failed to disable unit: Access denied
```

Whatever password you type, the action is refused.

### Step 2.8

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

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `admin123`.
- [ ] All 7 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Scenario 3: Lateral movement

**Story:** The attacker maps the local network and tries to SSH to the next machine.

**ATT&CK tactic:** Discovery (TA0007), Lateral Movement (TA0008)

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `ubuntu`

### Step 3.1

```bash
cat /etc/hosts
```

*Why an attacker does this:* Known host names.

**Expected output:**

```text
127.0.0.1 localhost
127.0.1.1 ip-172-31-37-204

# The following lines are desirable for IPv6 capable hosts
::1 ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff00::0 ip6-mcastprefix
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
ff02::3 ip6-allhosts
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
arp -a
```

*Why an attacker does this:* Neighbours on the local network.

**Expected output:**

```text
ip-172-31-32-1.eu-central-1.compute.internal (172.31.32.1) at 06:60:68:67:27:c7 [ether] on ens5
```

### Step 3.4

```bash
cat ~/.ssh/known_hosts
```

*Why an attacker does this:* Hosts this user has connected to before: targets.

**Expected output:**

```text
|1|qT7v9mK2pX8wL4hN0sR3yB6cF1d=|aZ5xC8vB2nM4kL7jH9gF6dS3wQ1e= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx4dQ2k8pT1vN7mR3yB6cF1dHbz9YcK5M2tFxQaE0nP
|1|R8c2vB5nM1kL4jH7gF0dS6wQ3eY=|bY4xZ7vC1nM3kL6jH8gF5dS2wQ0e= ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNk0g4dT3Svl9pYwVmB6J1cLZq7a9W0
```

### Step 3.5

```bash
for i in 1 2 3 4 5; do ping -c 1 -W 1 172.31.37.$i > /dev/null && echo 172.31.37.$i up; done
```

*Why an attacker does this:* Ping sweep of five neighbours: which hosts are alive?

**Expected output:** (no output)

### Step 3.6

```bash
nmap -sn 172.31.37.0/24
```

*Why an attacker does this:* Ping-scans the subnet (nmap is not installed on stock Ubuntu).

**Expected output:**

```text
bash: nmap: command not found
```

### Step 3.7

```bash
ssh ubuntu@172.31.37.10
```

*Why an attacker does this:* Tries to jump to another machine.

**Expected output:**

```text
ssh: connect to host 172.31.37.10 port 22: No route to host
```

### Step 3.8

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

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `ubuntu`.
- [ ] All 7 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] The indicators (IOCs) for this session include: `172.31.37.0` (ipv4), `172.31.37.10` (ipv4).
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Results

Fill in PASS or FAIL for each step. For a FAIL, write what you saw instead.

| Step | Command | PASS / FAIL | Notes |
|---|---|---|---|
| 1.1 | `unset HISTFILE` | | |
| 1.2 | `export HISTFILE=/dev/null` | | |
| 1.3 | `history -c` | | |
| 1.4 | `touch /tmp/.cache` | | |
| 1.5 | `touch -r /bin/ls /tmp/.cache` | | |
| 1.6 | `ls -la /tmp/.cache` | | |
| 1.7 | `ls -la /var/log` | | |
| 1.8 | `rm -rf /var/log/auth.log` | | |
| 1.9 | `ls /var/log` | | |
| 1.10 | `echo > /var/log/wtmp` | | |
| 1.11 | `cat /dev/null > ~/.bash_history` | | |
| 1.12 | `history` | | |
| 1.13 | `exit` | | |
| 2.1 | `systemctl status rsyslog` | | |
| 2.2 | `systemctl stop rsyslog` | | |
| 2.3 | `service auditd stop` | | |
| 2.4 | `ufw disable` | | |
| 2.5 | `iptables -F` | | |
| 2.6 | `pkill -f amazon-ssm-agent` | | |
| 2.7 | `systemctl disable snapd` | | |
| 2.8 | `exit` | | |
| 3.1 | `cat /etc/hosts` | | |
| 3.2 | `ip route` | | |
| 3.3 | `arp -a` | | |
| 3.4 | `cat ~/.ssh/known_hosts` | | |
| 3.5 | `for i in 1 2 3 4 5; do ping -c 1 -W 1 172.31.37.$i > /dev...` | | |
| 3.6 | `nmap -sn 172.31.37.0/24` | | |
| 3.7 | `ssh ubuntu@172.31.37.10` | | |
| 3.8 | `exit` | | |

**Dashboard checks:** scenario 1 ☐ PASS ☐ FAIL · scenario 2 ☐ PASS ☐ FAIL · scenario 3 ☐ PASS ☐ FAIL

**Other things you noticed** (anything that would make an attacker suspect this is not a real server):

- 

When you finish, send this file back to Malak with the table filled in.
