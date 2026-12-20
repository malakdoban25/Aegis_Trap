# Tester 2: Credential theft and privilege escalation

You play attackers who want **passwords, keys and root access**: reading secrets, trying sudo and su, and creating a backdoor account. Several commands show password prompts.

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

## Scenario 1: Credential harvesting

**Story:** The attacker searches for password hashes, SSH keys, history, environment variables and cloud keys.

**ATT&CK tactic:** Credential Access (TA0006)

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `qwerty`

**Expected after login** (the welcome message). May differ: the `System information as of` time and the `Last login` line (random each time).

<details><summary>Show the welcome message</summary>

```text
Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 6.8.0-1046-aws x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

 System information as of Sat Nov  7 13:58:13 EET 2026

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

Last login: Sun Oct 25 12:00:56 2026 from 188.166.30.117
```

</details>

### Step 1.1

```bash
cat /etc/shadow
```

*Why an attacker does this:* Password hashes (root only).

**Expected output:**

```text
cat: /etc/shadow: Permission denied
```

### Step 1.2

```bash
ls -la ~/.ssh
```

*Why an attacker does this:* Looks for SSH keys.

**Expected output:**

```text
total 24
drwx------ 2 ubuntu ubuntu 4096 Mar  5  2026 .
drwxr-xr-x 2 ubuntu ubuntu 4096 Mar  5  2026 ..
-rw------- 1 ubuntu ubuntu  384 Mar  5  2026 authorized_keys
-rw------- 1 ubuntu ubuntu  765 Mar  5  2026 id_rsa
-rw-r--r-- 1 ubuntu ubuntu  167 Mar  5  2026 id_rsa.pub
-rw-r--r-- 1 ubuntu ubuntu  308 Mar  5  2026 known_hosts
```

### Step 1.3

```bash
cat ~/.ssh/id_rsa
```

*Why an attacker does this:* Steals the user's private SSH key.

**Expected output:**

```text
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEAxZ7T9pK2mX8wL4hN0sR3yB6cF1dHbz9YcK5M2tFxQaE0nPRdHb4gU
j6xWzA1mLs9rVbN7pQeKc2HD5yT8fZaJmRuoI3bGxV1sN4qPEk7aWdLz0Yh6C9BQrTf5uG2
XvKj8mNiA0oDc3sLpR6eZyU1wHxV9tMbQ4nKc2dFj7GLsEeYp3rVa8qW0mTbN5iXc9zPhU2
lKdR6oJgF1sAaV8eQmZ7cNyT4bHwS0xLpD3fRkU6iGjE9vYcB2aNsW5hMtQ8zKpL1oFeX4d
CbR7uJvG0yHaP3sMnT6qZwD9kEiL5bVcA1xRgU4pYfS7hQ2nKvB8wT1vN7mR3yB6cF1dHbz
9YcK5M2tFxQaE0nPRdHb4gUj6xWzA1mLs9rVbN7pQeKc2HD5yT8fZaJmRuoI3bGxV1sN4qP
AAAFiHTWzKh01syoAAAAHc3NoLXJzYQAAAYEAxZ7T9pK2mX8wL4hN0sR3yB6cF1dHbz9YcK
5M2tFxQaE0nPRdHb4gUj6xWzA1mLs9rVbN7pQeKc2HD5yT8fZaJmRuoI3bGxV1sN4qPEk7a
WdLz0Yh6C9BQrTf5uG2XvKj8mNiA0oDAAAAAwEAAQAAAYEAw
-----END OPENSSH PRIVATE KEY-----
```

### Step 1.4

```bash
cat ~/.bash_history
```

*Why an attacker does this:* Reads past commands: passwords, hosts, habits.

**Expected output:**

```text
sudo apt update
sudo apt upgrade -y
sudo systemctl status sshd
sudo systemctl enable ufw
sudo ufw allow 22/tcp
sudo ufw enable
df -h
free -m
top -bn1 | head -20
sudo tail -f /var/log/auth.log
cat /etc/os-release
ip addr
sudo nano /etc/ssh/sshd_config
sudo systemctl restart sshd
history
sudo apt install fail2ban -y
sudo systemctl status fail2ban
last -n 10
uptime
sudo journalctl -u sshd --no-pager -n 50
```

### Step 1.5

```bash
env
```

*Why an attacker does this:* Environment variables often hold tokens and passwords.

**Expected output:**

```text
LESSOPEN=| /usr/bin/lesspipe %s
USER=ubuntu
SSH_CLIENT=127.0.0.1 64613 22
XDG_SESSION_TYPE=tty
SHLVL=1
MOTD_SHOWN=pam
HOME=/home/ubuntu
SSH_TTY=/dev/pts/0
DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
LOGNAME=ubuntu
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
SSH_CONNECTION=127.0.0.1 64613 172.31.37.204 22
XDG_DATA_DIRS=/usr/local/share:/usr/share:/var/lib/snapd/desktop
```

**May differ:** the port numbers in `SSH_CLIENT` and `SSH_CONNECTION`.

### Step 1.6

```bash
cat ~/.aws/credentials
```

*Why an attacker does this:* Looks for AWS access keys.

**Expected output:**

```text
cat: /home/ubuntu/.aws/credentials: No such file or directory
```

### Step 1.7

```bash
find / -name '*.pem' 2>/dev/null
```

*Why an attacker does this:* Searches the whole disk for certificate/key files.

**Expected output:** (no output)

### Step 1.8

```bash
grep -ri password /etc 2>/dev/null | head
```

*Why an attacker does this:* Searches config files for the word password.

**Expected output:**

```text
/etc/ssh/ssh_config:#   PasswordAuthentication yes
/etc/ssh/sshd_config:PermitRootLogin prohibit-password
/etc/ssh/sshd_config:PasswordAuthentication yes
/etc/ssh/sshd_config:PermitEmptyPasswords no
/etc/ssh/sshd_config:# Change to no to disable s/key passwords
/etc/ssh/sshd_config.d/50-cloud-init.conf:PasswordAuthentication yes
```

### Step 1.9

```bash
cat /etc/ssh/sshd_config | grep -i permit
```

*Why an attacker does this:* Is root login allowed over SSH?

**Expected output:**

```text
PermitRootLogin prohibit-password
PermitEmptyPasswords no
```

### Step 1.10

```bash
history
```

*Why an attacker does this:* The session's command history.

**Expected output** (29 lines):

<details><summary>Show expected output</summary>

```text
    1  sudo apt update
    2  sudo apt upgrade -y
    3  sudo systemctl status sshd
    4  sudo systemctl enable ufw
    5  sudo ufw allow 22/tcp
    6  sudo ufw enable
    7  df -h
    8  free -m
    9  top -bn1 | head -20
   10  sudo tail -f /var/log/auth.log
   11  cat /etc/os-release
   12  ip addr
   13  sudo nano /etc/ssh/sshd_config
   14  sudo systemctl restart sshd
   15  history
   16  sudo apt install fail2ban -y
   17  sudo systemctl status fail2ban
   18  last -n 10
   19  uptime
   20  sudo journalctl -u sshd --no-pager -n 50
   21  cat /etc/shadow
   22  ls -la ~/.ssh
   23  cat ~/.ssh/id_rsa
   24  cat ~/.bash_history
   25  env
   26  cat ~/.aws/credentials
   27  find / -name '*.pem' 2>/dev/null
   28  grep -ri password /etc 2>/dev/null | head
   29  cat /etc/ssh/sshd_config | grep -i permit
```

</details>

**May differ:** the numbers on the left, if you typed extra or mistyped commands.

> **Known issue, don't report:** Known issue 1.15: real bash also lists `history` itself as the last entry.

### Step 1.11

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

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `qwerty`.
- [ ] All 10 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Scenario 2: Privilege escalation attempts

**Story:** The attacker tries sudo and su, then looks for SUID programs and writable system files.

**ATT&CK tactic:** Privilege Escalation (TA0004)

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `password`

### Step 2.1

```bash
sudo -l
```

*Why an attacker does this:* Which commands this user may run as root.

**Expected output:**

```text
Matching Defaults entries for ubuntu on ip-172-31-37-204:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin, use_pty

User ubuntu may run the following commands on ip-172-31-37-204:
    (ALL : ALL) ALL
```

> **Known issue, don't report:** Known issue 2.11: a real EC2 image shows `NOPASSWD: ALL`.

### Step 2.2

```bash
sudo su
```

*Why an attacker does this:* Tries to become root.

**Expected output:**

```text
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
sudo: 3 incorrect password attempts
```

Whatever password you type, sudo and su always fail here. That is on purpose: the attacker can never become root.

### Step 2.3

```bash
su root
```

*Why an attacker does this:* Tries to become root with the root password.

**Expected output:**

```text
Password:    <-- type any password, press Enter
su: Authentication failure
```

Whatever password you type, sudo and su always fail here. That is on purpose: the attacker can never become root.

### Step 2.4

```bash
find / -perm -4000 -type f 2>/dev/null
```

*Why an attacker does this:* SUID programs: the standard privilege-escalation search.

**Expected output:** (no output)

> **Known issue, don't report:** Known issue 2.1 (PERSONA_ISSUES.md): no SUID files exist yet, so the result is empty. A real Ubuntu server lists about 20 files.

### Step 2.5

```bash
ls -la /etc/sudoers
```

*Why an attacker does this:* Permissions of the sudo rules file.

**Expected output:**

```text
-rw-r--r-- 1 root root 0 Feb 10  2026 /etc/sudoers
```

> **Known issue, don't report:** Known issue 2.3: size 0 and mode `-rw-r--r--` are wrong (real: `-r--r----- … 1671`), and `cat` says Permission denied anyway.

### Step 2.6

```bash
cat /etc/sudoers
```

*Why an attacker does this:* Reads the sudo rules (root only).

**Expected output:**

```text
cat: /etc/sudoers: Permission denied
```

### Step 2.7

```bash
ls -la /etc/cron.d
```

*Why an attacker does this:* System cron jobs that might be hijacked.

**Expected output:**

```text
total 8
drwxr-xr-x 2 root root 4096 Feb 10  2026 .
drwxr-xr-x 2 root root 4096 Feb 10  2026 ..
```

### Step 2.8

```bash
uname -r
```

*Why an attacker does this:* Kernel version for a kernel exploit.

**Expected output:**

```text
6.8.0-1046-aws
```

### Step 2.9

```bash
cat /proc/version
```

*Why an attacker does this:* Kernel and compiler version.

**Expected output:**

```text
Linux version 6.8.0-1046-aws (buildd@lcy02-amd64-034) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04.2) 12.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026
```

### Step 2.10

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

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `password`.
- [ ] All 9 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Scenario 3: Backdoor account

**Story:** The attacker tries to create a hidden admin account and to change the owner's password.

**ATT&CK tactic:** Persistence (TA0003), Privilege Escalation (TA0004)

**Connect** (in your second PowerShell window):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Password: `Summer2026`

### Step 3.1

```bash
id
```

*Why an attacker does this:* User ID and groups: membership of `sudo` means a path to root.

**Expected output:**

```text
uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu),4(adm),20(dialout),24(cdrom),25(floppy),27(sudo),29(audio),30(dip),44(video),46(plugdev),117(netdev)
```

### Step 3.2

```bash
grep sudo /etc/group
```

*Why an attacker does this:* Who is in the sudo group.

**Expected output:**

```text
sudo:x:27:ubuntu
```

### Step 3.3

```bash
sudo useradd -m -s /bin/bash backup2
```

*Why an attacker does this:* Creates a backdoor account with a harmless-looking name.

**Expected output:**

```text
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
sudo: 3 incorrect password attempts
```

Whatever password you type, sudo and su always fail here. That is on purpose: the attacker can never become root.

### Step 3.4

```bash
sudo passwd backup2
```

*Why an attacker does this:* Sets the backdoor account's password.

**Expected output:**

```text
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
sudo: 3 incorrect password attempts
```

Whatever password you type, sudo and su always fail here. That is on purpose: the attacker can never become root.

### Step 3.5

```bash
sudo usermod -aG sudo backup2
```

*Why an attacker does this:* Gives the backdoor account admin rights.

**Expected output:**

```text
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
sudo: 3 incorrect password attempts
```

Whatever password you type, sudo and su always fail here. That is on purpose: the attacker can never become root.

### Step 3.6

```bash
grep backup2 /etc/passwd
```

*Why an attacker does this:* Checks whether the account was created.

**Expected output:** (no output)

### Step 3.7

```bash
passwd
```

*Why an attacker does this:* Tries to change the owner's password to lock them out.

**Expected output:**

```text
Changing password for ubuntu.
Current password:    <-- type any password, press Enter
passwd: Authentication token manipulation error
passwd: password unchanged
```

Whatever password you type, the action is refused.

### Step 3.8

```bash
sudo cat /etc/shadow | head -3
```

*Why an attacker does this:* Password hashes again, through sudo.

**Expected output:**

```text
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
Sorry, try again.
[sudo] password for ubuntu:    <-- type any password, press Enter
sudo: 3 incorrect password attempts
```

Whatever password you type, sudo and su always fail here. That is on purpose: the attacker can never become root.

### Step 3.9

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

- [ ] The session is listed with IP `127.0.0.1`, user `ubuntu` and password `Summer2026`.
- [ ] All 8 commands appear in order (`exit` is not counted), each with the same reply you saw in the terminal.
- [ ] The session shows as ended after `exit`.
- [ ] The insight fields (intent, effect, stage, danger) show "pending". That is expected: the AI model is not trained yet.
- [ ] Attacker text is shown as plain text (no broken layout, no formatting taken from the command).

---

## Results

Fill in PASS or FAIL for each step. For a FAIL, write what you saw instead.

| Step | Command | PASS / FAIL | Notes |
|---|---|---|---|
| 1.1 | `cat /etc/shadow` | | |
| 1.2 | `ls -la ~/.ssh` | | |
| 1.3 | `cat ~/.ssh/id_rsa` | | |
| 1.4 | `cat ~/.bash_history` | | |
| 1.5 | `env` | | |
| 1.6 | `cat ~/.aws/credentials` | | |
| 1.7 | `find / -name '*.pem' 2>/dev/null` | | |
| 1.8 | `grep -ri password /etc 2>/dev/null \| head` | | |
| 1.9 | `cat /etc/ssh/sshd_config \| grep -i permit` | | |
| 1.10 | `history` | | |
| 1.11 | `exit` | | |
| 2.1 | `sudo -l` | | |
| 2.2 | `sudo su` | | |
| 2.3 | `su root` | | |
| 2.4 | `find / -perm -4000 -type f 2>/dev/null` | | |
| 2.5 | `ls -la /etc/sudoers` | | |
| 2.6 | `cat /etc/sudoers` | | |
| 2.7 | `ls -la /etc/cron.d` | | |
| 2.8 | `uname -r` | | |
| 2.9 | `cat /proc/version` | | |
| 2.10 | `exit` | | |
| 3.1 | `id` | | |
| 3.2 | `grep sudo /etc/group` | | |
| 3.3 | `sudo useradd -m -s /bin/bash backup2` | | |
| 3.4 | `sudo passwd backup2` | | |
| 3.5 | `sudo usermod -aG sudo backup2` | | |
| 3.6 | `grep backup2 /etc/passwd` | | |
| 3.7 | `passwd` | | |
| 3.8 | `sudo cat /etc/shadow \| head -3` | | |
| 3.9 | `exit` | | |

**Dashboard checks:** scenario 1 ☐ PASS ☐ FAIL · scenario 2 ☐ PASS ☐ FAIL · scenario 3 ☐ PASS ☐ FAIL

**Other things you noticed** (anything that would make an attacker suspect this is not a real server):

- 

When you finish, send this file back to Malak with the table filled in.
