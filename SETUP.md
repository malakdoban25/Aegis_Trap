# Set up Aegis-Trap on your laptop

For Windows 10/11 and PowerShell. Use a new folder: don't mix this with an older copy.

## 1. Install once

- [Git for Windows](https://git-scm.com/download/win)
- [Python](https://www.python.org/downloads/) (3.14 was used for testing). Tick **Add python.exe to PATH** in the installer.

Open a **new** PowerShell window and check both. Each must print a version number:

```powershell
git --version
python --version
```

## 2. Get the project

```powershell
git clone https://github.com/malakdoban25/Aegis_Trap.git
```
```powershell
cd Aegis_Trap
```
```powershell
python -m venv .venv
```
```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt -r backend\requirements.txt
```
```powershell
ssh-keygen -t rsa -b 2048 -f Honeypot\server.key -N '""'
```

Run every command below from this `Aegis_Trap` folder.

## 3. Get the AI model and the program that runs it

**The insight model** (1.3 GB): download `model-Q4_K_M.gguf` from the Hugging Face page Malak
sends, and put it in a folder named `finetuning`, so that this file exists:

```
Aegis_Trap\finetuning\model-Q4_K_M.gguf
```

**llama.cpp** (runs the model; use exactly this build, the one we tested):

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/ggml-org/llama.cpp/releases/download/b12846/llama-b12846-bin-win-cpu-x64.zip -OutFile llama.zip
```
```powershell
Expand-Archive llama.zip -DestinationPath llama.cpp
```

Check that both are in place. Both lines must say `True`:

```powershell
Test-Path finetuning\model-Q4_K_M.gguf, llama.cpp\llama-server.exe
```

## 4. Start it

```powershell
powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1 -Model finetuning\model-Q4_K_M.gguf -LlamaServer .\llama.cpp\llama-server.exe
```

Expected: three new windows (model, backend, honeypot) and these lines. Loading the model
can take up to 2 minutes.

```
Aegis model up: http://127.0.0.1:8080/ ...
Backend up:  http://127.0.0.1:8000/
Honeypot up: ssh -p 2222 ubuntu@127.0.0.1
```

## 5. Use it

Open the dashboard at `http://127.0.0.1:8000/`. Then attack the honeypot from a second
PowerShell window, by hand (any password works, `root` is always refused):

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

or with a scripted attack (run it from the `Aegis_Trap` folder):

```powershell
.venv\Scripts\python.exe tools\lab_attacker.py miner_dropper --pace human
```

Each command gets its insight (intent, effect, stage, danger) a few seconds later.

**The threat report** is written by Claude on Amazon Bedrock, which needs the project's AWS
access and costs money per report. On your laptop the Threat report tab therefore shows only
the sections written by code, with the badge "No AI sections". That is expected.

To stop, close the windows.

## Get the latest version later

```powershell
git pull
```
```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt -r backend\requirements.txt
```

## Problems

| Message | What to do |
|---|---|
| `git` or `python` is not recognized | Install it (step 1), then open a new PowerShell window |
| `No venv found` or `No host key` | Run the last three commands of step 2 again |
| `Model file not found` or `llama-server not found` | Repeat the check at the end of step 3 |
| A DLL such as `VCRUNTIME140.dll` is missing | Install Microsoft's Visual C++ Redistributable (x64) |
| Port already in use, or `Backend did not start` | Close the windows of an earlier run, then start again |
| SSH says `REMOTE HOST IDENTIFICATION HAS CHANGED` | Run `ssh-keygen -R "[127.0.0.1]:2222"`, then connect again |
