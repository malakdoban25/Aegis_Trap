# Aegis_Trap

An AI-assisted SSH honeypot. Every response the attacker sees comes from deterministic code; AI is used only to observe and report.

Based on Grad-LLM-Honeypot (MIT License), used with permission.

> **Note:** the setup and architecture sections below still describe the original LLM-based pipeline and are out of date.

## Setup Instructions

### 1. Prerequisites (one-time system setup)

The honeypot runs on CPU by default and can optionally use a GPU to accelerate LLM inference.

**Build tools (required on all platforms):**
- **Windows:** Install [Visual Studio Build Tools 2022](https://visualstudio.microsoft.com/visual-cpp-build-tools/) and select the **"Desktop development with C++"** workload during install.
- **Linux:** `sudo apt update && sudo apt install build-essential`

**Optional GPU acceleration:**
- **NVIDIA (CUDA):** Install the [CUDA Toolkit 12.1](https://developer.nvidia.com/cuda-12-1-0-download-archive).
- **AMD (ROCm):** Install ROCm from AMD's official documentation (Linux).
- **Vulkan (cross-platform):** Install up-to-date Vulkan-capable GPU drivers.
- **No GPU / unsupported GPU:** Skip this step and use the CPU-only install in step 4.

### 2. Create Virtual Environment

Create a Python virtual environment to isolate project dependencies:

**Windows:**
```powershell
python -m venv .venv
```

**Linux:**
```bash
# You may need to install the venv package first (e.g., sudo apt install python3-venv)
python3 -m venv .venv
```

### 3. Activate Virtual Environment

**Windows (PowerShell):**
```powershell
.venv\Scripts\Activate.ps1
```

**Linux:**
```bash
source .venv/bin/activate
```

### 4. Install Dependencies

First, ensure pip is up to date:

**Windows:**
```powershell
python -m pip install --upgrade pip
```

**Linux:**
```bash
python3 -m pip install --upgrade pip
```

Then install `llama-cpp-python` with the backend that matches your hardware, followed by the remaining dependencies.

**CPU only (default — works everywhere):**
```bash
pip install llama-cpp-python huggingface-hub paramiko rank_bm25 boto3
```

**NVIDIA GPU (CUDA):**
```bash
# Linux:               export CMAKE_ARGS="-DGGML_CUDA=on"
# Windows (PowerShell): $env:CMAKE_ARGS = "-DGGML_CUDA=on"
pip install llama-cpp-python --force-reinstall --no-cache-dir
pip install huggingface-hub paramiko rank_bm25 boto3
```

**AMD GPU (ROCm, Linux) or Vulkan (cross-platform):**
```bash
# ROCm (Linux):         export CMAKE_ARGS="-DGGML_HIPBLAS=on"
# Vulkan (Linux):       export CMAKE_ARGS="-DGGML_VULKAN=on"
# Vulkan (Windows PS):  $env:CMAKE_ARGS = "-DGGML_VULKAN=on"
pip install llama-cpp-python --force-reinstall --no-cache-dir
pip install huggingface-hub paramiko rank_bm25 boto3
```
If a GPU build fails, fall back to the **CPU only** command above.

### 5. Configure AWS Bedrock (optional — for analyst reports)

Install AWS CLI v2: https://awscli.amazonaws.com/AWSCLIV2.msi (Windows) or https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html (Linux)

Then run once:
```bash
aws configure
```
Enter your IAM user access key ID, secret key, and region `eu-central-1`. Use IAM user keys (not root) — the model access page is retired and models auto-enable on first invocation. If skipped, the honeypot runs normally but post-session reports are not generated.

The Bedrock analyzer uses the verified `eu.anthropic.claude-sonnet-4-6` inference profile by default. Newer Claude models require a geo/global inference profile ID (`eu.anthropic...`, `us.anthropic...`, `au.anthropic...`, or `global.anthropic...`) rather than the bare `anthropic...` model ID.

### 6. Generate SSH Server Key (one-time)

Required before first run:

```bash
ssh-keygen -t rsa -b 2048 -f Honeypot/server.key -N ""
```

### 7. Run the SSH Server

Set HF token persistently (one-time setup, required to download the private model):

**Windows:**
```powershell
setx HF_TOKEN "your_huggingface_token_here"
```

**Linux:**
```bash
echo 'export HF_TOKEN="your_huggingface_token_here"' >> ~/.bashrc
source ~/.bashrc
```

On first run the model downloads and caches locally (~986MB, one-time only).
Every subsequent run loads from cache instantly.

Start the honeypot SSH server:

**Windows:**
```powershell
cd Honeypot && python main.py
```

**Linux:**
```bash
cd Honeypot && python3 main.py
```

The server will start listening on `localhost:2222` by default.

### 8. Connect via SSH

Connect to the honeypot using SSH:

```bash
ssh -p 2222 anyuser@localhost
```

**Connection Details:**
- **Host:** localhost
- **Port:** 2222
- **Username:** any username (e.g., root, admin, user)
- **Password:** any password (all credentials accepted)

## New Features

### Enhanced Realism
- **Plain Terminal Output:** LLM responses no longer contain markdown code fences - outputs appear exactly as they would in a real SSH terminal
- **Deterministic OS Persona:** System fingerprinting commands (`uname`, `hostname`, `whoami`, `id`, `/etc/os-release`, `/etc/passwd`) return consistent, realistic Ubuntu 22.04 outputs
- **Stateful Virtual Filesystem:** Full support for file content storage with `cat`, `echo >`, and `echo >>` commands

### Improved Logging
- **Attacker IP Tracking:** Session logs now include attacker IP address in filename and session header
- **Per-Command Timestamps:** Every command and response is timestamped (ISO 8601 format)
- **Session Metadata:** Logs include start time, username, and attacker IP:port
- **Authentication Log:** Enhanced `logs/auth.log` includes IP addresses and timestamps

### Security Analysis
- **Automated Post-Session Analysis:** AWS Bedrock (Claude Sonnet 4.6) generates a structured analyst report per session on disconnect
- **Report covers:** credential spray analysis, attack timeline, MITRE ATT&CK mapping, IOCs, intent classification, risk assessment
- **Non-blocking:** report generation runs in a background thread; session JSON is written atomically regardless of Bedrock availability

### Thread Safety
- **Concurrent Session Support:** Thread-safe LLM inference prevents race conditions during multi-user sessions

## Manual Test Checklist

### Basic Connection Test
```bash
ssh -p 2222 testuser@localhost
```

### File System Operations
```bash
ls
pwd
touch note.txt
ls
echo "abc" > note.txt
cat note.txt
echo "def" >> note.txt
cat note.txt
```

### Fingerprinting Commands
```bash
uname -a
hostname
whoami
id
cat /etc/os-release
cat /etc/passwd
```

### Post-Session Verification
After disconnecting, verify:
1. `logs/auth.log` has entries for every auth attempt (including brute-force failures)
2. `logs/sessions/<IP>_<TIMESTAMP>.json` exists and contains credential history + full transcript
3. `logs/reports/<IP>_<TIMESTAMP>_report.md` contains Bedrock analyst report (if AWS configured)

### Expected Behavior
- All commands execute without markdown formatting in output
- `cat note.txt` returns the content written by `echo` commands
- System commands (uname, hostname, etc.) return identical output across sessions
- No crashes or mixed outputs during concurrent sessions

## Project Structure

```
Honeypot/
├── main.py                  # Entry point
├── ssh_server.py            # SSH server with Paramiko, session handling
├── llm.py                   # LLM wrapper with thread-safe inference
├── state_manager.py         # Command interception, OS persona, prompt building
├── vfs.py                   # Virtual filesystem with file content storage
├── bedrock_analyzer.py      # Post-session Bedrock analyst report generator
├── server.key.pub           # SSH server public key
└── logs/
    ├── auth.log             # All auth attempts globally (Cowrie-style)
    ├── sessions/            # Per-session JSON records
    └── reports/             # Bedrock analyst reports (markdown)
```

## Architecture

1. **SSH Layer** ([ssh_server.py](Honeypot/ssh_server.py)): Paramiko-based server accepts all credentials, spawns per-session threads, creates an isolated VFS per session
2. **Command Processing** ([state_manager.py](Honeypot/state_manager.py)): Five-tier routing — (1) hardcoded OS persona (uname, id, /proc, lscpu, etc.), (2) dynamic responses (uptime, ps, history, curl/wget), (3) privilege simulation (sudo/su/shadow), (4) VFS operations (cd, ls, find, cat, echo, mkdir, rm, cp, mv), (5) LLM fallback
3. **Virtual Filesystem** ([vfs.py](Honeypot/vfs.py)): In-memory filesystem seeded with realistic Ubuntu 22.04 directory tree; per-session, discarded on disconnect
4. **LLM Inference** ([llm.py](Honeypot/llm.py)): Thread-safe BidoShafie/honeypot-qwen2.5-1.5b model (Qwen2.5-1.5b-Instruct Q4_K_M GGUF) generates terminal responses for unhandled commands via a five-stage pipeline:
   1. **BM25 RAG retrieval** — score the incoming command against all 1,652 dataset entries (tokenized on whitespace + path separators, list form so term frequency is used) via `rank_bm25.BM25Okapi.get_scores()`; pick the top-1 match (tie-break by shorter input)
   2. **Prompt assembly** — instruction header + persona block (hostname, private IP, instance, CPU, OS, kernel, user, cwd) + retrieved example injected as an in-context demonstration + the final `$ {command}` line
   3. **KV prefix cache reuse** — `LlamaRAMCache` (2 GiB) wired in via `Llama.set_cache()` automatically detects the longest token-prefix shared with prior cached prompts and skips prefill on it. The instruction + hardcoded persona fields (everything up to `User:`) are byte-identical across all calls and therefore prefilled exactly once; subsequent commands at the same `(user, cwd)` reuse even more of the prefix. Greedy decoding makes output bit-identical to cold evaluation.
   4. **Greedy generation** — serialized through an `inference_lock`. `temperature=0.0`, `top_p=1.0`, `repeat_penalty=1.1`, `max_tokens=512`, with stop sequences (`"\n$ "`, `"\nubuntu@"`, `"\n\n\n"`) to cut off fabricated next-turn shell prompts.
   5. **Response cleaning** — truncate at the first stop-token, drop any line beginning with `$ ` (fabricated continuation), strip markdown code fences, return plain terminal text.
5. **Logging & Analysis** ([bedrock_analyzer.py](Honeypot/bedrock_analyzer.py)): Session transcript accumulated in-memory, written as structured JSON on disconnect (`logs/sessions/`). AWS Bedrock (Claude Sonnet 4.6, temperature=0) generates a 9-section analyst report (`logs/reports/`) in a background thread. `auth.log` retains all auth attempts globally.

