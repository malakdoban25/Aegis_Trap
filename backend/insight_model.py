"""
The model slot of the insight pipeline: the fine-tuned Qwen3.5 GGUF, served by
llama-server (llama.cpp) on the same machine (Malak, 2026-12-11).

Off unless AEGIS_MODEL_PATH names the GGUF that llama-server was started with.
Then each command is sent exactly the way the model was trained and evaluated
(notebook A6/B4, finetuning/manual_test.py):

    prompt = prefix + sanitize(command) + suffix        (prompt_config.json, notebook A13)
    POST {AEGIS_LLAMA_URL}/completion   temperature 0, n_predict 160, stop <|im_end|>,
                                         json_schema = insight_schema.SCHEMA

The JSON schema makes llama.cpp's grammar sampler emit only the 4 keys in order,
enum values and at most 200 characters per sentence. The answer is still checked
by insight_schema.validate() in the worker; anything invalid becomes the fallback.

prompt_config.json is the training prompt of the deployed model (the short prompt,
not insight_schema.SYSTEM_PROMPT, which is the labeling prompt). A new model comes
with its own prompt_config.json: replace both together.

MODEL_ID names the model in the insight cache (GGUF hash + prompt hash), so a new
model or prompt never reuses old answers. None = no model: commands stay "pending".

Environment:
    AEGIS_MODEL_PATH   path of the GGUF llama-server serves (hashed once at start, a few seconds)
    AEGIS_LLAMA_URL    default http://127.0.0.1:8080
"""

import hashlib
import json
import os
import urllib.error
import urllib.request

import insight_schema

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "prompt_config.json")
LLAMA_URL = os.environ.get("AEGIS_LLAMA_URL", "http://127.0.0.1:8080").rstrip("/")
TIMEOUT = 180            # seconds for one answer; CPU inference takes ~7 s on the dev laptop
# llama-server was evaluated with -c 2048 (notebook B4). Training rows are far shorter;
# a longer line would not fit the context, so it is not sent.
MAX_COMMAND_CHARS = 4000


class ModelUnavailable(Exception):
    """llama-server is not reachable or still loading: the command stays queued and is retried."""


class ModelError(Exception):
    """This command could not be analyzed (too long, rejected, timed out): it gets the fallback."""


def load_config(path=CONFIG_PATH):
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    for key in ("system", "prefix", "suffix", "special_strings", "stop", "max_new_tokens"):
        if key not in cfg:
            raise ValueError(f"{path}: missing '{key}'")
    return cfg


def sanitize(command, special_strings):
    """Same as aegis_eval.sanitize (notebook A2): breaks chat-control tokens the attacker
    typed (<|im_end|>, </think>, ...) so llama-server reads them as plain text."""
    command = command.strip()
    for s in special_strings:
        if s in command:
            command = command.replace(s, s[0] + " " + s[1:])
    return command


def build_prompt(command, cfg):
    return cfg["prefix"] + sanitize(command, cfg["special_strings"]) + cfg["suffix"]


def request_body(command, cfg, constrained=True):
    body = {"prompt": build_prompt(command, cfg), "n_predict": cfg["max_new_tokens"],
            "temperature": 0, "stop": [cfg["stop"]], "cache_prompt": True}
    if constrained:
        body["json_schema"] = insight_schema.SCHEMA
    return body


def complete(command, cfg, url=LLAMA_URL, constrained=True, timeout=TIMEOUT):
    """The model's raw answer text for one command line."""
    if not isinstance(command, str) or len(command) > MAX_COMMAND_CHARS:
        raise ModelError("command too long for the model's context")
    data = json.dumps(request_body(command, cfg, constrained)).encode("utf-8")
    req = urllib.request.Request(url + "/completion", data=data,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            reply = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 503:                                   # model still loading
            raise ModelUnavailable("llama-server is loading") from e
        raise ModelError(f"llama-server answered HTTP {e.code}") from e
    except TimeoutError as e:                               # socket.timeout is TimeoutError
        raise ModelError("no answer in time") from e
    except urllib.error.URLError as e:
        if isinstance(e.reason, TimeoutError):
            raise ModelError("no answer in time") from e
        raise ModelUnavailable(f"llama-server not reachable at {url}: {e.reason}") from e
    except OSError as e:                                    # connection refused / reset
        raise ModelUnavailable(f"llama-server not reachable at {url}: {e}") from e
    content = reply.get("content") if isinstance(reply, dict) else None
    if not isinstance(content, str):
        raise ModelError("llama-server reply has no content")
    return content


def config_hash(cfg):
    """sha256 of the parsed config (line endings and key order don't matter)."""
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode("utf-8")).hexdigest()


def model_id_for(gguf_path, cfg_path=CONFIG_PATH):
    h = hashlib.sha256()
    with open(gguf_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    prompt_hash = config_hash(load_config(cfg_path))
    stem = os.path.splitext(os.path.basename(gguf_path))[0]
    return f"{stem}-{h.hexdigest()[:12]}-p{prompt_hash[:8]}"


_MODEL_PATH = os.environ.get("AEGIS_MODEL_PATH")
if _MODEL_PATH:
    if not os.path.isfile(_MODEL_PATH):
        raise RuntimeError(f"AEGIS_MODEL_PATH: no such file: {_MODEL_PATH}")
    CONFIG = load_config()
    MODEL_ID = model_id_for(_MODEL_PATH)
else:
    CONFIG = None
    MODEL_ID = None


def predict(command):
    """The model's answer (JSON text) for one raw command line, or None when there is no model."""
    if CONFIG is None:
        return None
    return complete(command, CONFIG)
