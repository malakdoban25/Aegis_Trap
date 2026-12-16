"""
Threat report written by Claude on Amazon Bedrock (Malak, 2026-12-17: the local
report model stays as a proof of concept; with the CPU-only AWS budget the report
goes to Bedrock).

Same contract as report_model.generate(): the model reads the same brief
(report_brief.py, already sanitized; never the raw session or the honeypot's
replies) with the same system prompt (report_model.REPORT_PROMPT), and answers
with one JSON object in the report schema. report_schema.validate() checks the
answer before anything is stored, exactly as for the local model.

    POST bedrock-runtime (InvokeModel) through the Anthropic SDK's AnthropicBedrock client
    model         AEGIS_BEDROCK_MODEL, an EU inference profile (data stays in EU regions,
                  Malak 2026-12-17), e.g. eu.anthropic.claude-opus-5-5,
                  eu.anthropic.claude-sonnet-5-5 or eu.anthropic.claude-haiku-5-5
    region        AEGIS_BEDROCK_REGION, default eu-central-1 (Frankfurt)
    output        output_config.format = the report schema (structured outputs), effort
                  AEGIS_BEDROCK_EFFORT (default medium)

Credentials come from the machine (aws configure on the laptop, the instance's IAM
role on EC2), never from the repo (hard rule 3). The IAM identity needs
bedrock:InvokeModel on the inference profile and the models it routes to, and the
model must be enabled under Bedrock > Model access in the AWS console.

Errors (same classes as report_model, so the worker treats both engines alike):
    ModelUnavailable  network error, timeout, throttling (429) or a Bedrock 5xx:
                      the worker retries later
    ModelError        not configured, no credentials, no access to the model, bad
                      request, a refusal or a cut-off answer: the report is stored
                      without the AI parts and report_info.ai_note says why

Cost: every call is billed by AWS per input/output token (thinking included).
One call per ended session, no retries of a failed answer.
"""

import copy
import os
import time

import report_model
import report_schema
from report_model import ModelError, ModelUnavailable

MODEL = (os.environ.get("AEGIS_BEDROCK_MODEL") or "").strip() or None
REGION = (os.environ.get("AEGIS_BEDROCK_REGION") or "").strip() or "eu-central-1"
EFFORT = (os.environ.get("AEGIS_BEDROCK_EFFORT") or "").strip() or "medium"
MAX_TOKENS = int(os.environ.get("AEGIS_BEDROCK_MAX_TOKENS", "16000"))
TIMEOUT = float(os.environ.get("AEGIS_BEDROCK_TIMEOUT", "300"))
EU_PREFIX = "eu.anthropic."     # EU geographic inference profiles only (data residency)
EFFORTS = ("low", "medium", "high", "xhigh", "max")

# Structured outputs accept types, enums, required and additionalProperties: false,
# but not string/number/array size limits or patterns. Those are left out of the
# schema sent to Bedrock; report_schema.validate() still enforces all of them.
_UNSUPPORTED = ("minLength", "maxLength", "minimum", "maximum", "pattern", "minItems", "maxItems")


def api_schema(schema=None):
    """The report schema without the keywords structured outputs don't support."""
    def strip(node):
        if isinstance(node, dict):
            return {k: strip(v) for k, v in node.items() if k not in _UNSUPPORTED}
        if isinstance(node, list):
            return [strip(v) for v in node]
        return node
    return strip(copy.deepcopy(schema or report_schema.SCHEMA))


def describe(model=None):
    """What the report says wrote it, or None when no model is configured."""
    model = model or MODEL
    return f"{model} on Amazon Bedrock ({REGION})" if model else None


def check_config(model):
    if not model:
        raise ModelError("no Bedrock model is configured (AEGIS_BEDROCK_MODEL is not set)")
    if not model.startswith(EU_PREFIX):
        raise ModelError(f"AEGIS_BEDROCK_MODEL must be an EU inference profile ({EU_PREFIX}...)")
    if EFFORT not in EFFORTS:
        raise ModelError(f"AEGIS_BEDROCK_EFFORT must be one of {', '.join(EFFORTS)}")


def request_args(brief_text, model):
    return {"model": model, "max_tokens": MAX_TOKENS, "system": report_model.REPORT_PROMPT,
            "messages": [{"role": "user", "content": report_model.wrap(brief_text)}],
            "output_config": {"effort": EFFORT,
                              "format": {"type": "json_schema", "schema": api_schema()}}}


_client = None


def _default_client():
    global _client
    if _client is None:
        from anthropic import AnthropicBedrock      # imported here: only needed with Bedrock on
        _client = AnthropicBedrock(aws_region=REGION, timeout=TIMEOUT, max_retries=2)
    return _client


def generate(brief_text, model=None, client=None, url=None, timeout=None, n_predict=None):
    """(answer text, info) for one brief. url, timeout and n_predict exist only so the
    worker can call both engines the same way; they are ignored here."""
    model = model or MODEL
    check_config(model)
    import anthropic
    started = time.monotonic()
    try:
        reply = (client or _default_client()).messages.create(**request_args(brief_text, model))
    except anthropic.RateLimitError as e:              # 429 after the SDK's own retries
        raise ModelUnavailable("Bedrock is throttling requests (HTTP 429)") from e
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as e:
        raise ModelError(f"Bedrock refused the request (HTTP {e.status_code}): check the AWS "
                         "credentials and that the model is enabled in this region") from e
    except anthropic.NotFoundError as e:
        raise ModelError(f"Bedrock does not know the model {model!r} in {REGION}") from e
    except anthropic.InternalServerError as e:        # 5xx, overloaded included
        raise ModelUnavailable(f"Bedrock error (HTTP {e.status_code})") from e
    except anthropic.APIStatusError as e:
        raise ModelError(f"Bedrock answered HTTP {e.status_code}") from e
    except anthropic.APIConnectionError as e:         # network error or timeout
        raise ModelUnavailable(f"Bedrock not reachable: {type(e).__name__}") from e
    except Exception as e:                             # botocore: no credentials, no region
        if "credential" in type(e).__name__.lower() or "credential" in str(e).lower():
            raise ModelError("no AWS credentials found (run aws configure, or give the "
                             "instance an IAM role)") from e
        raise
    stop = getattr(reply, "stop_reason", None)
    if stop == "refusal":
        details = getattr(reply, "stop_details", None)
        category = getattr(details, "category", None) if details else None
        raise ModelError(f"the model declined to write the report (refusal{', ' + category if category else ''})")
    if stop == "max_tokens":
        raise ModelError(f"the answer was cut off at {MAX_TOKENS} tokens")
    text = next((b.text for b in reply.content if getattr(b, "type", None) == "text"), None)
    if not isinstance(text, str):
        raise ModelError("the Bedrock reply has no text")
    usage = getattr(reply, "usage", None)
    info = {"engine": "bedrock", "model": model, "region": REGION, "effort": EFFORT,
            "seconds": round(time.monotonic() - started, 1), "stop_type": stop,
            "input_tokens": getattr(usage, "input_tokens", None),
            "output_tokens": getattr(usage, "output_tokens", None)}
    return text, info
