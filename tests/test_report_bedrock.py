"""Claude on Amazon Bedrock as the report model (backend/report_bedrock.py).
No AWS call: a fake client stands in for AnthropicBedrock."""

import json
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import anthropic        # noqa: E402
import httpx2           # noqa: E402
import report_bedrock   # noqa: E402
import report_model     # noqa: E402
import report_schema    # noqa: E402
from test_report import good_answer, miner_brief   # noqa: E402

MODEL = "eu.anthropic.claude-sonnet-5-5"


def reply(text=None, stop="end_turn", category=None):
    content = [] if text is None else [types.SimpleNamespace(type="text", text=text)]
    return types.SimpleNamespace(
        content=content, stop_reason=stop,
        stop_details=types.SimpleNamespace(category=category) if category else None,
        usage=types.SimpleNamespace(input_tokens=3100, output_tokens=850))


class FakeClient:
    def __init__(self, result):
        self.result = result
        self.kwargs = None
        self.messages = self

    def create(self, **kwargs):
        self.kwargs = kwargs
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def status_error(cls, code):
    req = httpx2.Request("POST", "https://bedrock-runtime.eu-central-1.amazonaws.com/model/x/invoke")
    return cls("error", response=httpx2.Response(code, request=req), body=None)


class Schema(unittest.TestCase):
    def test_unsupported_keywords_removed_rest_kept(self):
        sent = json.dumps(report_bedrock.api_schema())
        for key in report_bedrock._UNSUPPORTED:
            self.assertNotIn(f'"{key}"', sent)
        api = report_bedrock.api_schema()
        self.assertEqual(api["required"], report_schema.SCHEMA["required"])
        self.assertFalse(api["additionalProperties"])
        phase = api["properties"]["phases"]["items"]
        self.assertFalse(phase["additionalProperties"])
        self.assertEqual(phase["properties"]["kill_chain_phase"]["enum"], list(report_schema.KILL_CHAIN))
        self.assertIn("maxLength", json.dumps(report_schema.SCHEMA))       # the original is untouched


class Generate(unittest.TestCase):
    def setUp(self):
        _session, self.brief = miner_brief()

    def test_request_shape(self):
        client = FakeClient(reply(json.dumps(good_answer())))
        report_bedrock.generate(self.brief["text"], model=MODEL, client=client)
        kw = client.kwargs
        self.assertEqual(kw["model"], MODEL)
        self.assertEqual(kw["system"], report_model.REPORT_PROMPT)
        self.assertEqual(kw["messages"], [{"role": "user", "content": report_model.wrap(self.brief["text"])}])
        self.assertEqual(kw["output_config"]["format"]["type"], "json_schema")
        self.assertEqual(kw["output_config"]["effort"], report_bedrock.EFFORT)
        for absent in ("temperature", "top_p", "top_k", "thinking"):    # rejected or not needed
            self.assertNotIn(absent, kw)
        self.assertIn(report_model.BEGIN, kw["messages"][0]["content"])  # data stays in the user turn

    def test_answer_validates_and_info(self):
        text, info = report_bedrock.generate(self.brief["text"], model=MODEL,
                                             client=FakeClient(reply(json.dumps(good_answer()))))
        result = report_schema.validate(text, self.brief, report_schema.load_techniques() or
                                        {"T1105": {"name": "Ingress Tool Transfer", "tactics": []},
                                         "T1496.001": {"name": "Compute Hijacking", "tactics": []},
                                         "T1496": {"name": "Resource Hijacking", "tactics": []}})
        self.assertIn(result["status"], ("ok", "partial"))
        self.assertEqual(info["engine"], "bedrock")
        self.assertEqual(info["model"], MODEL)
        self.assertEqual((info["input_tokens"], info["output_tokens"]), (3100, 850))

    def test_configuration_errors(self):
        with self.assertRaises(report_model.ModelError) as e:
            report_bedrock.generate("x", model=None, client=FakeClient(reply("{}")))
        self.assertIn("AEGIS_BEDROCK_MODEL", str(e.exception))
        with self.assertRaises(report_model.ModelError) as e:      # data must stay in the EU
            report_bedrock.generate("x", model="global.anthropic.claude-sonnet-5-5", client=FakeClient(reply("{}")))
        self.assertIn("EU inference profile", str(e.exception))

    def test_refusal_and_cut_off_are_errors(self):
        with self.assertRaises(report_model.ModelError) as e:
            report_bedrock.generate("x", model=MODEL, client=FakeClient(reply(None, "refusal", "cyber")))
        self.assertIn("cyber", str(e.exception))
        with self.assertRaises(report_model.ModelError):
            report_bedrock.generate("x", model=MODEL, client=FakeClient(reply('{"summary": "cut', "max_tokens")))
        with self.assertRaises(report_model.ModelError):
            report_bedrock.generate("x", model=MODEL, client=FakeClient(reply(None)))

    def test_error_classes(self):
        retry_later = [status_error(anthropic.RateLimitError, 429),
                       status_error(anthropic.InternalServerError, 500),
                       status_error(anthropic.OverloadedError, 529),
                       anthropic.APIConnectionError(request=httpx2.Request("POST", "https://x"))]
        for err in retry_later:
            with self.subTest(err=type(err).__name__), self.assertRaises(report_model.ModelUnavailable):
                report_bedrock.generate("x", model=MODEL, client=FakeClient(err))
        give_up = [status_error(anthropic.AuthenticationError, 401),
                   status_error(anthropic.PermissionDeniedError, 403),
                   status_error(anthropic.NotFoundError, 404),
                   status_error(anthropic.BadRequestError, 400)]
        for err in give_up:
            with self.subTest(err=type(err).__name__), self.assertRaises(report_model.ModelError):
                report_bedrock.generate("x", model=MODEL, client=FakeClient(err))

    def test_missing_credentials(self):
        class NoCredentialsError(Exception):        # same name as botocore's
            pass
        with self.assertRaises(report_model.ModelError) as e:
            report_bedrock.generate("x", model=MODEL, client=FakeClient(NoCredentialsError("Unable to locate credentials")))
        self.assertIn("aws configure", str(e.exception))


if __name__ == "__main__":
    unittest.main()
