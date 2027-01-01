# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from traceguard.model import (
    ModelAction,
    ModelError,
    OpenAICompatibleModel,
    ReplayModel,
    ToolCall,
    estimate_tokens,
    parse_openai_completion,
    to_openai_messages,
    to_sentry_messages,
)

TOOLS = [{"name": "lookup_order", "description": "Look up one order", "parameters": {"type": "object"}}]


class MessageConversionTests(unittest.TestCase):
    def setUp(self):
        self.messages = [
            {"role": "user", "content": "Refund A-1042"},
            {
                "role": "assistant",
                "content": "Checking.",
                "tool_calls": [{"id": "call_1", "name": "lookup_order", "arguments": {"order_id": "A-1042"}}],
            },
            {"role": "tool", "tool_call_id": "call_1", "name": "lookup_order", "content": '{"ok": true}'},
        ]

    def test_sentry_message_shape(self):
        sentry_messages = to_sentry_messages(self.messages)
        self.assertEqual(sentry_messages[0], {"role": "user", "parts": [{"type": "text", "content": "Refund A-1042"}]})
        assistant_parts = sentry_messages[1]["parts"]
        self.assertEqual(assistant_parts[0]["type"], "text")
        self.assertEqual(assistant_parts[1]["type"], "tool_call")
        self.assertEqual(assistant_parts[1]["name"], "lookup_order")
        self.assertEqual(assistant_parts[1]["arguments"], {"order_id": "A-1042"})
        tool_part = sentry_messages[2]["parts"][0]
        self.assertEqual(tool_part["type"], "tool_call_response")
        self.assertEqual(tool_part["id"], "call_1")
        self.assertEqual(tool_part["content"], '{"ok": true}')

    def test_sentry_message_shape_for_empty_assistant(self):
        messages = to_sentry_messages([{"role": "assistant", "content": "", "tool_calls": []}])
        self.assertEqual(messages[0]["parts"], [{"type": "text", "content": ""}])

    def test_sentry_messages_are_json_serialisable(self):
        json.dumps(to_sentry_messages(self.messages))

    def test_openai_message_shape(self):
        openai_messages = to_openai_messages("system prompt", self.messages)
        self.assertEqual(openai_messages[0], {"role": "system", "content": "system prompt"})
        self.assertEqual(openai_messages[1], {"role": "user", "content": "Refund A-1042"})
        assistant = openai_messages[2]
        self.assertEqual(assistant["tool_calls"][0]["type"], "function")
        self.assertEqual(assistant["tool_calls"][0]["function"]["name"], "lookup_order")
        self.assertEqual(json.loads(assistant["tool_calls"][0]["function"]["arguments"]), {"order_id": "A-1042"})
        self.assertEqual(openai_messages[3]["tool_call_id"], "call_1")

    def test_estimate_tokens_is_deterministic(self):
        self.assertEqual(estimate_tokens("hello world"), 2)
        self.assertEqual(estimate_tokens({"b": 1, "a": 2}), estimate_tokens({"a": 2, "b": 1}))
        self.assertGreater(estimate_tokens("a much longer sentence with many words"), estimate_tokens("short"))
        self.assertGreater(estimate_tokens("{\"ok\": true}"), 0)


class ReplayModelTests(unittest.TestCase):
    def test_returns_action_with_sequential_call_ids(self):
        actions = iter(
            [
                ModelAction("checking", (("lookup_order", {"order_id": "A-1042"}),)),
                ModelAction("done"),
            ]
        )
        model = ReplayModel(lambda messages, tools: next(actions))
        first = model.complete([{"role": "user", "content": "hi"}], TOOLS, "sys")
        second = model.complete([{"role": "user", "content": "hi"}], TOOLS, "sys")
        self.assertEqual(first.tool_calls[0].name, "lookup_order")
        self.assertEqual(first.tool_calls[0].id, "call_0001_1")
        self.assertEqual(first.finish_reason, "tool_calls")
        self.assertEqual(second.tool_calls, ())
        self.assertEqual(second.finish_reason, "stop")
        self.assertEqual(first.response_id, "replay_0001")
        self.assertEqual(first.model, "replay-ops-v1")

    def test_start_seq_continues_numbering(self):
        model = ReplayModel(lambda m, t: ModelAction("done"), start_seq=5)
        response = model.complete([{"role": "user", "content": "hi"}], TOOLS, "sys")
        self.assertEqual(response.response_id, "replay_0006")

    def test_token_counts_are_deterministic_and_positive(self):
        model = ReplayModel(lambda m, t: ModelAction("hello there", (("list_open_orders", {}),)))
        a = model.complete([{"role": "user", "content": "hi"}], TOOLS, "sys")
        b = model.complete([{"role": "user", "content": "hi"}], TOOLS, "sys")
        self.assertEqual(a.input_tokens, b.input_tokens)
        self.assertEqual(a.output_tokens, b.output_tokens)
        self.assertGreater(a.input_tokens, 0)
        self.assertGreater(a.output_tokens, 0)

    def test_policy_receives_messages_and_tools(self):
        seen = {}

        def policy(messages, tools):
            seen["messages"] = messages
            seen["tools"] = tools
            return ModelAction("ok")

        ReplayModel(policy).complete([{"role": "user", "content": "hi"}], TOOLS, "sys")
        self.assertEqual(seen["messages"][0]["content"], "hi")
        self.assertEqual(seen["tools"][0]["name"], "lookup_order")

    def test_tool_call_is_frozen(self):
        call = ToolCall("id", "name", {})
        with self.assertRaises(Exception):
            call.name = "other"  # type: ignore[misc]


class ParseOpenAITests(unittest.TestCase):
    def test_parses_text_tool_calls_and_usage(self):
        payload = {
            "id": "chatcmpl-1",
            "model": "gpt-4o-mini-2024-07-18",
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_abc",
                                "type": "function",
                                "function": {"name": "lookup_order", "arguments": '{"order_id": "A-1042"}'},
                            }
                        ],
                    },
                }
            ],
            "usage": {"prompt_tokens": 120, "completion_tokens": 15},
        }
        response = parse_openai_completion(payload, "gpt-4o-mini")
        self.assertEqual(response.text, "")
        self.assertEqual(response.tool_calls[0].id, "call_abc")
        self.assertEqual(response.tool_calls[0].arguments, {"order_id": "A-1042"})
        self.assertEqual(response.input_tokens, 120)
        self.assertEqual(response.output_tokens, 15)
        self.assertEqual(response.model, "gpt-4o-mini-2024-07-18")
        self.assertEqual(response.response_id, "chatcmpl-1")
        self.assertEqual(response.finish_reason, "tool_calls")

    def test_plain_text_response_defaults(self):
        payload = {"choices": [{"message": {"content": "Hello"}}]}
        response = parse_openai_completion(payload, "m")
        self.assertEqual(response.text, "Hello")
        self.assertEqual(response.tool_calls, ())
        self.assertEqual(response.finish_reason, "stop")
        self.assertEqual(response.input_tokens, 0)
        self.assertEqual(response.model, "m")

    def test_missing_choice_or_bad_arguments_raise(self):
        with self.assertRaises(ModelError):
            parse_openai_completion({"choices": []}, "m")
        with self.assertRaises(ModelError):
            parse_openai_completion({"choices": [{"message": {"tool_calls": [{"function": {"name": "t", "arguments": "{bad"}}]}}]}, "m")
        with self.assertRaises(ModelError):
            parse_openai_completion({"choices": [{"message": {"tool_calls": [{"function": {"name": "t", "arguments": "[1]"}}]}}]}, "m")
        with self.assertRaises(ModelError):
            parse_openai_completion({"choices": [{"message": {"tool_calls": [{"function": {"arguments": "{}"}}]}}]}, "m")

    def test_tool_call_arguments_may_already_be_an_object(self):
        payload = {
            "choices": [
                {"message": {"tool_calls": [{"function": {"name": "lookup_order", "arguments": {"order_id": "A-1042"}}}]}}
            ]
        }
        response = parse_openai_completion(payload, "m")
        self.assertEqual(response.tool_calls[0].arguments, {"order_id": "A-1042"})

    def test_id_is_generated_when_missing(self):
        payload = {"choices": [{"message": {"tool_calls": [{"function": {"name": "t", "arguments": "{}"}}]}}]}
        response = parse_openai_completion(payload, "m")
        self.assertEqual(response.tool_calls[0].id, "call_1")

    def test_non_finite_json_constants_in_arguments_are_rejected(self):
        for constant in ("NaN", "Infinity", "-Infinity"):
            payload = {
                "choices": [
                    {
                        "message": {
                            "tool_calls": [
                                {
                                    "function": {
                                        "name": "issue_refund",
                                        "arguments": '{"order_id":"A-1042","amount_usd":%s,"reason":"x"}' % constant,
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
            with self.assertRaises(ModelError) as ctx:
                parse_openai_completion(payload, "m")
            self.assertIn("non-finite", str(ctx.exception))

    def test_non_finite_float_in_object_arguments_is_rejected(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            payload = {
                "choices": [
                    {
                        "message": {
                            "tool_calls": [
                                {
                                    "function": {
                                        "name": "issue_refund",
                                        "arguments": {"order_id": "A-1042", "amount_usd": value, "reason": "x"},
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
            with self.assertRaises(ModelError) as ctx:
                parse_openai_completion(payload, "m")
            self.assertIn("non-finite", str(ctx.exception))

    def test_non_finite_float_nested_in_object_arguments_is_rejected(self):
        payload = {
            "choices": [
                {
                    "message": {
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "issue_refund",
                                    "arguments": {"order_id": "A-1042", "notes": ["ok", float("inf")]},
                                }
                            }
                        ]
                    }
                }
            ]
        }
        with self.assertRaises(ModelError) as ctx:
            parse_openai_completion(payload, "m")
        self.assertIn("non-finite", str(ctx.exception))

    def test_usage_values_that_are_not_numbers_become_zero(self):
        payload = {"choices": [{"message": {"content": "x"}}], "usage": {"prompt_tokens": "n/a", "completion_tokens": None}}
        response = parse_openai_completion(payload, "m")
        self.assertEqual((response.input_tokens, response.output_tokens), (0, 0))


class _StubHandler(BaseHTTPRequestHandler):
    response_status = 200
    response_body: bytes = b"{}"
    requests: list = []

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        type(self).requests.append({"path": self.path, "headers": dict(self.headers), "body": json.loads(body or b"{}")})
        self.send_response(self.response_status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.response_body)

    def log_message(self, *args):  # silence test output
        pass


class OpenAICompatibleModelTests(unittest.TestCase):
    def setUp(self):
        _StubHandler.requests = []
        _StubHandler.response_status = 200
        _StubHandler.response_body = json.dumps(
            {
                "id": "chatcmpl-x",
                "model": "stub-model",
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": "All set."},
                    }
                ],
                "usage": {"prompt_tokens": 50, "completion_tokens": 4},
            }
        ).encode()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"

    def _model(self, **kwargs):
        return OpenAICompatibleModel("stub-model", base_url=self.base_url, api_key="sk-test", timeout=5, **kwargs)

    def test_base_url_must_be_http_or_https(self):
        with self.assertRaises(ValueError):
            OpenAICompatibleModel("stub-model", base_url="file:///etc/passwd")

    def test_sends_chat_completion_request(self):
        model = self._model()
        response = model.complete(
            [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "name": "lookup_order", "arguments": {"order_id": "A-1042"}}]},
                {"role": "tool", "tool_call_id": "c1", "name": "lookup_order", "content": "{}"},
            ],
            TOOLS,
            "system prompt",
        )
        self.assertEqual(response.text, "All set.")
        self.assertEqual(response.input_tokens, 50)
        self.assertEqual(response.output_tokens, 4)
        self.assertEqual(len(_StubHandler.requests), 1)
        request = _StubHandler.requests[0]
        self.assertEqual(request["path"], "/v1/chat/completions")
        self.assertEqual(request["headers"].get("Authorization"), "Bearer sk-test")
        self.assertEqual(request["body"]["model"], "stub-model")
        self.assertEqual(request["body"]["messages"][0], {"role": "system", "content": "system prompt"})
        self.assertEqual(request["body"]["tools"][0]["type"], "function")
        self.assertEqual(request["body"]["tools"][0]["function"]["name"], "lookup_order")
        self.assertEqual(request["body"]["tool_choice"], "auto")
        self.assertEqual(request["body"]["temperature"], 0.0)

    def test_no_tools_no_tool_choice(self):
        self._model().complete([{"role": "user", "content": "hi"}], [], "sys")
        body = _StubHandler.requests[0]["body"]
        self.assertNotIn("tools", body)
        self.assertNotIn("tool_choice", body)

    def test_no_api_key_means_no_authorization_header(self):
        model = OpenAICompatibleModel("stub-model", base_url=self.base_url + "/", api_key=None, timeout=5)
        model.complete([{"role": "user", "content": "hi"}], [], "sys")
        request = _StubHandler.requests[0]
        self.assertNotIn("Authorization", request["headers"])
        self.assertEqual(request["path"], "/v1/chat/completions")

    def test_http_error_raises_model_error(self):
        _StubHandler.response_status = 500
        _StubHandler.response_body = b'{"error": "boom"}'
        with self.assertRaises(ModelError) as ctx:
            self._model().complete([{"role": "user", "content": "hi"}], [], "sys")
        self.assertIn("500", str(ctx.exception))

    def test_invalid_json_raises_model_error(self):
        _StubHandler.response_body = b"not json"
        with self.assertRaises(ModelError):
            self._model().complete([{"role": "user", "content": "hi"}], [], "sys")

    def test_unreachable_endpoint_raises_model_error(self):
        model = OpenAICompatibleModel("stub-model", base_url="http://127.0.0.1:9/v1", timeout=2)
        with self.assertRaises(ModelError):
            model.complete([{"role": "user", "content": "hi"}], [], "sys")

    def test_timeout_raises_model_error(self):
        with mock.patch("traceguard.model.urllib.request.urlopen", side_effect=TimeoutError("read timed out")):
            with self.assertRaises(ModelError) as ctx:
                self._model().complete([{"role": "user", "content": "hi"}], [], "sys")
        self.assertIn("timed out", str(ctx.exception))

    def test_non_finite_json_body_raises_model_error(self):
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            _StubHandler.response_body = (
                b'{"id": "x", "choices": [{"message": {"content": "hi"}}], "usage": {"prompt_tokens": '
                + constant
                + b'}}'
            )
            with self.assertRaises(ModelError) as ctx:
                self._model().complete([{"role": "user", "content": "hi"}], [], "sys")
            self.assertIn("non-finite", str(ctx.exception))

    def test_non_object_json_body_raises_model_error(self):
        _StubHandler.response_body = b"[1, 2, 3]"
        with self.assertRaises(ModelError) as ctx:
            self._model().complete([{"role": "user", "content": "hi"}], [], "sys")
        self.assertIn("non-object", str(ctx.exception))

    def test_requires_model_name(self):
        with self.assertRaises(ValueError):
            OpenAICompatibleModel("")

    def test_request_body_helper(self):
        body = self._model().request_body([{"role": "user", "content": "hi"}], TOOLS, "sys")
        self.assertEqual(body["messages"][0]["role"], "system")
        self.assertEqual(body["model"], "stub-model")


if __name__ == "__main__":
    unittest.main()
