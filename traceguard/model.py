# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Model layer: message formats, the offline replay model and an OpenAI-compatible client.

TraceGuard keeps conversations in a tiny provider-neutral form::

    {"role": "user", "content": "..."}
    {"role": "assistant", "content": "...", "tool_calls": [{"id", "name", "arguments"}]}
    {"role": "tool", "tool_call_id": "...", "name": "...", "content": "<json string>"}

and converts them to the Sentry ``gen_ai`` message shape (``{role, parts}``) for
span attributes and to the OpenAI chat-completions shape for HTTP calls.
"""

from __future__ import annotations

import json
import math
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse
from typing import Any, Callable, Mapping, Sequence

Message = dict[str, Any]


class ModelError(RuntimeError):
    """Raised when a model endpoint fails or returns something unusable."""


class _NonFiniteNumber(ValueError):
    """Raised when JSON text contains NaN, Infinity or -Infinity."""


def _reject_json_constant(token: str) -> Any:
    raise _NonFiniteNumber(token)


def _loads_strict(text: str) -> Any:
    """``json.loads`` that also rejects the non-standard NaN/Infinity constants."""
    return json.loads(text, parse_constant=_reject_json_constant)


def _has_nonfinite_float(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(_has_nonfinite_float(k) or _has_nonfinite_float(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_nonfinite_float(item) for item in value)
    return False


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ModelResponse:
    text: str
    tool_calls: tuple[ToolCall, ...]
    input_tokens: int
    output_tokens: int
    model: str
    response_id: str
    finish_reason: str


@dataclass(frozen=True)
class ModelAction:
    """What a scripted policy wants the model to do on its next turn."""

    text: str = ""
    #: tuple of (tool name, arguments dict)
    tool_calls: tuple[tuple[str, dict[str, Any]], ...] = ()


#: Approximate tokenizer: one token per word, number or punctuation mark.
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")


def estimate_tokens(value: Any) -> int:
    """Deterministic, provider-free token estimate used by the replay model.

    It is deliberately simple (words, numbers and punctuation each count once)
    so the same conversation always reports the same token counts.  A real
    provider reports its own usage and those numbers are used instead.
    """
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return len(_TOKEN_RE.findall(value))


def to_sentry_messages(messages: Sequence[Message]) -> list[dict[str, Any]]:
    """Convert internal messages to Sentry's ``gen_ai`` message format."""
    out: list[dict[str, Any]] = []
    for message in messages:
        role = message.get("role")
        if role == "user":
            out.append(
                {
                    "role": "user",
                    "parts": [{"type": "text", "content": str(message.get("content", ""))}],
                }
            )
        elif role == "assistant":
            parts: list[dict[str, Any]] = []
            if message.get("content"):
                parts.append({"type": "text", "content": str(message["content"])})
            for call in message.get("tool_calls") or []:
                parts.append(
                    {
                        "type": "tool_call",
                        "id": call["id"],
                        "name": call["name"],
                        "arguments": call.get("arguments", {}),
                    }
                )
            if not parts:
                parts.append({"type": "text", "content": ""})
            out.append({"role": "assistant", "parts": parts})
        elif role == "tool":
            out.append(
                {
                    "role": "tool",
                    "parts": [
                        {
                            "type": "tool_call_response",
                            "id": message.get("tool_call_id", ""),
                            "name": message.get("name", ""),
                            "content": str(message.get("content", "")),
                        }
                    ],
                }
            )
    return out


def to_openai_messages(system: str, messages: Sequence[Message]) -> list[dict[str, Any]]:
    """Convert internal messages to OpenAI chat-completions messages."""
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for message in messages:
        role = message.get("role")
        if role == "user":
            out.append({"role": "user", "content": str(message.get("content", ""))})
        elif role == "assistant":
            entry: dict[str, Any] = {"role": "assistant", "content": message.get("content") or ""}
            if message.get("tool_calls"):
                entry["tool_calls"] = [
                    {
                        "id": call["id"],
                        "type": "function",
                        "function": {
                            "name": call["name"],
                            "arguments": json.dumps(call.get("arguments", {}), ensure_ascii=False),
                        },
                    }
                    for call in message["tool_calls"]
                ]
            out.append(entry)
        elif role == "tool":
            out.append(
                {
                    "role": "tool",
                    "tool_call_id": message.get("tool_call_id", ""),
                    "content": str(message.get("content", "")),
                }
            )
    return out


#: A scripted policy: sees (messages, tool definitions) and picks the next action.
Policy = Callable[[list[Message], list[dict[str, Any]]], ModelAction]


class ReplayModel:
    """Deterministic offline model double.

    It does not call a network service.  A scenario policy decides the next
    tool call or text from the conversation so far, and the model reports
    token counts from :func:`estimate_tokens`.  The agent loop, the guard and
    the Sentry spans around it are the same as with a real model.
    """

    model_name = "replay-ops-v1"
    provider_name = "traceguard-replay"
    kind = "replay"

    def __init__(self, policy: Policy, *, start_seq: int = 0) -> None:
        self.policy = policy
        self._call_seq = start_seq

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[Mapping[str, Any]],
        system: str,
    ) -> ModelResponse:
        action = self.policy([dict(m) for m in messages], [dict(t) for t in tools])
        self._call_seq += 1
        seq = self._call_seq
        calls = tuple(
            ToolCall(id=f"call_{seq:04d}_{i + 1}", name=name, arguments=dict(args))
            for i, (name, args) in enumerate(action.tool_calls)
        )
        input_tokens = (
            estimate_tokens(system)
            + estimate_tokens(to_openai_messages("", messages))
            + estimate_tokens(list(tools))
        )
        output_text = action.text + json.dumps(
            [{"name": c.name, "arguments": c.arguments} for c in calls],
            sort_keys=True,
            ensure_ascii=False,
        )
        output_tokens = estimate_tokens(output_text) if output_text else 1
        return ModelResponse(
            text=action.text,
            tool_calls=calls,
            input_tokens=max(1, input_tokens),
            output_tokens=max(1, output_tokens),
            model=self.model_name,
            response_id=f"replay_{seq:04d}",
            finish_reason="tool_calls" if calls else "stop",
        )


def parse_openai_completion(payload: Mapping[str, Any], requested_model: str) -> ModelResponse:
    """Turn an OpenAI-compatible ``/chat/completions`` JSON body into a ModelResponse."""
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ModelError("model response has no choices")
    choice = choices[0] or {}
    message = choice.get("message") or {}
    text = message.get("content") or ""
    calls: list[ToolCall] = []
    for index, raw_call in enumerate(message.get("tool_calls") or []):
        function = raw_call.get("function") or {}
        name = function.get("name") or ""
        if not name:
            raise ModelError("tool call without a function name")
        raw_args = function.get("arguments") or "{}"
        if isinstance(raw_args, dict):
            arguments = raw_args
        else:
            try:
                arguments = _loads_strict(raw_args)
            except _NonFiniteNumber as exc:
                raise ModelError(
                    f"tool call arguments for {name!r} contained a non-finite number"
                ) from exc
            except (TypeError, ValueError) as exc:
                raise ModelError(f"tool call arguments for {name!r} were not valid JSON") from exc
            if not isinstance(arguments, dict):
                raise ModelError(f"tool call arguments for {name!r} were not a JSON object")
        if _has_nonfinite_float(arguments):
            raise ModelError(f"tool call arguments for {name!r} contained a non-finite number")
        calls.append(
            ToolCall(
                id=str(raw_call.get("id") or f"call_{index + 1}"),
                name=str(name),
                arguments=arguments,
            )
        )
    usage = payload.get("usage") or {}
    try:
        input_tokens = int(usage.get("prompt_tokens") or 0)
        output_tokens = int(usage.get("completion_tokens") or 0)
    except (TypeError, ValueError):
        input_tokens, output_tokens = 0, 0
    return ModelResponse(
        text=str(text),
        tool_calls=tuple(calls),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        model=str(payload.get("model") or requested_model),
        response_id=str(payload.get("id") or ""),
        finish_reason=str(choice.get("finish_reason") or ("tool_calls" if calls else "stop")),
    )


class OpenAICompatibleModel:
    """Client for any OpenAI-compatible ``/chat/completions`` endpoint.

    Works with OpenAI, OpenRouter, vLLM, Ollama (``http://localhost:11434/v1``)
    and similar servers.  Uses only the standard library.
    """

    provider_name = "openai"
    kind = "openai"

    def __init__(
        self,
        model: str,
        *,
        base_url: str = "https://api.openai.com/v1",
        api_key: str | None = None,
        timeout: float = 60.0,
        temperature: float = 0.0,
    ) -> None:
        if not model:
            raise ValueError("model name is required")
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be an http:// or https:// URL")
        self.model = model
        self.model_name = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or ""
        self.timeout = timeout
        self.temperature = temperature

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def request_body(
        self, messages: Sequence[Message], tools: Sequence[Mapping[str, Any]], system: str
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": to_openai_messages(system, messages),
            "temperature": self.temperature,
        }
        if tools:
            body["tools"] = [{"type": "function", "function": dict(t)} for t in tools]
            body["tool_choice"] = "auto"
        return body

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[Mapping[str, Any]],
        system: str,
    ) -> ModelResponse:
        url = f"{self.base_url}/chat/completions"
        request = urllib.request.Request(
            url,
            data=json.dumps(self.request_body(messages, tools, system)).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        try:
            # base_url is restricted to http/https in __init__ (B310 false positive).
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise ModelError(f"model endpoint returned HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ModelError(f"could not reach model endpoint: {exc.reason}") from exc
        except TimeoutError as exc:
            raise ModelError("model endpoint timed out") from exc
        try:
            payload = _loads_strict(raw)
        except _NonFiniteNumber as exc:
            raise ModelError("model endpoint returned a non-finite JSON number") from exc
        except ValueError as exc:
            raise ModelError("model endpoint returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise ModelError("model endpoint returned a non-object JSON body")
        return parse_openai_completion(payload, self.model)
