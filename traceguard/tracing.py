# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Sentry Agent Tracing setup for TraceGuard.

Two ways to run the agent:

``offline`` (default)
    The SDK is initialised with a placeholder DSN and a :class:`CaptureTransport`
    that does not touch the network.  It stores the very envelope payloads the
    Sentry SDK produced (span items, v2 format) in memory and optionally in a
    JSONL file.  The replay viewer reads that file.

``live``
    ``SENTRY_DSN`` (or ``--dsn``) points at a real Sentry project.  The SDK's own
    ``HttpTransport`` sends the envelopes to Sentry and a thin subclass tees a
    copy to the same JSONL capture so the offline replay viewer keeps working.

Span names and attributes follow the Sentry "Manual Instrumentation for
Python" guide (sentry-sdk 3.x): ``invoke_agent {name}`` (``gen_ai.invoke_agent``),
``chat {model}`` (``gen_ai.chat``) and ``execute_tool {tool}``
(``gen_ai.execute_tool``), with ``gen_ai.conversation.id`` set on a scope so
every span in a conversation carries it.
"""

from __future__ import annotations

import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import sentry_sdk
from sentry_sdk.transport import HttpTransport, Transport
from sentry_sdk.utils import BadDsn, Dsn

from . import __version__

#: Placeholder DSN used with the offline capture transport.  Nothing is sent to it.
OFFLINE_DSN = "https://offline@capture.traceguard.invalid/1"

#: Manual span attributes are not filtered by the SDK's ``data_collection``
#: option, so TraceGuard checks these flags itself before putting prompt or
#: response content on a span.  :class:`Tracing` updates them on ``start()``.
_CONTENT_FLAGS = {"inputs": True, "outputs": True}


def set_content_capture(inputs: bool = True, outputs: bool = True) -> None:
    _CONTENT_FLAGS["inputs"] = bool(inputs)
    _CONTENT_FLAGS["outputs"] = bool(outputs)


def capture_inputs_enabled() -> bool:
    return bool(_CONTENT_FLAGS["inputs"])


def capture_outputs_enabled() -> bool:
    return bool(_CONTENT_FLAGS["outputs"])


def validate_dsn(dsn: str) -> Dsn:
    """Return a parsed DSN or raise ``ValueError`` with a readable message."""
    text = (dsn or "").strip()
    if not text:
        raise ValueError("DSN is empty. Set SENTRY_DSN or pass --dsn.")
    try:
        return Dsn(text)
    except (BadDsn, Exception) as exc:  # BadDsn and older/newer parser errors
        raise ValueError(
            "That does not look like a Sentry DSN (expected "
            "'https://<key>@<host>/<project_id>'). Check SENTRY_DSN."
        ) from exc


def envelope_to_record(envelope: Any) -> dict[str, Any]:
    """Convert a ``sentry_sdk.envelope.Envelope`` into a JSON-friendly dict."""
    items: list[dict[str, Any]] = []
    for item in envelope.items:
        headers = dict(item.headers or {})
        payload: Any = None
        try:
            raw = item.payload.get_bytes()
            if raw:
                payload = json.loads(raw.decode("utf-8"))
        except Exception:  # pragma: no cover - defensive for non-JSON items
            payload = None
        items.append(
            {
                "type": headers.get("type"),
                "content_type": headers.get("content_type"),
                "payload": payload,
            }
        )
    return {
        "sent_at": envelope.headers.get("sent_at"),
        "trace": envelope.headers.get("trace"),
        "items": items,
    }


class CaptureSink:
    """Thread-safe list of envelope records, optionally appended to a JSONL file."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path is not None else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._records: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def add(self, envelope: Any) -> None:
        record = envelope_to_record(envelope)
        with self._lock:
            self._records.append(record)
            if self.path is not None:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    @property
    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._records)

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)


class CaptureTransport(Transport):
    """Offline transport: keeps what the Sentry SDK would have sent, sends nothing."""

    def __init__(
        self,
        options: dict[str, Any] | None = None,
        sink: CaptureSink | None = None,
        dsn: str = OFFLINE_DSN,
    ) -> None:
        super().__init__({"dsn": dsn, "org_id": (options or {}).get("org_id")})
        self.sink = sink if sink is not None else CaptureSink()

    def capture_envelope(self, envelope: Any) -> None:
        self.sink.add(envelope)


def live_transport_class(sink: CaptureSink) -> type[HttpTransport]:
    """Build an ``HttpTransport`` subclass that also tees envelopes into ``sink``.

    ``sentry_sdk.init(transport=SomeClass)`` instantiates it with the resolved
    options, so the class has to be created per sink.
    """

    class LiveCaptureTransport(HttpTransport):
        def capture_envelope(self, envelope: Any) -> None:
            sink.add(envelope)
            super().capture_envelope(envelope)

    LiveCaptureTransport.__name__ = "LiveCaptureTransport"
    return LiveCaptureTransport


class Tracing:
    """Owns one Sentry client configuration (one environment / one sink)."""

    def __init__(
        self,
        sink: CaptureSink,
        *,
        live: bool = False,
        dsn: str | None = None,
        environment: str = "demo",
        release: str | None = None,
        traces_sample_rate: float = 1.0,
        capture_inputs: bool = True,
        capture_outputs: bool = True,
    ) -> None:
        self.sink = sink
        self.requested_live = bool(live)
        self.dsn = (dsn or "").strip() or None
        self.live = bool(live and self.dsn)
        self.environment = environment
        self.release = release or f"traceguard@{__version__}"
        self.traces_sample_rate = traces_sample_rate
        self.capture_inputs = capture_inputs
        self.capture_outputs = capture_outputs

    def start(self) -> "Tracing":
        if self.requested_live and not self.dsn:
            raise ValueError(
                "--live-sentry needs a DSN. Export SENTRY_DSN (or pass --dsn)."
            )
        set_content_capture(self.capture_inputs, self.capture_outputs)
        if self.live:
            assert self.dsn is not None
            validate_dsn(self.dsn)
            transport: Any = live_transport_class(self.sink)
            dsn = self.dsn
        else:
            transport = CaptureTransport(sink=self.sink, dsn=OFFLINE_DSN)
            dsn = OFFLINE_DSN
        sentry_sdk.init(
            dsn=dsn,
            transport=transport,
            traces_sample_rate=self.traces_sample_rate,
            environment=self.environment,
            release=self.release,
            data_collection={
                "gen_ai": {
                    "inputs": self.capture_inputs,
                    "outputs": self.capture_outputs,
                }
            },
            default_integrations=False,
            auto_enabling_integrations=False,
            send_client_reports=False,
        )
        return self

    def flush(self, timeout: float = 10.0) -> None:
        """Flush the SDK, then wait for the span batcher's background flusher to settle.

        sentry-sdk 3.x streams spans through a background flusher thread that
        hands an envelope to the transport outside its lock. ``sentry_sdk.flush``
        drains the buffer from the calling thread, but an envelope already picked
        up by the background thread can arrive a moment later. Waiting until the
        sink stops growing makes the capture file complete before anyone reads it.
        """
        sentry_sdk.flush(timeout=timeout)
        deadline = time.monotonic() + 5.0
        last = len(self.sink)
        stable = 0
        while time.monotonic() < deadline and stable < 3:
            time.sleep(0.015)
            current = len(self.sink)
            stable = stable + 1 if current == last else 0
            last = current


@contextmanager
def conversation_scope(conversation_id: str) -> Iterator[Any]:
    """Put ``gen_ai.conversation.id`` on a fresh scope so every span carries it."""
    with sentry_sdk.new_scope() as scope:
        scope.set_attribute("gen_ai.conversation.id", conversation_id)
        yield scope
