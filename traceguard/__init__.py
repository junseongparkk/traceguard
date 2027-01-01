# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""TraceGuard: a guarded tool-calling agent traced with Sentry Agent Tracing.

The package contains three pieces that can be used separately:

* ``traceguard.agent`` / ``traceguard.guard`` -- the agent loop and its guard.
* ``traceguard.tracing`` -- Sentry SDK setup: live HTTP transport or an offline
  capture transport that records the exact envelopes the SDK produced.
* ``traceguard.replay`` -- a deterministic viewer for captured envelopes.
"""

__version__ = "0.2.1"
AGENT_NAME = "OpsGuard"
