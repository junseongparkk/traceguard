#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Run the TraceGuard before/after demo.

Examples
--------
Offline (no account, no network)::

    python run_demo.py

Send the same traces to a real Sentry project::

    export SENTRY_DSN="https://<key>@<org>.ingest.us.sentry.io/<project_id>"
    python run_demo.py --live-sentry

Pause at the approval gate and approve by hand::

    python run_demo.py --pause-on-hold --out runs/manual
    python run_demo.py approve runs/manual/after <approval_id> --by "Your Name" --note "checked photo"
    python run_demo.py resume runs/manual/after --run-id after_damaged_refund
"""

import sys

from traceguard.demo import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], prog="run_demo.py"))
