# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Allow ``python -m traceguard_agent_mcp``."""

from .server import main

if __name__ == "__main__":
    raise SystemExit(main())
