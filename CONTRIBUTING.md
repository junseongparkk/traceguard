<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Contributing to TraceGuard

TraceGuard is a small, self-contained Python project. Issues and pull requests
are welcome.

## Reporting bugs and asking for changes

- Search first, then open an issue at
  <https://github.com/junseongparkk/traceguard/issues> — one issue per topic.
- Include what you ran (command and flags), the Python version, and what you
  expected vs. what happened. If a receipt or envelope file is involved, trim
  it to the smallest example that still shows the problem. Do not paste real
  customer data, API keys or DSNs; use the synthetic demo data
  (`python run_demo.py`) or a hand-written fixture.
- Enhancement ideas are welcome in the issue tracker too; describe the problem
  before the solution.

## Security issues

Do not open a public issue for a vulnerability. Follow
[SECURITY.md](https://github.com/junseongparkk/traceguard/blob/main/SECURITY.md).

## Pull requests

1. Fork the repository and create a topic branch from `main`.
2. Make the change small and focused; one concern per pull request.
3. Add or update tests under `tests/` for any behaviour change. A new module in
   `traceguard/` comes with its own test file, as the existing modules do.
4. Run the checks locally before opening the pull request:

   ```bash
   python -m unittest discover -s tests -t .      # must pass
   ruff check traceguard tests run_demo.py        # zero errors under the project config
   ```

5. Keep the existing style: standard-library Python 3.10+, PEP 8, no new
   runtime dependencies unless discussed in an issue first, and no network in
   tests.
6. Say in the pull request what changed and why; link the issue if there is
   one.

By contributing you agree that your contributions are licensed under the MIT
License (see [LICENSE](https://github.com/junseongparkk/traceguard/blob/main/LICENSE)).

## Tests

The suite uses the standard-library `unittest` runner; no pytest is needed.

```bash
python -m unittest discover -s tests -t .
python -m coverage run --source=traceguard -m unittest discover -s tests -t .
coverage report -m
```

The current suite is 375 tests (880 `subTest` cases) with 97.5% line coverage
of the `traceguard/` package. Tests must not need a network or a Sentry
account: the live transport is tested against a local fake ingest endpoint.
New behaviour needs a test that fails without the change.
