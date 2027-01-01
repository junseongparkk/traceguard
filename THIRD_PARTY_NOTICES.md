<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Third-Party Notices

TraceGuard is licensed under the MIT License (see LICENSE). TraceGuard does
not bundle or vendor third-party source code. It depends on the packages
below, which are installed separately and carry their own license files.

## Runtime dependencies

### sentry-sdk

- License: MIT
- Declared dependency: `sentry-sdk>=3.1,<4` (checked against 3.1.0)
- Copyright: Copyright (c) 2018 Functional Software, Inc. dba Sentry
- Source: https://github.com/getsentry/sentry-python

### urllib3

- License: MIT
- Dependency of: sentry-sdk (checked against 2.8.0)
- Copyright: Copyright (c) 2008-2020 Andrey Petrov and contributors
- Source: https://github.com/urllib3/urllib3

### certifi

- License: Mozilla Public License 2.0 (MPL-2.0)
- Dependency of: sentry-sdk (checked against 2026.10.23)
- Source: https://github.com/certifi/python-certifi
- What it is: a modified version of the Mozilla CA bundle (`ca-bundle.crt`),
  used by sentry-sdk to verify TLS certificates. TraceGuard does not modify
  certifi and does not include its files. certifi's LICENSE file states:
  "This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this file,
  You can obtain one at http://mozilla.org/MPL/2.0/."
- MPL-2.0 is a file-level copyleft license: it applies to certifi's own
  files, not to TraceGuard's MIT-licensed code.

## Build and development dependencies

These are not part of the installed TraceGuard package:

- setuptools (MIT): build backend declared in `pyproject.toml`
- pytest (MIT) and coverage (Apache-2.0): optional `dev` extra for tests

## Trademarks

Sentry is a trademark of Functional Software, Inc. dba Sentry. TraceGuard is
an independent project and is not affiliated with, endorsed by, or sponsored
by Sentry.
