# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Broker tests are pytest-based and need the optional [broker] extra.

The core CI job runs `python -m unittest discover` on a core-only install (no
cryptography, no pytest). This hook keeps unittest from importing these modules
there; the broker suite runs in its own CI job with pytest.
"""


def load_tests(loader, standard_tests, pattern):  # unittest protocol: skip this package
    return loader.suiteClass()
