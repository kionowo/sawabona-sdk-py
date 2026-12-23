"""Clients for the tests of the TLS-trust (unsigned) paths.

A client with no trust anchor is refused at construction unless it takes the
development opt-in, and most tests here talk to ``https://license.example.com``
with unsigned answers, as a developer does against a local engine. These
helpers take that opt-in, and only when the test pinned no key: a test that
pins one keeps the strict behaviour it is there to check.
"""

from __future__ import annotations

from sawabona_sdk._client import LicenseClient, LicenseClientBuilder


def dev_client(*args, **kwargs) -> LicenseClient:
    if not kwargs.get("trusted_keys"):
        kwargs.setdefault("allow_unsigned_fallback", True)
    return LicenseClient(*args, **kwargs)


def dev_builder(*args) -> LicenseClientBuilder:
    return LicenseClientBuilder(*args).allow_unsigned_fallback()
