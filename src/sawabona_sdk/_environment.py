"""Where this process runs, read from ``SAWABONA_ENVIRONMENT`` and nothing else.

``ENVIRONMENT`` and ``NODE_ENV`` belong to the host application and mean nothing
here: a variable the SDK shares with the application can be set for the
application's reasons and silently change what the licence client accepts.
Imported by every client in this package, and by ``import sawabona_sdk`` itself,
so it loads no HTTP client.
"""

from __future__ import annotations

import os

#: Values of ``SAWABONA_ENVIRONMENT`` that mean "this is not a developer's
#: machine". Every development opt-in is refused under any of them.
_PRODUCTION_ENVIRONMENTS = frozenset({"production", "prod", "staging"})


def _sawabona_environment() -> str:
    """``SAWABONA_ENVIRONMENT``, trimmed and lower-cased; ``""`` when unset."""
    return os.environ.get("SAWABONA_ENVIRONMENT", "").strip().lower()


def _environment_is_production() -> bool:
    """Whether ``SAWABONA_ENVIRONMENT`` is ``production``, ``prod`` or ``staging``.

    One reading for every client in this package, so the licence client and
    the billing client cannot disagree about where they are running.
    """
    return _sawabona_environment() in _PRODUCTION_ENVIRONMENTS
