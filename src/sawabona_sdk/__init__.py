"""SAWABONA licensing SDK.

Single public entry-point for license validation, feature gating,
and usage tracking.

The geometric proof is always computed by the native ``sawabona_sdk._native``
extension, which binds the shared ``sawabona-proof`` Rust kernel — the same
crate the server uses — so the proof is byte-identical by construction.

The client itself is ``sawabona_sdk._client`` (httpx), with the native
kernel above for the proof. That is the only backend a normal install has,
and it is what you get unless you ask for something else.

``SAWABONA_SDK_BACKEND=native`` asks instead for ``sawabona_client``, the
whole-client-in-Rust module, which is a separate package. **That module is
not published, and the name is not reserved on PyPI**, so it is never imported
unless you set that variable: a package anyone could publish under that name
must not be able to become the licence client of a program that merely
installed this one. If you set it and the module is absent, the default client
is used and the log says the request could not be honoured.

The backend is resolved the first time the client is reached, never at import,
and exposed via ``BACKEND`` / ``BACKEND_REASON``. Verifying a signed
entitlement or an offline token needs neither: ``import sawabona_sdk`` loads no
HTTP client.
"""

from __future__ import annotations

import logging

__version__ = "0.1.0"

logger = logging.getLogger(__name__)

import os as _os
from typing import Mapping

from sawabona_sdk._types import ValidationResult, UsageTrackingResult

# -----------------------------------------------------------------------
# The client, loaded on first use
#
# The client in this package is the default. `SAWABONA_SDK_BACKEND=native`
# asks for `sawabona_client` instead — an unpublished module whose name is not
# reserved on PyPI, which is exactly why asking is required: probing it on
# every install made any package published under that name the licence client
# of every program that installed this one.
#
# Nothing here runs at import: a program that only verifies an offline token
# imports the package without httpx and without the native client. Reading
# ``LicenseClient``, ``LicenseClientBuilder``, ``BACKEND`` or
# ``BACKEND_REASON`` chooses the backend, once.
# -----------------------------------------------------------------------

_CLIENT_NAMES = ("LicenseClient", "LicenseClientBuilder", "BACKEND", "BACKEND_REASON")


def _load_client() -> None:
    requested = _os.environ.get("SAWABONA_SDK_BACKEND", "").lower()
    native_available = False
    native_issue = ""
    # Only ever imported on request. See the note above: the name is not ours
    # on PyPI, so an unasked-for import is a package substitution waiting to
    # happen.
    try:
        if requested != "native":
            raise ImportError("not requested (SAWABONA_SDK_BACKEND is not 'native')")
        from sawabona_client import (  # type: ignore[import-untyped]
            ValidationResult as _NativeValidationResult,
        )

        # The native backend must carry the plan field this package returns.
        sample = _NativeValidationResult("check", "", [], "check")
        if not hasattr(sample, "plan"):
            native_issue = "sawabona_client.ValidationResult missing plan — bindings too old"
        else:
            native_available = True
    except ImportError as exc:
        native_issue = f"sawabona_client not available: {exc}"
    except Exception as exc:
        # Outdated bindings may raise TypeError/RuntimeError on constructor
        # signature mismatch — treat as incompatible, fall back to Python.
        native_issue = (
            f"sawabona_client probe failed (incompatible bindings): {type(exc).__name__}: {exc}"
        )
        logger.warning("Native backend probe error: %s", native_issue)

    force_python = requested == "python"
    if native_available and not force_python:
        from sawabona_client import LicenseClient, LicenseClientBuilder  # type: ignore[import-untyped]

        backend, reason = "native", "sawabona_client (Rust/PyO3) loaded successfully"
    else:
        from sawabona_sdk._client import LicenseClient, LicenseClientBuilder

        if force_python:
            backend, reason = "python", "forced via SAWABONA_SDK_BACKEND=python"
        elif requested == "native":
            # An explicit request that cannot be honoured is said out loud: a
            # silent substitution is how someone ships believing they run the
            # client they asked for.
            backend = "python"
            reason = f"SAWABONA_SDK_BACKEND=native could not be honoured: {native_issue}"
            logger.warning("%s", reason)
        else:
            backend, reason = "python", "the client in this package (the default)"

    globals().update(
        LicenseClient=LicenseClient,
        LicenseClientBuilder=LicenseClientBuilder,
        BACKEND=backend,
        BACKEND_REASON=reason,
    )
    logger.info("sawabona_sdk backend: %s (%s)", backend, reason)


def __getattr__(name: str):
    if name in _CLIENT_NAMES:
        if name not in globals():
            _load_client()
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


from sawabona_sdk._exceptions import (
    LicenseInvalidError,
    SawabonaError,
    UsageQuotaExhaustedError,
)
from sawabona_sdk._types import DroppedUsage

# Verifying an envelope without a client: a gateway that admits keys on the
# engine's signed answer checks it with the same code the client does.
from sawabona_sdk._entitlement import (
    EntitlementClaims,
    TrustedKeys,
    license_key_digest,
    verify_entitlement,
)

# Reading the offline token a machine with no network holds.
from sawabona_sdk._offline import (
    OFFLINE_CLOCK_SKEW_SECONDS,
    OFFLINE_REFUSALS,
    OfflineLicence,
    OfflineTokenRefused,
    verify_offline_token,
)


#: Environments where a MOCK licence may stand in for a real one. An allowlist,
#: not a denylist: "prod", a typo, or nothing at all must never qualify, and a
#: denylist grants the shortcut to every value nobody thought to forbid.
_LOCAL_ENVIRONMENTS = frozenset(
    {"development", "dev", "local", "test", "testing", "ci"}
)


def _environment_is_local() -> bool:
    """Whether this process is running somewhere a mock licence is acceptable.

    Self-contained on purpose: the SDK ships to customers and must not depend on
    the host application to decide whether it may skip validation.
    """
    from sawabona_sdk._environment import _sawabona_environment

    return _sawabona_environment() in _LOCAL_ENVIRONMENTS


def validate_license(
    product_id: str,
    license_key: str,
    server_url: str,
    *,
    mock_env_var: "str | None" = None,
    timeout: "float | None" = 10.0,
    trusted_keys: "Mapping[str, str] | None" = None,
    online_only: bool = False,
) -> "ValidationResult":
    """One-call license gate intended to run at boot time.

    ``trusted_keys`` maps a key id to the publisher's base64 Ed25519 public
    key, exactly as :meth:`LicenseClientBuilder.trusted_key` takes them. The
    hosted engine's keys are built in, so ``https://api.sawabona.dev`` needs
    none; for a self-hosted engine the client refuses to start without its
    key. ``online_only`` is the explicit, development-only opt-in for running
    without a trust anchor — TLS trust only, no offline cache ever served,
    refused when ``SAWABONA_ENVIRONMENT`` says production.

    When ``mock_env_var`` names an environment variable set to a truthy value
    (``1`` / ``true`` / ``yes``), real validation is skipped and a synthetic
    *valid* result (``source="mock"``) is returned — for CI / test harnesses
    only, never production.

    Raises
    ------
    LicenseInvalidError
        Validation completed but the license is not valid.
    SawabonaError / RuntimeError
        Network / server errors that prevent validation propagate unchanged.
    """
    if mock_env_var is not None:
        value = _os.environ.get(mock_env_var, "").lower()
        if value in ("1", "true", "yes"):
            if not _environment_is_local():
                # The shortcut returned a VALID licence on the strength of one
                # env var, wherever it was set. A variable that leaks into a
                # production image — copied from a CI config, inherited by a
                # base image — therefore disabled licensing entirely, silently.
                raise SawabonaError(
                    f"Mock license validation was requested ({mock_env_var}={value!r}) "
                    f"but the environment is not a local one. Set "
                    f"SAWABONA_ENVIRONMENT to one of: "
                    f"{', '.join(sorted(_LOCAL_ENVIRONMENTS))}."
                )
            logger.warning(
                "Mock license validation is active (env var %s=%r). "
                "Do NOT use in production.",
                mock_env_var,
                value,
            )
            return ValidationResult(
                status="valid",
                token="mock-token",
                features=[],
                source="mock",
                device_count=None,
                device_limit=None,
                error=None,
            )

    builder = __getattr__("LicenseClientBuilder")(server_url, license_key, product_id)
    if timeout is not None and hasattr(builder, "timeout_seconds"):
        builder = builder.timeout_seconds(int(timeout))
    for kid, public_key_b64 in (trusted_keys or {}).items():
        builder = builder.trusted_key(kid, public_key_b64)
    if online_only:
        builder = builder.allow_unsigned_fallback(True)

    # This is a one-call boot-time gate: the client is transient. Close it in a
    # ``finally`` so its connection pool (httpx backend) is released on EVERY
    # exit path — success, license denial, or network error. Long-lived
    # consumers that need feature/quota calls afterwards should build and retain
    # their OWN client instead of calling this helper twice.
    try:
        client = builder.build()
    except ValueError as exc:
        # The builder's trust guard. Said in this helper's terms, with the two
        # ways out, instead of a bare ValueError from inside it.
        raise SawabonaError(
            f"validate_license could not start a licence client: {exc} "
            f"Here: pass trusted_keys={{kid: public_key_b64}} with the engine's "
            f"key, or, in development only, online_only=True to run on TLS trust."
        ) from exc
    try:
        try:
            result = client.validate()
        except LicenseInvalidError:
            raise
        except (SawabonaError, RuntimeError) as exc:
            # The native layer maps server-side license errors to RuntimeError;
            # re-raise the license-specific ones as LicenseInvalidError so callers
            # can distinguish "bad license" from "network down".
            msg = str(exc)
            msg_lower = msg.lower()
            if (
                msg_lower.startswith("license invalid:")
                or msg_lower.startswith("license validation failed:")
                or msg_lower == "license expired"
                or ("license" in msg_lower and ("invalid" in msg_lower or "expired" in msg_lower))
            ):
                raise LicenseInvalidError(msg) from exc
            raise

        if not result.is_valid():
            msg = getattr(result, "error", None) or (
                f"license validation failed (status={result.status})"
            )
            raise LicenseInvalidError(msg)

        return result
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # pragma: no cover — best-effort pool release
                logger.debug("Error closing transient validation client", exc_info=True)


__all__ = [
    "__version__",
    "BACKEND",
    "BACKEND_REASON",
    "LicenseClient",
    "LicenseClientBuilder",
    "ValidationResult",
    "UsageTrackingResult",
    "LicenseInvalidError",
    "SawabonaError",
    "UsageQuotaExhaustedError",
    "DroppedUsage",
    "EntitlementClaims",
    "TrustedKeys",
    "license_key_digest",
    "verify_entitlement",
    "OFFLINE_CLOCK_SKEW_SECONDS",
    "OFFLINE_REFUSALS",
    "OfflineLicence",
    "OfflineTokenRefused",
    "verify_offline_token",
    "validate_license",
]
