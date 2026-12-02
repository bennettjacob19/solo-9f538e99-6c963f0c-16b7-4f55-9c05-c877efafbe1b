"""OpenSSL CLI verification of the exact deployed chain PEM.

For every terminal group the planner writes the *same* ordered chain string
that is returned to the caller into a temporary directory and runs::

    openssl verify \
        -no-CAfile -no-CApath -no-CAstore \
        -CAfile <group-roots.pem> \
        [-untrusted <chain-minus-leaf.pem>] \
        -attime <activation epoch seconds> \
        -purpose sslserver \
        -verify_hostname <domain> \
        leaf.pem

Only the group's own trusted roots are loaded as trust anchors: the default
CA file/path/store are explicitly disabled and SSL_CERT_* environment variables
are scrubbed.  Validity at the activation instant (``-attime``), TLS server
purpose (``-purpose sslserver``) and the DNS name (``-verify_hostname``) are all
enforced by OpenSSL itself.

Outcome classification (``VerifyOutcome.kind``) — the four cases the planner
must never conflate:

* ``accepted``           — OpenSSL ran and exited 0: the chain is verified.
* ``rejected``           — OpenSSL ran and exited non-zero: an explicit
                           cryptographic/policy refusal (unknown CA, expiry,
                           hostname mismatch, purpose failure, ...).
* ``startup_failure``    — the ``openssl`` process could not be started at all
                           (missing/non-executable binary, spawn failure).
* ``timeout``            — OpenSSL did not finish before the configured timeout.
* ``killed``             — the process started but was terminated by a signal
                           (negative return code / OSError on wait).

Only ``timeout`` and ``killed`` are treated as *transient* and get exactly one
supplementary attempt.  A ``startup_failure`` is environmental: retrying within
the same request cannot help and it is reported immediately.

The result (exit code, combined output, exact argv and OpenSSL version) is
returned and embedded in the API response for auditability.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from dataclasses import dataclass

from .certstore import split_pem_blocks

# Environment variables that could make OpenSSL load extra trust anchors.
_SCRUB_ENV = ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSL_CERT_PATH")

# Outcome kinds. Transient kinds (the process ran but did not produce a
# verdict) are eligible for the single supplementary attempt; the others are
# not.
KIND_ACCEPTED = "accepted"
KIND_REJECTED = "rejected"
KIND_STARTUP_FAILURE = "startup_failure"
KIND_TIMEOUT = "timeout"
KIND_KILLED = "killed"
TRANSIENT_KINDS = frozenset({KIND_TIMEOUT, KIND_KILLED})
# Kinds that represent infrastructure faults rather than a certificate verdict.
FAULT_KINDS = frozenset({KIND_STARTUP_FAILURE, KIND_TIMEOUT, KIND_KILLED})


@dataclass
class VerifyOutcome:
    ok: bool
    returncode: int | None
    output: str
    argv: list[str]
    openssl_version: str
    kind: str = KIND_REJECTED
    timed_out: bool = False
    error: str | None = None
    #: True when this outcome is the result of the one supplementary retry.
    retried: bool = False
    #: For a retried outcome, the transient fault kind that triggered the retry.
    retried_after: str | None = None
    #: How many real subprocess calls this outcome cost (1, or 2 after a retry).
    attempts: int = 1

    @property
    def is_fault(self) -> bool:
        """True for infrastructure faults (no definitive accept/reject verdict)."""
        return self.kind in FAULT_KINDS

    def to_dto(self) -> dict:
        return {
            "ok": self.ok,
            "kind": self.kind,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "retried": self.retried,
            "retried_after": self.retried_after,
            "attempts": self.attempts,
            "command": self.argv,
            "output": self.output.strip(),
            "openssl_version": self.openssl_version,
            "error": self.error,
        }


class OpenSSLVerifier:
    """Memoizing wrapper around the ``openssl verify`` command."""

    def __init__(self, binary: str | None = None, timeout: float | None = None) -> None:
        # Default to the OPENSSL_BIN override (used by the container image and
        # by fault-injection tests), then to the system PATH binary.
        self.binary = binary if binary is not None else os.environ.get("OPENSSL_BIN", "openssl")
        if timeout is None:
            timeout = _env_float("OPENSSL_VERIFY_TIMEOUT", 30.0)
        self.timeout = float(timeout)
        self._version = self._detect_version()
        self._no_castore = self._detect_no_castore()
        self._cache: dict[str, VerifyOutcome] = {}
        # Number of actual subprocess invocations (cache misses + retries).
        self.invocations = 0
        # Number of supplementary retries performed on transient faults.
        self.retries = 0

    def _detect_version(self) -> str:
        try:
            proc = subprocess.run(
                [self.binary, "version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return (proc.stdout or proc.stderr).strip()
        except Exception as exc:  # pragma: no cover - environment issue
            return f"{self.binary} (version unavailable: {exc})"

    def _detect_no_castore(self) -> bool:
        """Some OpenSSL builds lack the -no-CAstore verify flag."""
        try:
            proc = subprocess.run(
                [self.binary, "verify", "-help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return "-no-CAstore" in ((proc.stdout or "") + (proc.stderr or ""))
        except Exception:
            return False

    @property
    def version(self) -> str:
        return self._version

    def verify_chain(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
    ) -> VerifyOutcome:
        cache_key = "|".join(
            [
                hashlib.sha256(chain_pem.encode("utf-8")).hexdigest(),
                hashlib.sha256(roots_pem.encode("utf-8")).hexdigest(),
                str(activation_epoch),
                domain,
            ]
        )
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        first = self._run(
            chain_pem=chain_pem,
            roots_pem=roots_pem,
            activation_epoch=activation_epoch,
            domain=domain,
        )

        # Exactly one supplementary attempt is allowed for a transient fault
        # (timeout / killed). The cache key is scoped to one request, so a given
        # (chain, group) pair is retried at most once per request. Startup
        # failures are environmental and never retried.
        if first.kind in TRANSIENT_KINDS:
            self.retries += 1
            second = self._run(
                chain_pem=chain_pem,
                roots_pem=roots_pem,
                activation_epoch=activation_epoch,
                domain=domain,
            )
            second.retried = True
            second.retried_after = first.kind
            second.attempts = 2
            # Keep the original transient fault visible for audit if the retry
            # also fails to produce a verdict.
            if second.is_fault:
                second.error = (
                    f"after supplementary retry (first attempt: "
                    f"{first.kind}: {first.error or 'no output'}): {second.error or second.output}"
                )
            outcome = second
        else:
            outcome = first

        self._cache[cache_key] = outcome
        return outcome

    def _run(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
    ) -> VerifyOutcome:
        self.invocations += 1
        try:
            chain_blocks = split_pem_blocks(chain_pem, label="deployed chain")
        except Exception as exc:
            # The chain string is assembled by the planner itself; failing to
            # split it is an internal/startup-style fault, never a cert verdict.
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=[],
                openssl_version=self._version,
                kind=KIND_STARTUP_FAILURE,
                error=f"cannot split deployed chain PEM: {exc}",
            )

        leaf_block = chain_blocks[0]
        untrusted_pem = "".join(chain_blocks[1:])

        argv = [
            self.binary,
            "verify",
            # Never inherit the host's default trust store.
            "-no-CAfile",
            "-no-CApath",
        ]
        if self._no_castore:
            argv.append("-no-CAstore")
        argv.extend([
            "-CAfile",
            "roots.pem",
            "-attime",
            str(int(activation_epoch)),
            "-purpose",
            "sslserver",
            "-verify_hostname",
            domain,
        ])
        if untrusted_pem.strip():
            argv.extend(["-untrusted", "untrusted.pem"])
        argv.append("leaf.pem")

        env = {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV}
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"

        try:
            with tempfile.TemporaryDirectory(prefix="chain-verify-") as tmp:
                with open(os.path.join(tmp, "chain.pem"), "w", encoding="utf-8") as fh:
                    fh.write(chain_pem)
                with open(os.path.join(tmp, "leaf.pem"), "w", encoding="utf-8") as fh:
                    fh.write(leaf_block)
                with open(os.path.join(tmp, "roots.pem"), "w", encoding="utf-8") as fh:
                    fh.write(roots_pem)
                if untrusted_pem.strip():
                    with open(os.path.join(tmp, "untrusted.pem"), "w", encoding="utf-8") as fh:
                        fh.write(untrusted_pem)

                try:
                    proc = subprocess.run(
                        argv,
                        cwd=tmp,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=self.timeout,
                        check=False,
                    )
                except OSError as exc:
                    # The process could not be spawned, or failed to be
                    # waited/executed (e.g. EACCES, ENOENT, EAGAIN).
                    if isinstance(exc, FileNotFoundError):
                        kind = KIND_STARTUP_FAILURE
                        message = (
                            f"OpenSSL binary not found ({self.binary!r}): {exc}. "
                            "Install openssl in the runtime image."
                        )
                    elif getattr(exc, "errno", None) is not None and exc.errno in (
                        13,  # EACCES
                        2,   # ENOENT
                        8,   # ENOEXEC
                        20,  # ENOTDIR
                    ):
                        kind = KIND_STARTUP_FAILURE
                        message = (
                            f"failed to start openssl binary {self.binary!r}: {exc}. "
                            "Check the runtime image and file permissions."
                        )
                    else:
                        # A wait/resource error after the process existed is
                        # treated as a killed/aborted verification.
                        kind = KIND_KILLED
                        message = f"openssl verify process aborted: {exc}"
                    return VerifyOutcome(
                        ok=False,
                        returncode=None,
                        output="",
                        argv=argv,
                        openssl_version=self._version,
                        kind=kind,
                        error=message,
                    )
            output = ((proc.stdout or "") + (proc.stderr or "")).strip()
            if proc.returncode == 0:
                kind = KIND_ACCEPTED
            elif proc.returncode < 0:
                # Terminated by a signal (e.g. SIGKILL/SIGTERM/OOM): no verdict.
                kind = KIND_KILLED
            elif proc.returncode >= 128:
                # Shell convention: 128 + signal number means the process (or a
                # wrapper around it) died on a signal before producing a verdict.
                # OpenSSL itself documents only exit code 1 (or 2 for usage
                # errors), so anything >= 128 cannot be a certificate rejection.
                kind = KIND_KILLED
            else:
                # A real OpenSSL verdict: an explicit certificate rejection.
                kind = KIND_REJECTED
            return VerifyOutcome(
                ok=proc.returncode == 0,
                returncode=proc.returncode,
                output=output,
                argv=argv,
                openssl_version=self._version,
                kind=kind,
                error=None if proc.returncode == 0 else (
                    f"openssl verify terminated by signal "
                    f"{-proc.returncode if proc.returncode < 0 else proc.returncode - 128}"
                    if kind == KIND_KILLED else None
                ),
            )
        except subprocess.TimeoutExpired as exc:
            partial = ""
            if exc.stdout:
                partial += exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
            if exc.stderr:
                partial += exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output=partial.strip(),
                argv=argv,
                openssl_version=self._version,
                kind=KIND_TIMEOUT,
                timed_out=True,
                error=f"openssl verify timed out after {self.timeout:.0f}s",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                kind=KIND_STARTUP_FAILURE,
                error=f"failed to run openssl verify: {exc}",
            )


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default
