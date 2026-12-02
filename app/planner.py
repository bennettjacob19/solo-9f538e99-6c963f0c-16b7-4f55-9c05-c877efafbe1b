"""Byte-optimal ordered chain search.

A candidate chain is an ordered sequence ``[leaf, c1, ..., ck]`` where every
adjacent pair is an issuance edge (subject/issuer name + signature).  Each
candidate certificate is a distinct node: cross-signed certificates with the
same subject and public key but different DER are separate nodes and can be
chosen independently.  A certificate is never repeated inside a chain (a
deployed chain is a path, and repeats only add bytes).

The search is best-first by total DER bytes (Dijkstra with positive node
weights).  Every popped prefix is itself a valid deployable chain, so it is
checked with OpenSSL for the required group(s).  The first chain that passes
OpenSSL for every required group *and* fits the byte cap is therefore the
minimum-byte common chain.  If the heap is exhausted, no linked chain within the
cap satisfies the predicate.

OpenSSL outcomes are split into two fundamentally different classes:

* a **verdict** — ``accepted`` or ``rejected`` — is a definitive answer for a
  (chain, group) pair. A chain explicitly rejected by any group can never be a
  common chain for that group set, but it is still extended because a longer
  chain may verify;
* an **infrastructure fault** — ``startup_failure``, ``timeout`` or
  ``killed`` — produces *no* verdict. Such a (chain, group) pair is
  **unresolved**: the chain cannot be reported as the shortest (a shorter,
  possibly-acceptable chain remains unverified) and an exhausted search cannot
  be reported as "no chain exists". When any explored pair stays unresolved the
  search returns ``unresolved=True`` with fault details so the service layer can
  answer HTTP 503 instead of a misleading definitive response.

The OpenSSL checks are memoized by :class:`OpenSSLVerifier`, so the common
search and the per-group standalone searches share results, and each
(chain, group) pair is verified at most twice (one attempt plus at most one
supplementary retry) per request.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field

from .certstore import CertInfo, LinkGraph, render_chain
from .openssl_verify import OpenSSLVerifier, VerifyOutcome

# Safety valve against pathological dense graphs (the input is capped at 12
# candidates, but cross-cert loops can still generate many sequences).
DEFAULT_MAX_STATES = 100_000


class SearchSpaceTooLarge(RuntimeError):
    pass


@dataclass
class GroupSpec:
    name: str
    roots: list[CertInfo]
    roots_pem: str
    #: Byte cap that applies when assessing this group alone.
    limit_bytes: int


@dataclass
class FaultEvent:
    """One unresolved (chain, group) verification fault."""

    group: str
    kind: str
    error: str | None
    seq: tuple[int, ...]
    size_bytes: int
    outcome: VerifyOutcome


@dataclass
class SearchResult:
    found: bool
    seq: tuple[int, ...] | None = None
    size_bytes: int | None = None
    chain_pem: str | None = None
    #: group name -> OpenSSL outcome for the evaluated chain
    outcomes: dict[str, VerifyOutcome] = field(default_factory=dict)
    explored: int = 0
    pushed: int = 0
    truncated: bool = False
    #: Outcome of the last popped state when no chain passed (diagnostics).
    last_outcomes: dict[str, VerifyOutcome] = field(default_factory=dict)
    last_seq: tuple[int, ...] | None = None
    #: True when at least one explored (chain, group) pair produced an
    #: infrastructure fault instead of a verdict: the search has no definitive
    #: answer and the request must fail with HTTP 503.
    unresolved: bool = False
    #: Every unresolved fault encountered while exploring, for the 503 body.
    faults: list[FaultEvent] = field(default_factory=list)


def find_min_chain(
    *,
    leaf: CertInfo,
    candidates: list[CertInfo],
    graph: LinkGraph,
    verifier: OpenSSLVerifier,
    groups: list[GroupSpec],
    limit_bytes: int,
    activation_epoch: int,
    domain: str,
    max_states: int = DEFAULT_MAX_STATES,
) -> SearchResult:
    """Return the smallest-DER linked chain that OpenSSL-verify-passes all groups.

    ``groups`` contains one entry for a standalone group search or several
    entries for the all-groups common-chain search.
    """
    if leaf.der_bytes > limit_bytes:
        # Even the leaf-only chain (zero intermediates) exceeds the cap.
        return SearchResult(found=False, explored=0)

    # Heap entries: (total DER bytes, monotonic tie-break, candidate seq).
    heap: list[tuple[int, int, tuple[int, ...]]] = [(leaf.der_bytes, 0, ())]
    seen: set[tuple[int, ...]] = {()}
    tie = 1
    explored = 0
    pushed = 1
    last_outcomes: dict[str, VerifyOutcome] = {}
    last_seq: tuple[int, ...] | None = None
    faults: list[FaultEvent] = []

    while heap:
        size, _, seq = heapq.heappop(heap)
        explored += 1
        last_seq = seq

        selected = [candidates[i] for i in seq]
        chain_pem = render_chain(leaf, selected)

        outcomes: dict[str, VerifyOutcome] = {}
        all_ok = True
        state_unresolved = False
        for group in groups:
            outcome = verifier.verify_chain(
                chain_pem=chain_pem,
                roots_pem=group.roots_pem,
                activation_epoch=activation_epoch,
                domain=domain,
            )
            outcomes[group.name] = outcome
            if outcome.is_fault:
                # No verdict for this (chain, group) pair.
                state_unresolved = True
                faults.append(FaultEvent(
                    group=group.name,
                    kind=outcome.kind,
                    error=outcome.error,
                    seq=seq,
                    size_bytes=size,
                    outcome=outcome,
                ))
            elif not outcome.ok:
                # Definitive OpenSSL rejection for this group.
                all_ok = False
        last_outcomes = outcomes

        if all_ok and not state_unresolved:
            return SearchResult(
                found=True,
                seq=seq,
                size_bytes=size,
                chain_pem=chain_pem,
                outcomes=outcomes,
                explored=explored,
                pushed=pushed,
            )

        if explored >= max_states:
            return SearchResult(
                found=False,
                explored=explored,
                pushed=pushed,
                truncated=True,
                last_outcomes=outcomes,
                last_seq=seq,
                unresolved=bool(faults),
                faults=faults,
            )

        # A fault on this state means an unresolved pair was reached *before*
        # any accepting chain. Because the heap is byte-ordered, every not-yet-
        # explored chain is at least as large; no shortest chain can ever be
        # proven from here, and exhaustion cannot prove absence. Stop early and
        # let the service layer return 503. Definitive rejections below still
        # get extended because longer chains may verify.
        if state_unresolved:
            return SearchResult(
                found=False,
                explored=explored,
                pushed=pushed,
                last_outcomes=outcomes,
                last_seq=seq,
                unresolved=True,
                faults=faults,
            )

        # Extend the current chain by one unused, linkage-valid candidate.
        last_cert = leaf if not seq else candidates[seq[-1]]
        used = set(seq)
        for j, cand in enumerate(candidates):
            if j in used:
                continue
            if not graph.issues(last_cert, cand):
                continue
            new_size = size + cand.der_bytes
            if new_size > limit_bytes:
                continue
            new_seq = seq + (j,)
            if new_seq in seen:
                continue
            seen.add(new_seq)
            heapq.heappush(heap, (new_size, tie, new_seq))
            tie += 1
            pushed += 1

    return SearchResult(
        found=False,
        explored=explored,
        pushed=pushed,
        last_outcomes=last_outcomes,
        last_seq=last_seq,
        # Defensive: with the early-return above the heap can only exhaust
        # cleanly when every explored pair got a definitive verdict.
        unresolved=bool(faults),
        faults=faults,
    )
