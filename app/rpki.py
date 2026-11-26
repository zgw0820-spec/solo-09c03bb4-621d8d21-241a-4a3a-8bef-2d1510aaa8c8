"""RPKI / ROA matching primitives for IPv4 prefixes.

Terminology used across the service:

* ROA / authorization record: ``(prefix, max_length, origin_asn)`` verified by
  the validator whose table is being replaced.
* Route: an IPv4 BGP announcement identified by ``(prefix, origin_asn)``.
* Valid: at least one covering authorization matches the origin ASN and the
  route length does not exceed that authorization's ``max_length``.
* Invalid: one or more authorizations cover the prefix, but none match both
  constraints.
* NotFound: no authorization covers the prefix.

Lookup model
------------

Every authorization table owns a :class:`PrefixIndex`: its records are bucketed
by ``(prefix_length, network_address)``. Finding the authorizations that cover
a route only visits the buckets of prefix lengths ``0..route_length`` and
matches the truncated network number — unrelated records are never scanned.
The index keeps each record's position in the *as-submitted* table, so the
covering detail is returned in that table's original order, duplicates
included. Two tables with the same content fingerprint but different ordering
or duplicate counts therefore still produce their own, distinct detail lists.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Iterable, Optional, Union

INVALID = "invalid"
VALID = "valid"
NOT_FOUND = "not_found"

STATE_ORDER = (VALID, INVALID, NOT_FOUND)

# /0 -> 0x00000000 ... /32 -> 0xFFFFFFFF. Precomputed because index lookups
# truncate the route address at every candidate ROA prefix length.
_HOST_MASKS = tuple(
    (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen else 0 for plen in range(33)
)


def parse_ipv4_prefix(value: str) -> ipaddress.IPv4Network:
    """Parse a strict, canonical IPv4 prefix (host bits are rejected)."""
    if not isinstance(value, str):
        raise ValueError("prefix must be a string")
    text = value.strip()
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ValueError(f"invalid IPv4 prefix {value!r}: {exc}") from exc
    if network.version != 4:
        raise ValueError(f"only IPv4 prefixes are supported, got {value!r}")
    return network


class RoaRecord:
    """A verified authorization (ROA-like record)."""

    __slots__ = ("prefix", "max_length", "origin_asn")

    def __init__(
        self,
        prefix: ipaddress.IPv4Network | str,
        max_length: int,
        origin_asn: int,
    ) -> None:
        net = parse_ipv4_prefix(prefix) if isinstance(prefix, str) else prefix
        if not isinstance(net, ipaddress.IPv4Network):
            raise ValueError("only IPv4 prefixes are supported")
        if not net.prefixlen <= int(max_length) <= 32:
            raise ValueError(
                f"max_length {max_length} out of range for {net} "
                f"(prefix length {net.prefixlen})"
            )
        if not 0 <= int(origin_asn) <= 4_294_967_295:
            raise ValueError(f"origin ASN {origin_asn} out of 32-bit range")
        self.prefix = net
        self.max_length = int(max_length)
        self.origin_asn = int(origin_asn)

    @property
    def prefix_text(self) -> str:
        return str(self.prefix)

    def as_dict(self) -> dict:
        return {
            "prefix": str(self.prefix),
            "max_length": self.max_length,
            "origin_asn": self.origin_asn,
        }

    def canonical_tuple(self) -> tuple[str, int, int]:
        return (str(self.prefix), self.max_length, self.origin_asn)


def table_fingerprint(records: Iterable[RoaRecord]) -> str:
    """Content identity of an authorization table.

    Order independent and duplicate independent: the canonical record tuples
    are sorted and de-duplicated before hashing. Two tables that differ only by
    ordering or duplicated rows share one fingerprint, while each table still
    serves covering detail from its own actual record list.
    """
    canonical = sorted({r.canonical_tuple() for r in records})
    blob = json.dumps(
        canonical, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()[:16]


class PrefixIndex:
    """Prefix-length/network buckets for covering-ROA lookups.

    ``_buckets[prefix_length][network_address_int]`` holds the records of that
    exact network in their original table positions. A lookup walks only the
    ``route_length + 1`` length buckets (at most 33) and merges the hits back
    in original table order. Records outside the covering length range or in
    other network buckets are never touched.
    """

    __slots__ = ("_buckets",)

    def __init__(self, records: Iterable[RoaRecord]) -> None:
        buckets: dict[int, dict[int, list[tuple[int, RoaRecord]]]] = {}
        for position, roa in enumerate(records):
            length_bucket = buckets.setdefault(roa.prefix.prefixlen, {})
            network_bucket = length_bucket.setdefault(
                int(roa.prefix.network_address), []
            )
            network_bucket.append((position, roa))
        self._buckets = buckets

    def covering_records(
        self, network: ipaddress.IPv4Network
    ) -> list[RoaRecord]:
        """All ROAs covering ``network``, in the indexed table's original order."""
        route_addr = int(network.network_address)
        hits: list[tuple[int, RoaRecord]] = []
        # A covering ROA prefix is no longer than the route prefix; equal
        # length is covered (a network covers itself).
        for prefix_len in range(network.prefixlen + 1):
            length_bucket = self._buckets.get(prefix_len)
            if length_bucket is None:
                continue
            # The route address truncated at prefix_len equals the covering
            # network's network address exactly when containment holds.
            network_bucket = length_bucket.get(route_addr & _HOST_MASKS[prefix_len])
            if network_bucket is not None:
                hits.extend(network_bucket)
        hits.sort(key=lambda item: item[0])
        return [roa for _position, roa in hits]


class AuthorizationTable:
    """An authorization table: ordered records, identity labels and its index.

    ``records`` keeps the as-submitted sequence (order and duplicates). The
    fingerprint is the de-duplicated content identity; the prefix index is
    built once at construction so that announcements, trials and enable-time
    rechecks all share the same prefix-targeted lookup path.
    """

    __slots__ = ("records", "version", "description", "fingerprint", "index")

    def __init__(
        self,
        records: Iterable[RoaRecord],
        version: Optional[str] = None,
        description: Optional[str] = None,
    ) -> None:
        self.records: list[RoaRecord] = list(records)
        self.version = version
        self.description = description
        self.fingerprint = table_fingerprint(self.records)
        self.index = PrefixIndex(self.records)

    def covering(
        self, network: ipaddress.IPv4Network, origin_asn: int
    ) -> list[dict]:
        """Per-ROA detail for every record covering ``network`` (table order)."""
        return [
            _cover_detail(roa, network, origin_asn)
            for roa in self.index.covering_records(network)
        ]


def _as_table(
    table_or_records: Union[AuthorizationTable, Iterable[RoaRecord]]
) -> AuthorizationTable:
    """Accept an AuthorizationTable; coerce a raw record iterable (compat)."""
    if isinstance(table_or_records, AuthorizationTable):
        return table_or_records
    return AuthorizationTable(list(table_or_records))


def _cover_detail(
    roa: RoaRecord, network: ipaddress.IPv4Network, origin_asn: int
) -> dict:
    """Per-ROA match detail. Callers only pass covering ROAs (via the index)."""
    return {
        "prefix": str(roa.prefix),
        "max_length": roa.max_length,
        "origin_asn": roa.origin_asn,
        "asn_match": origin_asn == roa.origin_asn,
        "length_ok": network.prefixlen <= roa.max_length,
    }


def evaluate_network(
    network: ipaddress.IPv4Network,
    origin_asn: int,
    table: Union[AuthorizationTable, Iterable[RoaRecord]],
) -> dict:
    """Evaluate one already-parsed route against an authorization table."""
    auth_table = _as_table(table)
    # Prefix-targeted lookup: only covering authorizations are visited.
    covering = [
        _cover_detail(roa, network, origin_asn)
        for roa in auth_table.index.covering_records(network)
    ]

    if not covering:
        return {"state": NOT_FOUND, "reason": None, "covering": []}

    if any(item["asn_match"] and item["length_ok"] for item in covering):
        return {"state": VALID, "reason": None, "covering": covering}

    has_length_ok = any(item["length_ok"] for item in covering)
    has_asn_match = any(item["asn_match"] for item in covering)
    if has_length_ok and not has_asn_match:
        reason = "origin_as_unauthorized"
    elif has_asn_match and not has_length_ok:
        reason = "max_length_exceeded"
    else:
        reason = "origin_as_or_max_length_mismatch"

    return {"state": INVALID, "reason": reason, "covering": covering}


def evaluate_route(
    prefix: str,
    origin_asn: int,
    table: Union[AuthorizationTable, Iterable[RoaRecord]],
) -> dict:
    return evaluate_network(parse_ipv4_prefix(prefix), int(origin_asn), table)


def count_states(
    routes: Iterable["RouteLike"],  # noqa: F821 - duck typed (prefix, origin_asn)
    table: Union[AuthorizationTable, Iterable[RoaRecord]],
) -> dict:
    auth_table = _as_table(table)
    counts = {VALID: 0, INVALID: 0, NOT_FOUND: 0}
    for route in routes:
        verdict = evaluate_route(route.prefix, route.origin_asn, auth_table)
        counts[verdict["state"]] += 1
    return counts


def diff_new_invalid(
    routes: Iterable["RouteLike"],  # noqa: F821
    active_table: Union[AuthorizationTable, Iterable[RoaRecord]],
    candidate_table: Union[AuthorizationTable, Iterable[RoaRecord]],
) -> list[dict]:
    """Routes allowed by the active table but INVALID under the candidate.

    "Allowed" means either Valid or NotFound under the active table; only
    routes that become Invalid are blocking for a cut-over. Routes already
    Invalid under the active table are not "new" and therefore not blockers.
    Both verdicts use the tables' prefix indexes, and the blocker's covering
    detail is taken from the candidate table actually used for the verdict,
    preserving its original record order and duplicates. Only currently
    present (still announced) routes are passed in, so this same function
    serves both submission-time trial and enable-time recheck.
    """
    active = _as_table(active_table)
    candidate = _as_table(candidate_table)
    blockers: list[dict] = []
    for route in routes:
        network = parse_ipv4_prefix(route.prefix)
        active_verdict = evaluate_network(network, route.origin_asn, active)
        candidate_verdict = evaluate_network(network, route.origin_asn, candidate)
        if candidate_verdict["state"] != INVALID:
            continue
        if active_verdict["state"] == INVALID:
            continue
        blockers.append(
            {
                "prefix": route.prefix,
                "origin_asn": route.origin_asn,
                "active_state": active_verdict["state"],
                "candidate_state": candidate_verdict["state"],
                "candidate_reason": candidate_verdict["reason"],
                "covering": candidate_verdict["covering"],
                "first_seen_at": getattr(route, "first_seen_at", None),
                "last_seen_at": getattr(route, "last_seen_at", None),
                "collector": getattr(route, "last_collector", None),
            }
        )
    blockers.sort(key=lambda item: (item["prefix"], item["origin_asn"]))
    return blockers
