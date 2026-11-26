"""End-to-end API tests for the RPKI cut-over guard.

Run from the repository root with the project venv:
    .venv/bin/python -m pytest -q
"""

from __future__ import annotations

import threading

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.rpki import (
    AuthorizationTable,
    PrefixIndex,
    RoaRecord,
    evaluate_network,
    parse_ipv4_prefix,
)
from app.store import DEFAULT_SEED_PATH, load_seed_table, store


@pytest.fixture(autouse=True)
def _reset_state():
    store.reset(load_seed_table(DEFAULT_SEED_PATH))
    yield
    store.reset(load_seed_table(DEFAULT_SEED_PATH))


@pytest.fixture()
def client():
    return TestClient(app)


def announce(client: TestClient, prefix: str, asn, **extra):
    body = {"prefix": prefix, "origin_asn": asn, **extra}
    r = client.post("/api/bgp/announcements", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def put_candidate(client: TestClient, cid: str, records, version=None):
    body = {"records": records}
    if version is not None:
        body["version"] = version
    r = client.put(f"/api/candidates/{cid}", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def enable(client: TestClient, cid: str, **body):
    return client.post(f"/api/candidates/{cid}/enable", json=body or {})


SEED_RECORDS = [
    {"prefix": "192.0.2.0/24", "max_length": 25, "origin_asn": 65001},
    {"prefix": "198.51.100.0/24", "max_length": 28, "origin_asn": 65002},
    {"prefix": "203.0.113.0/24", "max_length": 24, "origin_asn": 65003},
]


def test_health_and_seed_loaded(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["active_version"] == "2026-11-26-active-1"
    assert data["announced_routes"] == 0

    table = client.get("/api/active/authorizations").json()
    assert table["record_count"] == 3
    assert table["fingerprint"].startswith("sha256:")


@pytest.mark.parametrize(
    "prefix,asn,state,reason",
    [
        ("192.0.2.0/24", 65001, "valid", None),
        ("192.0.2.128/25", 65001, "valid", None),
        # length within /24 but beyond maxLength 25
        ("192.0.2.192/26", 65001, "invalid", "max_length_exceeded"),
        # covering prefix but wrong origin ASN
        ("192.0.2.0/24", 65099, "invalid", "origin_as_unauthorized"),
        # no covering ROA
        ("198.18.0.0/16", 65010, "not_found", None),
    ],
)
def test_route_classification(client, prefix, asn, state, reason):
    result = announce(client, prefix, asn)
    verdict = result["validation"]
    assert verdict["state"] == state
    if reason is not None:
        assert verdict["reason"] == reason
    assert result["active_version"] == "2026-11-26-active-1"


def test_asn_string_form_accepted(client):
    result = announce(client, "192.0.2.0/24", "AS65001")
    assert result["route"]["origin_asn"] == 65001
    assert result["validation"]["state"] == "valid"


def test_routes_distinguished_by_prefix_and_asn(client):
    announce(client, "192.0.2.0/24", 65001)
    announce(client, "192.0.2.0/24", 65099)  # same prefix, different origin
    routes = client.get("/api/routes").json()["routes"]
    assert len(routes) == 2

    # Withdrawing one exact (prefix, ASN) leaves the other.
    r = client.post(
        "/api/bgp/withdrawals",
        json={"prefix": "192.0.2.0/24", "origin_asn": 65099},
    )
    assert r.status_code == 200
    assert r.json()["removed_count"] == 1
    routes = client.get("/api/routes").json()["routes"]
    assert len(routes) == 1
    assert routes[0]["origin_asn"] == 65001


def test_withdraw_without_asn_removes_all_origins_of_prefix(client):
    announce(client, "192.0.2.0/24", 65001)
    announce(client, "192.0.2.0/24", 65099)
    r = client.post("/api/bgp/withdrawals", json={"prefix": "192.0.2.0/24"})
    assert r.json()["removed_count"] == 2
    assert client.get("/api/routes").json()["count"] == 0

    # Idempotent: withdrawing again removes nothing but is still 200.
    r = client.post("/api/bgp/withdrawals", json={"prefix": "192.0.2.0/24"})
    assert r.status_code == 200
    assert r.json()["removed_count"] == 0


def test_invalid_prefixes_rejected(client):
    # IPv6 is out of scope.
    r = client.post(
        "/api/bgp/announcements",
        json={"prefix": "2001:db8::/32", "origin_asn": 65001},
    )
    assert r.status_code == 422
    # Host bits set (non-strict prefix).
    r = client.post(
        "/api/bgp/announcements",
        json={"prefix": "192.0.2.7/24", "origin_asn": 65001},
    )
    assert r.status_code == 422
    # max_length below prefix length.
    r = client.put(
        "/api/candidates/bad",
        json={
            "version": "bad-1",
            "records": [
                {"prefix": "192.0.2.0/24", "max_length": 23, "origin_asn": 65001}
            ],
        },
    )
    assert r.status_code == 422


def test_trial_reports_new_invalid_routes(client):
    # Allowed under active table: valid and not_found routes.
    announce(client, "192.0.2.0/24", 65001)
    announce(client, "198.18.0.0/16", 65010)

    # Candidate moves 192.0.2.0/24 to a different ASN -> new Invalid.
    data = put_candidate(
        client,
        "c1",
        [
            {"prefix": "192.0.2.0/24", "max_length": 25, "origin_asn": 65077},
        ],
        version="v2-draft",
    )
    trial = data["trial"]
    assert trial["authorization_version"] == "v2-draft"
    assert trial["new_invalid_count"] == 1
    blocker = trial["new_invalid"][0]
    assert blocker["prefix"] == "192.0.2.0/24"
    assert blocker["origin_asn"] == 65001
    assert blocker["active_state"] == "valid"
    assert blocker["candidate_state"] == "invalid"


def test_new_announcement_after_clean_trial_blocks_enable(client):
    # Baseline route; candidate only ADDS an authorization -> clean trial.
    announce(client, "198.18.0.0/16", 65010)
    data = put_candidate(
        client,
        "cutover",
        SEED_RECORDS
        + [{"prefix": "198.18.0.0/16", "max_length": 24, "origin_asn": 65010}],
        version="v2-final",
    )
    trial_id = data["trial"]["trial_id"]
    assert data["trial"]["new_invalid_count"] == 0

    # New routes arrive AFTER trial. Receipts are still judged by active v1,
    # under which 198.18/16 has no covering ROA -> not_found (allowed).
    rcpt_as = announce(client, "198.18.1.0/24", 65099, collector="collector-a")
    assert rcpt_as["active_version"] == "2026-11-26-active-1"
    assert rcpt_as["validation"]["state"] == "not_found"

    rcpt_len = announce(client, "198.18.0.0/25", 65010)
    assert rcpt_len["validation"]["state"] == "not_found"

    # Enable with unchanged authorization version -> live recheck blocks.
    r = enable(client, "cutover", trial_id=trial_id)
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["code"] == "ENABLE_BLOCKED"
    assert detail["recheck"]["routes_checked"] == 3
    assert detail["recheck"]["new_invalid_count"] == 2
    prefixes = {b["prefix"] for b in detail["blockers"]}
    assert prefixes == {"198.18.1.0/24", "198.18.0.0/25"}
    reasons = {b["prefix"]: b["candidate_reason"] for b in detail["blockers"]}
    assert reasons["198.18.1.0/24"] == "origin_as_unauthorized"
    assert reasons["198.18.0.0/25"] == "max_length_exceeded"

    # Active table must be untouched.
    health = client.get("/healthz").json()
    assert health["active_version"] == "2026-11-26-active-1"

    # Withdraw the still-announced blockers, then the SAME trial enables:
    # version unchanged, but recheck now sees no blockers.
    for prefix, asn in [
        ("198.18.1.0/24", 65099),
        ("198.18.0.0/25", 65010),
    ]:
        w = client.post(
            "/api/bgp/withdrawals", json={"prefix": prefix, "origin_asn": asn}
        )
        assert w.status_code == 200

    r = enable(client, "cutover", trial_id=trial_id)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is True
    assert body["already_active"] is False
    assert body["active_version"] == "v2-final"
    assert body["recheck"]["new_invalid_count"] == 0

    # Table really switched: the formerly allowed bad-origin route receipt
    # is now Invalid under the new effective table.
    rcpt = announce(client, "198.18.1.0/24", 65099)
    assert rcpt["active_version"] == "v2-final"
    assert rcpt["validation"]["state"] == "invalid"


def test_changed_candidate_authorization_requires_retrial(client):
    announce(client, "198.18.0.0/16", 65010)

    r1 = put_candidate(
        client,
        "c",
        SEED_RECORDS
        + [{"prefix": "198.18.0.0/16", "max_length": 16, "origin_asn": 65010}],
        version="rc1",
    )
    old_trial = r1["trial"]["trial_id"]

    # Replace whole table under the same candidate id -> authorization changes.
    r2 = put_candidate(
        client,
        "c",
        SEED_RECORDS
        + [{"prefix": "198.18.0.0/16", "max_length": 24, "origin_asn": 65010}],
        version="rc2",
    )
    new_trial = r2["trial"]["trial_id"]
    assert old_trial != new_trial

    # Presenting the stale trial token is rejected with RETRIAL_REQUIRED.
    r = enable(client, "c", trial_id=old_trial)
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["code"] == "RETRIAL_REQUIRED"
    assert detail["reason"] == "candidate_authorization_changed"

    # A wrong asserted version is likewise rejected.
    r = enable(client, "c", authorization_version="rc1")
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "RETRIAL_REQUIRED"

    # Explicit retrial produces a usable token and enable succeeds.
    rt = client.post("/api/candidates/c/trial").json()
    r = enable(client, "c", trial_id=rt["trial_id"])
    assert r.status_code == 200, r.text
    assert r.json()["active_version"] == "rc2"


def test_active_table_changed_since_trial_requires_retrial(client):
    """Two candidates: enabling A moves the active table, so B's trial is stale."""
    announce(client, "198.18.0.0/16", 65010)

    a = put_candidate(
        client,
        "a",
        SEED_RECORDS
        + [{"prefix": "203.0.113.128/25", "max_length": 25, "origin_asn": 65003}],
        version="v-a",
    )
    b = put_candidate(
        client,
        "b",
        SEED_RECORDS
        + [{"prefix": "203.0.113.0/25", "max_length": 25, "origin_asn": 65004}],
        version="v-b",
    )
    trial_b = b["trial"]["trial_id"]

    assert enable(client, "a", trial_id=a["trial"]["trial_id"]).status_code == 200

    r = enable(client, "b", trial_id=trial_b)
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["code"] == "RETRIAL_REQUIRED"
    assert detail["reason"] == "active_table_changed"


def test_trial_blocker_can_disappear_after_withdrawal_without_retrial(client):
    # Active table has no 198.18/16 cover -> this route is allowed (NotFound).
    announce(client, "198.18.1.0/24", 65099)
    data = put_candidate(
        client,
        "c",
        [{"prefix": "198.18.0.0/16", "max_length": 24, "origin_asn": 65010}],
        version="v-x",
    )
    tid = data["trial"]["trial_id"]
    assert data["trial"]["new_invalid_count"] == 1

    # ... but operators withdraw it before enable; same trial token then works
    # because enable rechecks the live route set.
    client.post(
        "/api/bgp/withdrawals",
        json={"prefix": "198.18.1.0/24", "origin_asn": 65099},
    )
    r = enable(client, "c", trial_id=tid)
    assert r.status_code == 200, r.text


def test_enable_unknown_candidate_404(client):
    r = enable(client, "nope")
    assert r.status_code == 404


def test_post_duplicate_candidate_id_conflicts(client):
    body = {"candidate_id": "dup", "version": "v1", "records": SEED_RECORDS}
    assert client.post("/api/candidates", json=body).status_code == 201
    r = client.post("/api/candidates", json=body)
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "CANDIDATE_EXISTS"


def test_enable_without_trial_for_freshly_posted_candidate_uses_latest(client):
    r = client.post(
        "/api/candidates",
        json={
            "candidate_id": "auto",
            "version": "v9",
            "records": SEED_RECORDS,
        },
    )
    assert r.status_code == 201
    # No explicit trial_id: latest trial is used; table equals seed content
    # except version label -> fingerprint differs, recheck clean -> enabled.
    r = enable(client, "auto")
    assert r.status_code == 200, r.text
    assert r.json()["active_version"] == "v9"


# ---------------------------------------------------------------------------
# Prefix index: lookups target covering prefixes only, never scan the table.
# ---------------------------------------------------------------------------


class _CountingDict(dict):
    """Dict recording how many lookup probes the index performs."""

    def __init__(self) -> None:
        super().__init__()
        self.get_calls = 0
        self.probed_keys: list = []

    def get(self, key, default=None):  # type: ignore[override]
        self.get_calls += 1
        self.probed_keys.append(key)
        return super().get(key, default)


def _roa(prefix: str, max_length: int, asn: int) -> RoaRecord:
    return RoaRecord(prefix=prefix, max_length=max_length, origin_asn=asn)


def test_index_only_probes_covering_prefix_lengths():
    # Records live in many distinct length buckets, including longer-than-route
    # buckets and unrelated network buckets.
    records = [
        _roa("10.0.0.0/8", 32, 65001),
        _roa("192.0.2.0/24", 24, 65002),
        _roa("192.0.2.0/25", 25, 65003),
        _roa("198.51.100.0/24", 24, 65004),
        _roa("203.0.113.0/26", 32, 65005),
    ]
    index = PrefixIndex(records)

    counting_buckets: dict[int, _CountingDict] = {}
    for length, network_bucket in index._buckets.items():
        counting = _CountingDict()
        counting.update(network_bucket)
        counting_buckets[length] = counting
    index._buckets = counting_buckets

    route = parse_ipv4_prefix("192.0.2.0/24")
    covering = index.covering_records(route)

    # Only lengths 0..24 may be probed; the /25 and /26 buckets are irrelevant.
    assert 25 not in counting_buckets or counting_buckets[25].get_calls == 0
    assert 26 not in counting_buckets or counting_buckets[26].get_calls == 0
    total_probes = sum(bucket.get_calls for bucket in counting_buckets.values())
    assert total_probes <= route.prefixlen + 1  # at most one probe per length
    # Every probed key is the route address truncated at that length.
    for length, bucket in counting_buckets.items():
        for key in bucket.probed_keys:
            assert key == int(route.network_address) & (
                (0xFFFFFFFF << (32 - length)) & 0xFFFFFFFF if length else 0
            )

    covering_tuples = [(str(r.prefix), r.origin_asn) for r in covering]
    assert covering_tuples == [("192.0.2.0/24", 65002)]


def test_index_lookup_equivalent_to_full_scan_on_mixed_table():
    import ipaddress

    # Build a larger table exercising multiple lengths and networks.
    records = [
        _roa("10.0.0.0/8", 24, 65010),
        _roa("10.10.0.0/16", 24, 65011),
        _roa("10.10.0.0/24", 32, 65012),
        _roa("172.16.0.0/12", 20, 65020),
        _roa("192.0.2.0/24", 24, 65030),
        _roa("0.0.0.0/0", 32, 65099),
    ]
    index = PrefixIndex(records)

    for text in (
        "10.10.0.0/24",
        "10.10.1.0/24",
        "10.11.0.0/16",
        "172.16.5.0/24",
        "192.0.2.128/25",
        "198.18.1.0/24",
    ):
        network = ipaddress.ip_network(text)
        expected = [
            roa
            for roa in records
            if network.prefixlen >= roa.prefix.prefixlen
            and network.subnet_of(roa.prefix)
        ]
        assert index.covering_records(network) == expected, text


def test_mixed_mismatch_reason_code_via_index():
    # Across the covering set: one ROA has the right length but wrong ASN,
    # another has the right ASN but an exceeded maxLength. Neither aggregate
    # flag is false on its own, so the combined reason code is required.
    table = AuthorizationTable(
        [
            _roa("192.0.2.0/24", 25, 65099),  # /25 length OK, wrong ASN
            _roa("192.0.0.0/8", 24, 65001),   # ASN right, /25 exceeds maxLength
        ],
        version="t",
    )
    verdict = evaluate_network(parse_ipv4_prefix("192.0.2.0/25"), 65001, table)
    assert verdict["state"] == "invalid"
    assert verdict["reason"] == "origin_as_or_max_length_mismatch"
    assert len(verdict["covering"]) == 2


# ---------------------------------------------------------------------------
# Covering detail keeps the actually-used table's order and duplicates, even
# when two tables share one content fingerprint.
# ---------------------------------------------------------------------------


def test_announcement_covering_detail_preserves_active_table_order_and_dupes(client):
    # The effective table gets two covering prefixes for 192.0.2.0/24: a /8
    # entry plus a duplicated /24 entry, in a specific as-submitted order.
    records = [
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65077},
        {"prefix": "192.0.0.0/8", "max_length": 32, "origin_asn": 65001},
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65077},
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65001},
    ]
    data = put_candidate(client, "ordering", records, version="ordered-1")
    assert data["trial"]["new_invalid_count"] == 0
    r = enable(client, "ordering", trial_id=data["trial"]["trial_id"])
    assert r.status_code == 200, r.text

    receipt = announce(client, "192.0.2.0/24", 65099)
    covering = receipt["validation"]["covering"]
    # Table order: the /24(65077) rows keep their submitted positions, with
    # the /8 row between them; duplicates are retained, not de-duplicated.
    assert [
        (item["prefix"], item["origin_asn"]) for item in covering
    ] == [
        ("192.0.2.0/24", 65077),
        ("192.0.0.0/8", 65001),
        ("192.0.2.0/24", 65077),
        ("192.0.2.0/24", 65001),
    ]
    assert receipt["validation"]["state"] == "invalid"
    assert receipt["validation"]["reason"] == "origin_as_unauthorized"


def test_same_fingerprint_tables_each_return_their_own_covering_detail(client):
    base = [
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65001},
        {"prefix": "192.0.0.0/8", "max_length": 32, "origin_asn": 65002},
    ]
    # Same canonical content (fingerprint-identical), different order plus an
    # extra duplicated row in the second table.
    reordered = [
        {"prefix": "192.0.0.0/8", "max_length": 32, "origin_asn": 65002},
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65001},
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65001},
    ]

    first = put_candidate(client, "same-fp-a", base, version="fp-v1")
    second = put_candidate(client, "same-fp-b", reordered, version="fp-v2")
    assert (
        first["candidate"]["fingerprint"] == second["candidate"]["fingerprint"]
    )

    r = enable(client, "same-fp-a", trial_id=first["trial"]["trial_id"])
    assert r.status_code == 200, r.text
    receipt_a = announce(client, "192.0.2.0/24", 65099)
    assert [
        (item["prefix"], item["origin_asn"])
        for item in receipt_a["validation"]["covering"]
    ] == [
        ("192.0.2.0/24", 65001),
        ("192.0.0.0/8", 65002),
    ]

    # Same fingerprint, different version label: still a real cut-over that
    # installs the second table's own index and ordering. Enabling A moved the
    # effective table, so the original freshness rule applies — B needs a
    # retrial against the new baseline before it can be enabled.
    r = enable(client, "same-fp-b", trial_id=second["trial"]["trial_id"])
    assert r.status_code == 409
    assert r.json()["detail"]["reason"] == "active_table_changed"

    fresh_trial = client.post("/api/candidates/same-fp-b/trial").json()
    r = enable(client, "same-fp-b", trial_id=fresh_trial["trial_id"])
    assert r.status_code == 200, r.text
    assert r.json()["already_active"] is False
    receipt_b = announce(client, "192.0.2.0/24", 65099)
    assert [
        (item["prefix"], item["origin_asn"])
        for item in receipt_b["validation"]["covering"]
    ] == [
        ("192.0.0.0/8", 65002),
        ("192.0.2.0/24", 65001),
        ("192.0.2.0/24", 65001),
    ]
    # The verdict itself is fingerprint-driven and stays the same.
    assert receipt_b["validation"]["state"] == receipt_a["validation"]["state"]
    assert receipt_b["validation"]["reason"] == receipt_a["validation"]["reason"]


def test_trial_blocker_covering_detail_comes_from_candidate_table_order(client):
    announce(client, "192.0.2.0/24", 65001)  # valid under the seed table
    candidate_records = [
        {"prefix": "192.0.0.0/8", "max_length": 32, "origin_asn": 65077},
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65077},
        {"prefix": "192.0.2.0/24", "max_length": 24, "origin_asn": 65077},
    ]
    data = put_candidate(client, "c", candidate_records, version="blocker-order")
    blocker = data["trial"]["new_invalid"][0]
    assert blocker["candidate_reason"] == "origin_as_unauthorized"
    assert [
        (item["prefix"], item["origin_asn"]) for item in blocker["covering"]
    ] == [
        ("192.0.0.0/8", 65077),
        ("192.0.2.0/24", 65077),
        ("192.0.2.0/24", 65077),
    ]


def test_candidate_index_build_does_not_block_announcements(client):
    # While a candidate table is being indexed (outside the state lock),
    # announcements must still get receipts from the then-effective table.
    started = threading.Event()
    release = threading.Event()

    original_build = store._build_table
    worker_box: dict = {}

    def slow_build(records, version, description):
        if version == "slow-candidate":
            # Structural guarantee: index construction never runs while the
            # state lock is held, so announcement receipts cannot queue behind it.
            worker_box["lock_held_during_index_build"] = store.lock._is_owned()
            started.set()
            assert release.wait(timeout=5.0)
        return original_build(records, version, description)

    store._build_table = slow_build
    try:
        def submit_candidate() -> None:
            try:
                response = client.put(
                    "/api/candidates/slow",
                    json={"version": "slow-candidate", "records": SEED_RECORDS},
                )
                worker_box["status"] = response.status_code
            except Exception as exc:  # pragma: no cover - surfaced below
                worker_box["error"] = exc

        worker = threading.Thread(target=submit_candidate, daemon=True)
        worker.start()
        assert started.wait(timeout=5.0)
        # The build must have run without holding the state lock.
        assert worker_box["lock_held_during_index_build"] is False

        # Candidate index is mid-build: the announcement path uses the active
        # table's existing index and must answer immediately.
        done = threading.Event()
        receipt_box: dict = {}

        def announce_during_indexing() -> None:
            receipt_box["response"] = announce(
                client, "192.0.2.0/24", 65001, collector="concurrent"
            )
            done.set()

        announcer = threading.Thread(target=announce_during_indexing, daemon=True)
        announcer.start()
        assert done.wait(timeout=2.0), "announcement blocked while candidate indexing"
        assert receipt_box["response"]["active_version"] == "2026-11-26-active-1"
        assert receipt_box["response"]["validation"]["state"] == "valid"

        release.set()
        worker.join(timeout=5.0)
        announcer.join(timeout=5.0)
        assert "error" not in worker_box, worker_box.get("error")
        assert worker_box["status"] == 200
    finally:
        store._build_table = original_build

    # The candidate finished indexing and its trial is available.
    detail = client.get("/api/candidates/slow").json()
    assert detail["version"] == "slow-candidate"
    assert detail["latest_trial_id"] is not None
