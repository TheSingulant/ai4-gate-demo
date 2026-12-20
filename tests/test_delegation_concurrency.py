"""Group V: multi-process races. spawn, a shared barrier, one store, one winner."""

from __future__ import annotations

import multiprocessing
import os
import signal
import sqlite3
import time
from pathlib import Path

import pytest

from tests.delegation_fixtures import (
    NOW,
    build_world,
    credential_bytes,
    credential_document,
    fresh_proof,
    snapshot_bytes,
    snapshot_document,
)

TRIALS = 50
WORKERS = 8


def _open_and_check(path, registry_raw, forbidden, ctx_kwargs, credential, proof, request_id, now, tool, args):
    from gate_verify.delegation_common import DelegationContext
    from gate_verify.delegation_gate import DelegationGate
    gate = DelegationGate.open(
        path, registry_raw=registry_raw, ctx=DelegationContext(**ctx_kwargs), forbidden_keys=frozenset(forbidden),
    )
    try:
        decision = gate.check(
            credential, proof, tool=tool, args=args, request_id=request_id, now=now,
        )
        internal = None
        if not decision.permitted:
            row = gate.state.read_evidence(decision.evidence_id)
            internal = None if row is None else row.get("internal_code")
        return decision.permitted, decision.external_code, internal
    finally:
        gate.state.close()


def _open_and_ingest(path, registry_raw, forbidden, ctx_kwargs, snapshot, now):
    from gate_verify.delegation_common import DelegationContext
    from gate_verify.delegation_gate import DelegationGate
    gate = DelegationGate.open(
        path, registry_raw=registry_raw, ctx=DelegationContext(**ctx_kwargs), forbidden_keys=frozenset(forbidden),
    )
    try:
        result = gate.ingest_revocation(snapshot, now)
        return result.ok, result.code
    finally:
        gate.state.close()


def _worker(in_q, out_q, barrier):
    while True:
        job = in_q.get()
        if job is None:
            break
        barrier.wait(60)
        kind = job["kind"]
        try:
            if kind == "check":
                outcome = _open_and_check(
                    job["path"], job["registry_raw"], job["forbidden"], job["ctx"],
                    job["credential"], job["proof"], job["request_id"], job["now"],
                    job["tool"], job["args"],
                )
            else:
                outcome = _open_and_ingest(
                    job["path"], job["registry_raw"], job["forbidden"], job["ctx"],
                    job["snapshot"], job["now"],
                )
        except Exception as exc:
            outcome = ("error", type(exc).__name__, str(exc))
        out_q.put(outcome)


def _ctx_payload(world):
    ctx = world.ctx
    return {
        "tenant": ctx.tenant,
        "principal": ctx.principal,
        "audience": ctx.audience,
        "skew_seconds": ctx.skew_seconds,
        "forbidden_keys": frozenset(ctx.forbidden_keys),
        "min_revocation_sequence": ctx.min_revocation_sequence,
        "min_principal_epoch": ctx.min_principal_epoch,
        "min_registry_version": ctx.min_registry_version,
        "max_credential_ids": ctx.max_credential_ids,
    }, list(ctx.forbidden_keys)


@pytest.fixture(scope="module")
def pool():
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(WORKERS)
    in_q = ctx.Queue()
    out_q = ctx.Queue()
    processes = [
        ctx.Process(target=_worker, args=(in_q, out_q, barrier), daemon=True)
        for _ in range(WORKERS)
    ]
    for process in processes:
        process.start()
    yield in_q, out_q
    for _ in processes:
        in_q.put(None)
    for process in processes:
        process.join(timeout=30)


def _jobs(world, **extra):
    ctx_kwargs, forbidden = _ctx_payload(world)
    base = {
        "path": str(world.path),
        "registry_raw": world.registry_raw,
        "forbidden": forbidden,
        "ctx": ctx_kwargs,
    }
    base.update(extra)
    return base


def _collect(in_q, out_q, jobs):
    for job in jobs:
        in_q.put(job)
    return [out_q.get(timeout=60) for _ in jobs]


def test_v01_one_winner_for_one_proof(tmp_path, pool):
    world = build_world(tmp_path)
    world.state.close()
    in_q, out_q = pool
    proof = fresh_proof(world.credential, nonce="61" * 16, request_id="request-v01-00000001", now=NOW)
    raw = credential_bytes(world.credential)
    for trial in range(TRIALS):
        conn = sqlite3.connect(world.path)
        conn.execute("DELETE FROM replay_nonces")
        conn.commit()
        conn.close()
        job = _jobs(
            world, kind="check", credential=raw, proof=proof, request_id="request-v01-00000001",
            now=NOW, tool="read_file", args={"path": "README.md"},
        )
        results = _collect(in_q, out_q, [job] * WORKERS)
        permitted = [item for item in results if item[0] is True]
        replayed = [item for item in results if item[2] == "DLG_REPLAYED"]
        assert len(permitted) == 1, (trial, results)
        assert len(replayed) == WORKERS - 1, (trial, results)
    conn = sqlite3.connect(world.path)
    assert conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0] == 1
    conn.close()


def test_v02_one_credential_id(tmp_path, pool):
    world = build_world(tmp_path)
    world.state.close()
    in_q, out_q = pool
    for trial in range(TRIALS):
        credential_id = f"{trial:032x}"
        documents = []
        for index in range(WORKERS):
            path = f"file{index}.md" if index else "README.md"
            # PATH grammar: file0.md is fine. Keep them distinct and valid.
            path = f"notes{index}.md"
            document = credential_document(
                credential_id=credential_id,
                scopes=[{"tool": "read_file", "args": {"path": {"eq": path}}}],
            )
            documents.append((document, path))
        jobs = []
        for index, (document, path) in enumerate(documents):
            jobs.append(_jobs(
                world, kind="check", credential=credential_bytes(document),
                proof=fresh_proof(
                    document, nonce=f"{trial:02x}{index:02x}" + "ab" * 14,
                    request_id=f"request-v02-{trial:04d}{index}", now=NOW, args={"path": path},
                ),
                request_id=f"request-v02-{trial:04d}{index}", now=NOW, tool="read_file", args={"path": path},
            ))
        results = _collect(in_q, out_q, jobs)
        winners = [item for item in results if item[0] is True]
        conflicts = [item for item in results if item[2] == "DLG_CREDENTIAL_ID_CONFLICT"]
        assert len(winners) == 1 and len(conflicts) == WORKERS - 1, (trial, results)
    conn = sqlite3.connect(world.path)
    assert conn.execute(
        "SELECT COUNT(*) FROM credential_ids WHERE credential_id = ?",
        (f"{TRIALS - 1:032x}",),
    ).fetchone()[0] == 1
    conn.close()


def test_v03_same_credential_distinct_proofs(tmp_path, pool):
    world = build_world(tmp_path)
    world.state.close()
    in_q, out_q = pool
    raw = credential_bytes(world.credential)
    for trial in range(TRIALS):
        jobs = []
        for index in range(WORKERS):
            nonce = f"{trial:02x}{index:02x}" + "cd" * 14
            jobs.append(_jobs(
                world, kind="check", credential=raw,
                proof=fresh_proof(
                    world.credential, nonce=nonce, request_id=f"request-v03-{trial:04d}{index}", now=NOW,
                ),
                request_id=f"request-v03-{trial:04d}{index}", now=NOW, tool="read_file", args={"path": "README.md"},
            ))
        results = _collect(in_q, out_q, jobs)
        assert all(item[0] is True for item in results), (trial, results)
    conn = sqlite3.connect(world.path)
    assert conn.execute(
        "SELECT COUNT(*) FROM credential_ids WHERE credential_id = ?",
        (world.credential["credential_id"],),
    ).fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0] == TRIALS * WORKERS
    conn.close()


def test_v04_conflicting_snapshots(tmp_path, pool):
    in_q, out_q = pool
    for trial in range(TRIALS):
        trial_dir = tmp_path / f"trial-{trial}"
        trial_dir.mkdir()
        world = build_world(trial_dir)
        world.state.close()
        jobs = []
        for index in range(WORKERS):
            snap = snapshot_document(sequence=6, revoked=[f"{index:032x}"])
            jobs.append(_jobs(world, kind="ingest", snapshot=snapshot_bytes(snap), now=NOW))
        results = _collect(in_q, out_q, jobs)
        ingested = [item for item in results if item[0] is True]
        equiv = [item for item in results if len(item) == 2 and item[1] == "DLG_REVOCATION_EQUIVOCATION"]
        latched = [item for item in results if len(item) == 2 and item[1] == "DLG_STATE_LATCHED"]
        # With more than two racers, the first conflict latches the store and
        # later racers fail closed at I2. Exactly one snapshot is ingested.
        assert len(ingested) == 1, (trial, results)
        assert len(equiv) >= 1, (trial, results)
        assert len(ingested) + len(equiv) + len(latched) == WORKERS, (trial, results)
        conn = sqlite3.connect(world.path)
        latch = conn.execute("SELECT latch FROM meta").fetchone()[0]
        stored = conn.execute("SELECT COUNT(*) FROM revocation_history WHERE sequence = 6").fetchone()[0]
        conn.close()
        assert latch == "revocation_equivocation"
        assert stored == 1
        from gate_verify.delegation_gate import DelegationGate
        reopened = DelegationGate.open(
            world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
        )
        try:
            later = reopened.check(
                b"", b"", tool="read_file", args={"path": "README.md"},
                request_id=f"request-v04-re-{trial:04d}", now=NOW,
            )
            assert later.permitted is False
            assert later.external_code == "DELEGATION_UNAVAILABLE"
        finally:
            reopened.state.close()


def _put_check(path, registry_raw, forbidden, ctx, credential, proof, request_id):
    _open_and_check(
        path, registry_raw, forbidden, ctx, credential, proof, request_id,
        NOW, "read_file", {"path": "README.md"},
    )


def _hold_and_signal(path, started):
    conn = sqlite3.connect(path, isolation_level=None, timeout=5)
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("BEGIN IMMEDIATE")
    started.set()
    time.sleep(30)
    conn.execute("ROLLBACK")
    conn.close()


def _v04_two(path, registry_raw, forbidden, ctx_kwargs, index, barrier, out):
    barrier.wait(30)
    snap = snapshot_document(sequence=6, revoked=[f"{index:032x}"])
    out.put(_open_and_ingest(path, registry_raw, forbidden, ctx_kwargs, snapshot_bytes(snap), NOW))


def test_v04_two_processes_match_the_rev3_row(tmp_path):
    """Rev 3 V04 names two processes: one ingest and one EQUIVOCATION."""
    from gate_verify.delegation_gate import DelegationGate
    ctx = multiprocessing.get_context("spawn")
    for trial in range(200):
        trial_dir = tmp_path / f"two-{trial}"
        trial_dir.mkdir()
        world = build_world(trial_dir)
        world.state.close()
        barrier = ctx.Barrier(2)
        out = ctx.Queue()
        ctx_kwargs, _forbidden = _ctx_payload(world)
        procs = [
            ctx.Process(
                target=_v04_two,
                args=(str(world.path), world.registry_raw, list(world.ctx.forbidden_keys), ctx_kwargs, index, barrier, out),
            )
            for index in range(2)
        ]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(timeout=30)
        results = [out.get(timeout=10) for _ in range(2)]
        assert sorted(item[0] for item in results) == [False, True], (trial, results)
        assert any(item[1] == "DLG_REVOCATION_EQUIVOCATION" for item in results), results
        conn = sqlite3.connect(world.path)
        assert conn.execute("SELECT latch FROM meta").fetchone()[0] == "revocation_equivocation"
        assert conn.execute("SELECT COUNT(*) FROM revocation_history WHERE sequence = 6").fetchone()[0] == 1
        conn.close()
        reopened = DelegationGate.open(
            world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
        )
        try:
            later = reopened.check(
                b"", b"", tool="read_file", args={"path": "README.md"},
                request_id=f"request-v04-two-{trial:04d}", now=NOW,
            )
            assert later.permitted is False
            assert later.external_code == "DELEGATION_UNAVAILABLE"
            assert later.execution_authorized is False
        finally:
            reopened.state.close()


def test_v05_acceptance_does_not_follow_revocation(tmp_path, pool):
    world = build_world(tmp_path)
    world.state.close()
    in_q, out_q = pool
    for trial in range(TRIALS):
        credential_id = f"{trial + 1:032x}"
        document = credential_document(credential_id=credential_id)
        raw = credential_bytes(document)
        jobs = []
        for index in range(WORKERS - 1):
            nonce = f"{(trial + 1):02x}{index:02x}" + "ef" * 14
            jobs.append(_jobs(
                world, kind="check", credential=raw,
                proof=fresh_proof(document, nonce=nonce, request_id=f"request-v05-{trial:04d}{index}", now=NOW),
                request_id=f"request-v05-{trial:04d}{index}", now=NOW, tool="read_file", args={"path": "README.md"},
            ))
        snap = snapshot_document(sequence=6 + trial, revoked=[credential_id])
        jobs.append(_jobs(world, kind="ingest", snapshot=snapshot_bytes(snap), now=NOW))
        results = _collect(in_q, out_q, jobs)
        ingested = [item for item in results if len(item) == 2]
        checks = [item for item in results if len(item) == 3]
        assert len(ingested) == 1 and ingested[0][0] is True, (trial, results)
        assert all(item[0] is True or item[2] == "DLG_REVOKED" for item in checks), (trial, results)
        conn = sqlite3.connect(world.path)
        rows = [__import__("json").loads(row[0]) for row in conn.execute("SELECT record_json FROM delegation_evidence")]
        conn.close()
        revocation = [row for row in rows if row.get("outcome") == "revocation_ingested" and row.get("revocation_sequence") == 6 + trial]
        assert revocation
        limit = revocation[-1]["commit_counter"]
        for row in rows:
            if row.get("outcome") == "accepted" and row.get("credential_id") == credential_id:
                assert row["commit_counter"] < limit
        follow = _open_and_check(
            str(world.path), world.registry_raw, list(world.ctx.forbidden_keys), _ctx_payload(world)[0],
            raw, fresh_proof(document, nonce="aa" * 16, request_id=f"request-v05-after-{trial:04d}", now=NOW),
            f"request-v05-after-{trial:04d}", NOW, "read_file", {"path": "README.md"},
        )
        assert follow[2] == "DLG_REVOKED"


def test_v06_kill_during_transaction(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    ctx = multiprocessing.get_context("spawn")
    for trial in range(TRIALS):
        started = ctx.Event()
        proc = ctx.Process(target=_hold_and_signal, args=(str(world.path), started))
        proc.start()
        assert started.wait(timeout=10)
        os.kill(proc.pid, signal.SIGKILL)
        proc.join(timeout=5)
        nonce = f"{trial:04x}" + "ee" * 14
        request_id = f"request-v06-{trial:06d}"
        outcome = None
        for _ in range(20):
            outcome = _open_and_check(
                str(world.path), world.registry_raw, list(world.ctx.forbidden_keys), _ctx_payload(world)[0],
                credential_bytes(world.credential),
                fresh_proof(world.credential, nonce=nonce, request_id=request_id, now=NOW),
                request_id, NOW, "read_file", {"path": "README.md"},
            )
            if outcome[0] is True or outcome[1] != "DELEGATION_UNAVAILABLE":
                break
            time.sleep(0.05)
        assert outcome is not None and outcome[0] is True, (trial, outcome)
        replay = _open_and_check(
            str(world.path), world.registry_raw, list(world.ctx.forbidden_keys), _ctx_payload(world)[0],
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce=nonce, request_id=request_id, now=NOW),
            request_id, NOW, "read_file", {"path": "README.md"},
        )
        assert replay[2] == "DLG_REPLAYED"


def test_v07_busy_timeout_never_double_accepts(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    ctx = multiprocessing.get_context("spawn")
    for trial in range(TRIALS):
        started = ctx.Event()
        holder = ctx.Process(target=_hold_and_signal, args=(str(world.path), started))
        holder.start()
        assert started.wait(timeout=10)
        jobs = []
        for index in range(WORKERS - 1):
            nonce = f"{trial:02x}{index:02x}" + "ba" * 14
            request_id = f"request-v07-{trial:04d}{index}"
            proc = ctx.Process(
                target=_put_check,
                args=(
                    str(world.path), world.registry_raw, list(world.ctx.forbidden_keys), _ctx_payload(world)[0],
                    credential_bytes(world.credential),
                    fresh_proof(world.credential, nonce=nonce, request_id=request_id, now=NOW),
                    request_id,
                ),
            )
            jobs.append(proc)
        for proc in jobs:
            proc.start()
        for proc in jobs:
            proc.join(timeout=30)
        os.kill(holder.pid, signal.SIGKILL)
        holder.join(timeout=5)
        # The losers time out. None of them may leave a duplicate nonce, and none
        # may be permitted while the lock was held for longer than busy_timeout.
        conn = sqlite3.connect(world.path)
        count = conn.execute(
            "SELECT COUNT(*) FROM replay_nonces WHERE nonce LIKE ?",
            (f"{trial:02x}%",),
        ).fetchone()[0]
        conn.close()
        assert count == 0, trial


def test_v08_symlink_and_direct_path(tmp_path, pool):
    world = build_world(tmp_path)
    link = tmp_path / "link.sqlite3"
    link.symlink_to(world.path)
    world.state.close()
    in_q, out_q = pool
    raw = credential_bytes(world.credential)
    proof = fresh_proof(world.credential, nonce="71" * 16, request_id="request-v08-00000001", now=NOW)
    for trial in range(TRIALS):
        conn = sqlite3.connect(world.path)
        conn.execute("DELETE FROM replay_nonces")
        conn.commit()
        conn.close()
        jobs = []
        for index in range(WORKERS):
            job = _jobs(
                world, kind="check", credential=raw, proof=proof, request_id="request-v08-00000001",
                now=NOW, tool="read_file", args={"path": "README.md"},
            )
            if index % 2:
                job["path"] = str(link)
            jobs.append(job)
        results = _collect(in_q, out_q, jobs)
        assert sum(1 for item in results if item[0] is True) == 1, (trial, results)
        assert sum(1 for item in results if item[2] == "DLG_REPLAYED") == WORKERS - 1, (trial, results)
