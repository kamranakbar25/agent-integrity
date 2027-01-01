import pytest

from stateful_sandbox import (
    ConcurrencyConflictError,
    DuplicateRecordError,
    IdempotencyConflictError,
    RecordNotFoundError,
    ResourceDefinition,
    ResourceNotFoundError,
    SandboxError,
    SandboxValidationError,
    StatefulSandbox,
)


def make_sandbox():
    sandbox = StatefulSandbox([
        ResourceDefinition(
            "accounts",
            required_fields=("id", "owner", "balance"),
            unique_fields=("owner",),
            field_types={"owner": str, "balance": (int, float)},
        ),
        ResourceDefinition(
            "orders",
            required_fields=("id", "status", "total"),
            field_types={"status": str, "total": (int, float)},
        ),
    ])
    sandbox.seed("accounts", [{"id": "a1", "owner": "A", "balance": 100}])
    sandbox.seed("orders", [{"id": "o1", "status": "pending", "total": 25}])
    return sandbox


def test_registers_domain_agnostic_resources():
    sandbox = make_sandbox()
    assert sandbox.resource_names() == ("accounts", "orders")


def test_rejects_duplicate_resource_definition():
    sandbox = StatefulSandbox([ResourceDefinition("things")])
    with pytest.raises(SandboxValidationError):
        sandbox.register_resource(ResourceDefinition("things"))


def test_seed_and_read_return_detached_records():
    sandbox = make_sandbox()
    record = sandbox.get("accounts", "a1")
    record["balance"] = 0
    assert sandbox.get("accounts", "a1")["balance"] == 100


def test_create_action_records_before_after_and_versions():
    sandbox = make_sandbox()
    before_version = sandbox.version
    event = sandbox.apply({
        "action_id": "create-a2", "operation": "create", "resource": "accounts",
        "record_id": "a2", "data": {"owner": "B", "balance": 50},
    })
    assert event.status == "succeeded"
    assert event.before is None
    assert event.after == {"id": "a2", "owner": "B", "balance": 50}
    assert event.version_before == before_version
    assert event.version_after == before_version + 1
    assert sandbox.get("accounts", "a2")["balance"] == 50


def test_update_preserves_primary_key_and_captures_diff():
    sandbox = make_sandbox()
    event = sandbox.apply({
        "operation": "update", "resource": "accounts", "record_id": "a1",
        "data": {"balance": 125},
    })
    assert event.before["balance"] == 100
    assert event.after["balance"] == 125
    assert event.after["id"] == "a1"


def test_update_cannot_change_primary_key():
    sandbox = make_sandbox()
    with pytest.raises(SandboxError):
        sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                       "data": {"id": "a9"}})
    assert sandbox.get("accounts", "a1")["id"] == "a1"


def test_delete_captures_removed_record():
    sandbox = make_sandbox()
    event = sandbox.apply({"operation": "delete", "resource": "orders", "record_id": "o1"})
    assert event.before["status"] == "pending"
    assert event.after is None
    with pytest.raises(RecordNotFoundError):
        sandbox.get("orders", "o1")


def test_upsert_creates_then_updates():
    sandbox = make_sandbox()
    created = sandbox.apply({"operation": "upsert", "resource": "orders", "record_id": "o2",
                             "data": {"status": "pending", "total": 40}})
    updated = sandbox.apply({"operation": "upsert", "resource": "orders", "record_id": "o2",
                             "data": {"id": "o2", "status": "paid", "total": 40}})
    assert created.before is None
    assert updated.before["status"] == "pending"
    assert sandbox.get("orders", "o2")["status"] == "paid"


def test_duplicate_primary_key_is_rejected_without_state_change():
    sandbox = make_sandbox()
    version = sandbox.version
    with pytest.raises(SandboxError):
        sandbox.apply({"operation": "create", "resource": "orders", "record_id": "o1",
                       "data": {"status": "paid", "total": 30}})
    assert sandbox.version == version
    assert sandbox.get("orders", "o1")["status"] == "pending"


def test_unique_fields_are_enforced():
    sandbox = make_sandbox()
    with pytest.raises(SandboxError):
        sandbox.apply({"operation": "create", "resource": "accounts", "record_id": "a2",
                       "data": {"owner": "A", "balance": 5}})
    assert len(sandbox.list_records("accounts")) == 1


def test_required_fields_and_types_are_enforced():
    sandbox = make_sandbox()
    with pytest.raises(SandboxError):
        sandbox.apply({"operation": "create", "resource": "accounts", "record_id": "a2",
                       "data": {"owner": "B"}})
    with pytest.raises(SandboxError):
        sandbox.apply({"operation": "create", "resource": "accounts", "record_id": "a2",
                       "data": {"owner": "B", "balance": "rich"}})


def test_optimistic_concurrency_rejects_stale_version():
    sandbox = make_sandbox()
    stale = sandbox.version - 1
    with pytest.raises(SandboxError):
        sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                       "data": {"balance": 200}, "expected_version": stale})
    assert sandbox.get("accounts", "a1")["balance"] == 100


def test_idempotency_key_returns_original_event_without_duplicate_mutation():
    sandbox = make_sandbox()
    action = {"operation": "update", "resource": "accounts", "record_id": "a1",
              "data": {"balance": 150}, "idempotency_key": "request-1"}
    first = sandbox.apply(action)
    version = sandbox.version
    second = sandbox.apply(action)
    assert second.idempotent_replay is True
    assert second.event_id == first.event_id
    assert sandbox.version == version
    assert sandbox.get("accounts", "a1")["balance"] == 150


def test_idempotency_key_cannot_be_reused_for_different_action():
    sandbox = make_sandbox()
    sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                   "data": {"balance": 150}, "idempotency_key": "same-key"})
    with pytest.raises(IdempotencyConflictError):
        sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                       "data": {"balance": 175}, "idempotency_key": "same-key"})


def test_snapshot_is_detached_and_restore_recovers_state():
    sandbox = make_sandbox()
    snapshot = sandbox.snapshot()
    sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                   "data": {"balance": 999}})
    sandbox.restore(snapshot)
    assert sandbox.get("accounts", "a1")["balance"] == 100
    assert sandbox.version > snapshot.version
    assert sandbox.events()[-1].operation == "restore"


def test_reset_returns_to_seeded_baseline():
    sandbox = make_sandbox()
    sandbox.apply({"operation": "delete", "resource": "orders", "record_id": "o1"})
    sandbox.reset()
    assert sandbox.get("orders", "o1")["status"] == "pending"


def test_transaction_rolls_back_state_when_exception_escapes():
    sandbox = make_sandbox()
    with pytest.raises(RuntimeError):
        with sandbox.transaction():
            sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                           "data": {"balance": 500}})
            raise RuntimeError("abort transaction")
    assert sandbox.get("accounts", "a1")["balance"] == 100
    assert sandbox.events()[-1].operation == "restore"


def test_execute_is_atomic_across_multiple_actions():
    sandbox = make_sandbox()
    actions = [
        {"operation": "update", "resource": "accounts", "record_id": "a1", "data": {"balance": 200}},
        {"operation": "update", "resource": "orders", "record_id": "missing", "data": {"status": "paid"}},
    ]
    with pytest.raises(SandboxError):
        sandbox.execute(actions)
    assert sandbox.get("accounts", "a1")["balance"] == 100


def test_replay_resets_to_baseline_before_applying_actions():
    sandbox = make_sandbox()
    sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                   "data": {"balance": 999}})
    sandbox.replay([{"operation": "update", "resource": "accounts", "record_id": "a1",
                     "data": {"balance": 250}}])
    assert sandbox.get("accounts", "a1")["balance"] == 250


def test_state_assertions_support_common_operators():
    sandbox = make_sandbox()
    report = sandbox.verify([
        {"path": "accounts.a1.balance", "operator": "eq", "expected": 100},
        {"path": "orders.o1.status", "operator": "eq", "expected": "pending"},
        {"path": "orders.o1.total", "operator": "gte", "expected": 20},
        {"path": "orders.o2", "operator": "not_exists"},
        {"path": "accounts.a1.owner", "operator": "contains", "expected": "A"},
    ])
    assert report.passed
    assert report.total == 5


def test_assertion_report_exposes_failures():
    sandbox = make_sandbox()
    report = sandbox.verify([{"path": "accounts.a1.balance", "operator": "eq", "expected": 0}])
    assert not report.passed
    assert len(report.failures) == 1


def test_unknown_resource_is_rejected():
    sandbox = make_sandbox()
    with pytest.raises(ResourceNotFoundError):
        sandbox.get("widgets", "w1")


def test_event_filter_and_evidence_export():
    sandbox = make_sandbox()
    start = sandbox.version
    sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                   "data": {"balance": 101}})
    assert len(sandbox.events(since_version=start)) == 1
    evidence = sandbox.export_evidence()
    assert evidence["state_fingerprint"]
    assert evidence["events"]


def test_failed_action_is_recorded_as_evidence_without_advancing_state():
    sandbox = make_sandbox()
    version = sandbox.version
    with pytest.raises(DuplicateRecordError):
        sandbox.apply({"operation": "create", "resource": "orders", "record_id": "o1",
                       "data": {"id": "o1", "status": "paid", "total": 30}})
    event = sandbox.events()[-1]
    assert event.status == "failed"
    assert event.version_before == version
    assert event.version_after == version
    assert "DuplicateRecordError" in event.error


def test_snapshot_tampering_is_detected():
    sandbox = make_sandbox()
    snapshot = sandbox.snapshot()
    snapshot.state["accounts"]["a1"]["balance"] = 999
    with pytest.raises(SandboxValidationError):
        sandbox.restore(snapshot)


def test_seed_duplicate_unique_values_roll_back_seed_operation():
    sandbox = StatefulSandbox([ResourceDefinition("users", unique_fields=("email",))])
    with pytest.raises(DuplicateRecordError):
        sandbox.seed("users", [
            {"id": "u1", "email": "same@example.com"},
            {"id": "u2", "email": "same@example.com"},
        ])
    assert sandbox.list_records("users") == []


def test_create_accepts_record_id_as_separate_action_field():
    sandbox = make_sandbox()
    sandbox.apply({"operation": "create", "resource": "orders", "record_id": "o2",
                   "data": {"status": "created", "total": 10}})
    assert sandbox.get("orders", "o2")["id"] == "o2"


def test_assertion_with_wrong_type_fails_cleanly():
    sandbox = make_sandbox()
    report = sandbox.verify([{"path": "accounts.a1.balance", "operator": "gt", "expected": "high"}])
    assert not report.passed
    assert "evaluation error" in report.failures[0].message.lower()


def test_replay_reexecutes_actions_even_when_they_use_idempotency_keys():
    sandbox = make_sandbox()
    action = {"operation": "update", "resource": "accounts", "record_id": "a1",
              "data": {"balance": 200}, "idempotency_key": "replay-key"}
    sandbox.replay([action])
    sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                   "data": {"balance": 999}})
    sandbox.replay([action])
    assert sandbox.get("accounts", "a1")["balance"] == 200


def test_transaction_rollback_preserves_idempotency_keys_created_before_transaction():
    sandbox = make_sandbox()
    original = {"operation": "update", "resource": "accounts", "record_id": "a1",
                "data": {"balance": 150}, "idempotency_key": "before-transaction"}
    sandbox.apply(original)
    with pytest.raises(RuntimeError):
        with sandbox.transaction():
            sandbox.apply({"operation": "update", "resource": "accounts", "record_id": "a1",
                           "data": {"balance": 175}, "idempotency_key": "inside-transaction"})
            raise RuntimeError("rollback")
    replayed = sandbox.apply(original)
    assert replayed.idempotent_replay
    assert sandbox.get("accounts", "a1")["balance"] == 150
