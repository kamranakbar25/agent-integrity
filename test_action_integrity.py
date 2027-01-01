import pytest
from action_integrity import (
    ActionIntegrityGuard, ActionRequest, ApprovalManager, ApprovalRequired,
    ApprovalError, PolicyAuditLog, PolicyDenied, PolicyEngine,
    PolicyEvaluationError, PolicyRule, Principal,
)


def req(tool="transfer", args=None, principal=None, resource="account:1"):
    return ActionRequest(tool, args or {"amount": 10}, principal or Principal("alice", ("operator",)), resource)


def test_default_deny_blocks_before_handler_side_effect():
    called = []
    guard = ActionIntegrityGuard(PolicyEngine())
    with pytest.raises(PolicyDenied):
        guard.execute(req(), lambda **kw: called.append(kw))
    assert called == []
    assert guard.audit_log.verify()


def test_explicit_allow_executes_handler():
    engine = PolicyEngine([PolicyRule("allow-transfer", "allow", tool_patterns=("transfer",))])
    guard = ActionIntegrityGuard(engine)
    assert guard.execute(req(), lambda amount: amount * 2) == 20


def test_deny_precedes_allow_regardless_of_priority():
    engine = PolicyEngine([
        PolicyRule("allow", "allow", tool_patterns=("*",), priority=999),
        PolicyRule("deny", "deny", tool_patterns=("transfer",), priority=1),
    ])
    assert engine.evaluate(req()).effect == "deny"


def test_tool_and_resource_patterns_are_enforced():
    engine = PolicyEngine([PolicyRule("scoped", "allow", tool_patterns=("read_*",), resource_patterns=("customer:*",))])
    assert not engine.evaluate(req("write_customer", resource="customer:1")).allowed
    assert not engine.evaluate(req("read_customer", resource="account:1")).allowed
    assert engine.evaluate(req("read_customer", resource="customer:1")).allowed


def test_principal_role_and_id_constraints():
    engine = PolicyEngine([PolicyRule("operator-only", "allow", principal_ids=("alice",), required_roles=("operator",))])
    assert engine.evaluate(req()).allowed
    assert not engine.evaluate(req(principal=Principal("bob", ("viewer",)))).allowed


def test_condition_matches_argument_threshold():
    engine = PolicyEngine([PolicyRule("small-only", "allow", conditions=({"path": "arguments.amount", "operator": "lte", "value": 50},))])
    assert engine.evaluate(req(args={"amount": 20})).allowed
    assert not engine.evaluate(req(args={"amount": 100})).allowed


def test_explicit_approval_rule_requires_token():
    engine = PolicyEngine([PolicyRule("approval", "require_approval", tool_patterns=("transfer",))])
    guard = ActionIntegrityGuard(engine)
    with pytest.raises(ApprovalRequired):
        guard.execute(req(), lambda **kw: True)


def test_approval_token_is_bound_to_exact_request_and_single_use():
    engine = PolicyEngine([PolicyRule("approval", "require_approval")])
    approvals = ApprovalManager()
    guard = ActionIntegrityGuard(engine, approvals=approvals)
    request = req()
    token = approvals.issue(request, approved_by="manager")
    assert guard.execute(request, lambda amount: amount, approval_token=token) == 10
    with pytest.raises(ApprovalError):
        guard.execute(request, lambda amount: amount, approval_token=token)


def test_approval_token_cannot_authorize_modified_action():
    approvals = ApprovalManager()
    token = approvals.issue(req(args={"amount": 10}), approved_by="manager")
    with pytest.raises(ApprovalError):
        approvals.consume(token, req(args={"amount": 11}))


def test_risk_threshold_requires_approval_even_with_allow_rule():
    engine = PolicyEngine([PolicyRule("allow", "allow", risk=85)], approval_threshold=70)
    assert engine.evaluate(req()).approval_required


def test_risk_score_is_max_of_matching_rules():
    engine = PolicyEngine([PolicyRule("a", "allow", risk=20), PolicyRule("b", "allow", risk=60)])
    assert engine.evaluate(req()).risk_score == 60


def test_policy_audit_log_is_hash_chained():
    guard = ActionIntegrityGuard(PolicyEngine([PolicyRule("allow", "allow")]))
    guard.execute(req(), lambda **kw: "ok")
    assert len(guard.audit_log.events()) >= 3
    assert guard.audit_log.verify()


def test_policy_audit_log_detects_tampering():
    log = PolicyAuditLog()
    request = req()
    log.append(request, "test", {"value": 1})
    assert log.verify()
    object.__setattr__(log._events[0], "event_type", "tampered")
    assert not log.verify()


def test_handler_failure_is_audited_and_original_error_propagates():
    guard = ActionIntegrityGuard(PolicyEngine([PolicyRule("allow", "allow")]))
    def fail(**kwargs):
        raise RuntimeError("boom")
    with pytest.raises(RuntimeError, match="boom"):
        guard.execute(req(), fail)
    assert guard.audit_log.events()[-1].event_type == "action_failed"
    assert guard.audit_log.verify()


def test_invalid_condition_fails_closed_before_handler():
    engine = PolicyEngine([PolicyRule("bad", "allow", conditions=({"path": "arguments.amount", "operator": "wat"},))])
    guard = ActionIntegrityGuard(engine)
    called = []
    with pytest.raises(PolicyEvaluationError):
        guard.execute(req(), lambda **kw: called.append(kw))
    assert not called
    assert guard.audit_log.events()[0].event_type == "policy_error"


def test_default_allow_is_explicit_opt_in():
    assert PolicyEngine(default_effect="allow").evaluate(req()).allowed
    assert not PolicyEngine().evaluate(req()).allowed


def test_duplicate_rule_ids_rejected():
    engine = PolicyEngine([PolicyRule("same", "allow")])
    with pytest.raises(Exception):
        engine.add_rule(PolicyRule("same", "deny"))


def test_disabled_rule_does_not_match():
    engine = PolicyEngine([PolicyRule("disabled", "allow", enabled=False)])
    assert not engine.evaluate(req()).allowed


def test_missing_path_condition_ne_is_supported():
    engine = PolicyEngine([PolicyRule("no-secret", "allow", conditions=({"path": "arguments.secret", "operator": "ne", "value": True},))])
    assert engine.evaluate(req()).allowed


def test_audit_records_blocked_action_without_calling_handler():
    guard = ActionIntegrityGuard(PolicyEngine())
    with pytest.raises(PolicyDenied):
        guard.execute(req(), lambda **kw: pytest.fail("must not execute"))
    assert [e.event_type for e in guard.audit_log.events()] == ["policy_evaluated", "action_blocked"]


def test_action_fingerprint_changes_when_arguments_change():
    assert req(args={"amount": 1}).fingerprint != req(args={"amount": 2}).fingerprint


def test_action_fingerprint_binds_principal_and_resource():
    base = req()
    assert base.fingerprint != req(principal=Principal("bob")).fingerprint
    assert base.fingerprint != req(resource="account:2").fingerprint


def test_approval_token_expiry():
    approvals = ApprovalManager()
    token = approvals.issue(req(), approved_by="manager", ttl_seconds=0.001)
    import time
    time.sleep(0.01)
    with pytest.raises(ApprovalError, match="expired"):
        approvals.consume(token, req())


def test_approval_token_unknown_rejected():
    with pytest.raises(ApprovalError):
        ApprovalManager().consume("not-a-token", req())


def test_resource_wildcard_does_not_match_missing_resource_by_default():
    engine = PolicyEngine([PolicyRule("allow", "allow", resource_patterns=("account:*",))])
    assert not engine.evaluate(req(resource=None)).allowed


def test_condition_contains_and_membership_operators():
    engine = PolicyEngine([PolicyRule("allow", "allow", conditions=(
        {"path": "arguments.tags", "operator": "contains", "value": "safe"},
        {"path": "principal.roles", "operator": "contains", "value": "operator"},
    ))])
    assert engine.evaluate(req(args={"tags": ["safe"]})).allowed


def test_audit_export_is_json_serializable():
    guard = ActionIntegrityGuard(PolicyEngine())
    with pytest.raises(PolicyDenied):
        guard.execute(req(), lambda **kw: None)
    import json
    assert json.loads(json.dumps(guard.audit_log.export()))["valid"]


def test_approval_consumption_is_atomic_under_concurrency():
    import concurrent.futures
    approvals = ApprovalManager()
    request = req()
    token = approvals.issue(request, approved_by="manager")
    def consume():
        try:
            approvals.consume(token, request)
            return "ok"
        except ApprovalError:
            return "rejected"
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda _: consume(), range(8)))
    assert outcomes.count("ok") == 1
    assert outcomes.count("rejected") == 7


def test_explicit_deny_cannot_be_overridden_by_high_risk_approval():
    engine = PolicyEngine([
        PolicyRule("deny", "deny", risk=95),
        PolicyRule("allow", "allow", risk=95),
    ], approval_threshold=70)
    decision = engine.evaluate(req())
    assert decision.effect == "deny"
    assert not decision.approval_required


def test_empty_handler_kwargs_are_respected():
    guard = ActionIntegrityGuard(PolicyEngine([PolicyRule("allow", "allow")]))
    assert guard.execute(req(), lambda: "empty", handler_kwargs={}) == "empty"


def test_non_json_handler_result_does_not_turn_success_into_failure():
    guard = ActionIntegrityGuard(PolicyEngine([PolicyRule("allow", "allow")]))
    result = guard.execute(req(), lambda **kw: object())
    assert result is not None
    assert guard.audit_log.events()[-1].event_type == "action_succeeded"
    assert guard.audit_log.verify()


def test_fail_closed_flag_does_not_silently_authorize_policy_errors():
    engine = PolicyEngine([PolicyRule("bad", "allow", conditions=({"path": "arguments.amount", "operator": "invalid"},))])
    guard = ActionIntegrityGuard(engine, fail_closed=True)
    with pytest.raises(PolicyEvaluationError):
        guard.execute(req(), lambda **kw: "unsafe")
