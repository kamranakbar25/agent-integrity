
import threading
import time

import pytest
from agent_integrity import RunStatus

from agent_integrity import (
    AgentIntegrityError,
    AssertionDefinition,
    AssertionEngine,
    ChaosEngine,
    ChaosFaultRule,
    ConfigurationError,
    ConcurrentExecutionRunner,
    ConcurrentStressRunner,
    ExecutionContext,
    ExecutionError,
    ExecutionTimeoutExecutor,
    IdempotencyConflict,
    IdempotencyStore,
    IdempotencyUncertain,
    InvalidArgumentsError,
    PolicyEngine,
    PolicyMiddleware,
    PolicyRule,
    RecoveryCheck,
    RecoveryVerifier,
    ResilientToolExecutor,
    ResourceLockManager,
    ResourceLockingExecutor,
    RetryExecutor,
    RetryPolicy,
    SerializationError,
    ToolCallRequest,
    ToolConcurrencyLimiter,
    ToolInterceptor,
    ToolRegistry,
    ToolSchemaValidator,
    UnknownToolError,
    ValidationError,
    canonical_json,
    json_fingerprint,
    normalize_json,
    sha256,
    validate_tool_arguments,
)


# ============================================================
# Shared test helpers
# ============================================================

def make_registry():
    registry = ToolRegistry()
    registry.register(
        name="add",
        description="Add two numbers",
        handler=lambda a, b: {"result": a + b},
        input_schema={
            "type": "object",
            "properties": {
                "a": {"type": "number"},
                "b": {"type": "number"},
            },
            "required": ["a", "b"],
            "additionalProperties": False,
        },
    )
    return registry


def make_request(tool_name="add", arguments=None, **kwargs):
    return ToolCallRequest(
        tool_name=tool_name,
        arguments=(
            {"a": 2, "b": 3}
            if arguments is None
            else arguments
        ),
        **kwargs,
    )


class FakeExecutor:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = 0

    def execute(self, request, *args, **kwargs):
        self.calls += 1
        if self.error:
            raise self.error
        return self.result


# ============================================================
# 1. Serialization and utility tests
# ============================================================

def test_normalize_json_detaches_nested_data():
    original = {"user": {"name": "Kamran"}, "items": [1, 2]}
    normalized = normalize_json(original)

    normalized["user"]["name"] = "Changed"
    normalized["items"].append(3)

    assert original["user"]["name"] == "Kamran"
    assert original["items"] == [1, 2]


def test_normalize_json_rejects_unsupported_object():
    with pytest.raises((SerializationError, TypeError)):
        normalize_json({"bad": object()})


def test_normalize_json_rejects_circular_reference():
    value = {}
    value["self"] = value

    with pytest.raises((SerializationError, ValueError)):
        normalize_json(value)


def test_canonical_json_is_deterministic():
    first = {"b": 2, "a": 1}
    second = {"a": 1, "b": 2}

    assert canonical_json(first) == canonical_json(second)


def test_json_fingerprint_is_deterministic():
    assert json_fingerprint({"a": 1}) == json_fingerprint({"a": 1})
    assert json_fingerprint({"a": 1}) != json_fingerprint({"a": 2})


def test_sha256_accepts_string_and_bytes():
    assert sha256("agent-integrity") == sha256(b"agent-integrity")


def test_validate_tool_arguments_requires_dictionary():
    with pytest.raises(InvalidArgumentsError):
        validate_tool_arguments(["not", "a", "dict"])


def test_schema_validator_rejects_wrong_type():
    with pytest.raises(ValidationError):
        ToolSchemaValidator.validate(
            {"age": "twenty"},
            {
                "type": "object",
                "properties": {
                    "age": {"type": "integer"},
                },
                "required": ["age"],
            },
        )


# ============================================================
# 2. Execution context and lifecycle
# ============================================================

def test_execution_context_initialization_and_start():
    context = ExecutionContext(test_id="context-test")

    assert context.status.value in ("created", "pending")

    context.initialize()
    context.start()

    assert context.status.value == "running"


def test_execution_context_state_operations():
    context = ExecutionContext(test_id="state-test")

    context.set_state("counter", 10)
    assert context.get_state("counter") == 10

    context.update_state({"name": "Agent", "active": True})

    assert context.get_state("name") == "Agent"
    assert context.get_state("active") is True


def test_execution_context_finish():
    context = ExecutionContext(test_id="finish-test")

    context.initialize()
    context.start()
    context.begin_verification()
    context.finish(status=RunStatus.PASSED)

    assert context.status == RunStatus.PASSED
    assert context.lifecycle.terminal is True
    assert context.finished_monotonic is not None


def test_execution_context_child_relationship():
    parent = ExecutionContext(test_id="parent")
    child = parent.create_child(test_id="child")

    assert child.parent is parent
    assert child in parent.children


# ============================================================
# 3. Tool registry and interceptor
# ============================================================

def test_tool_registry_register_and_lookup():
    registry = make_registry()

    assert registry.exists("add")
    assert registry.count() == 1
    assert registry.get("add").name == "add"


def test_tool_registry_rejects_duplicate_registration():
    registry = make_registry()

    with pytest.raises(ConfigurationError):
        registry.register(
            name="add",
            handler=lambda: None,
            input_schema={"type": "object"},
        )


def test_tool_registry_unregister():
    registry = make_registry()
    registry.unregister("add")

    assert not registry.exists("add")

    with pytest.raises(UnknownToolError):
        registry.get("add")


def test_tool_interceptor_successful_execution():
    interceptor = ToolInterceptor(make_registry())

    result = interceptor.execute(make_request())

    assert result.success is True
    assert result.output == {"result": 5}
    assert result.handler_started is True


def test_tool_interceptor_rejects_unknown_tool():
    interceptor = ToolInterceptor(make_registry())

    result = interceptor.execute(
        make_request("missing", {})
    )

    assert result.success is False
    assert result.handler_started is False


def test_tool_interceptor_rejects_invalid_arguments():
    interceptor = ToolInterceptor(make_registry())

    result = interceptor.execute(
        make_request("add", {"a": "wrong", "b": 3})
    )

    assert result.success is False
    assert result.handler_started is False


def test_tool_interceptor_tracks_handler_failure():
    registry = ToolRegistry()

    def failing_handler():
        raise RuntimeError("handler failed")

    registry.register(
        name="fail",
        handler=failing_handler,
        input_schema={"type": "object"},
    )

    interceptor = ToolInterceptor(registry)
    result = interceptor.execute(
        make_request("fail", {})
    )

    assert result.success is False
    assert result.handler_started is True
    assert result.execution_may_have_committed is True


# ============================================================
# 4. Policy engine
# ============================================================

def test_policy_engine_default_deny():
    engine = PolicyEngine()

    decision = engine.evaluate(
        tool_name="transfer",
        arguments={"amount": 100},
    )

    assert decision.allowed is False
    assert decision.effect == "deny"


def test_policy_engine_explicit_allow():
    engine = PolicyEngine()

    engine.add_rule(
        PolicyRule(
            rule_id="allow-transfer",
            name="Allow transfer",
            effect="allow",
            tool_names=("transfer",),
        )
    )

    decision = engine.evaluate(
        tool_name="transfer",
        arguments={"amount": 100},
    )

    assert decision.allowed is True
    assert decision.effect == "allow"


def test_policy_engine_explicit_deny_takes_precedence():
    engine = PolicyEngine()

    engine.add_rule(
        PolicyRule(
            rule_id="allow-transfer",
            name="Allow transfer",
            effect="allow",
            tool_names=("transfer",),
        )
    )

    engine.add_rule(
        PolicyRule(
            rule_id="deny-transfer",
            name="Deny transfer",
            effect="deny",
            tool_names=("transfer",),
        )
    )

    decision = engine.evaluate(
        tool_name="transfer",
        arguments={"amount": 100},
    )

    assert decision.allowed is False
    assert decision.effect == "deny"


def test_policy_middleware_blocks_disallowed_tool():
    registry = ToolRegistry()
    registry.register(
        name="dangerous",
        handler=lambda: {"executed": True},
        input_schema={"type": "object"},
    )

    engine = PolicyEngine()
    middleware = PolicyMiddleware(engine)

    interceptor = ToolInterceptor(
        registry,
        middleware=[middleware],
    )

    result = interceptor.execute(
        make_request("dangerous", {})
    )

    assert result.success is False
    assert result.handler_started is False


# ============================================================
# 5. Assertion engine
# ============================================================

def test_assertion_engine_passes_matching_assertion():
    engine = AssertionEngine()

    engine.add(
        AssertionDefinition(
            assertion_id="output-check",
            name="Check output",
            source="output",
            path="result",
            operator="eq",
            expected=5,
        )
    )

    report = engine.run({"output": {"result": 5}})

    assert report.success is True


def test_assertion_engine_fails_mismatching_assertion():
    engine = AssertionEngine()

    engine.add(
        AssertionDefinition(
            assertion_id="output-check",
            name="Check output",
            source="output",
            path="result",
            operator="eq",
            expected=10,
        )
    )

    report = engine.run({"output": {"result": 5}})

    assert report.success is False


def test_assertion_engine_checks_missing_path():
    engine = AssertionEngine()

    engine.add(
        AssertionDefinition(
            assertion_id="missing-check",
            name="Check missing field",
            source="output",
            path="missing",
            operator="not_exists",
        )
    )

    report = engine.run({"output": {"result": 5}})

    assert report.success is True


# ============================================================
# 6. Chaos engine
# ============================================================

def test_chaos_engine_registers_fault_rule():
    engine = ChaosEngine(enabled=True)

    rule = ChaosFaultRule(
        rule_id="fault-1",
        name="Test failure",
        fault_type="exception",
        probability=1.0,
    )

    engine.add_rule(rule)

    assert len(engine.rules()) == 1


def test_chaos_engine_can_be_disabled():
    engine = ChaosEngine(enabled=False)

    engine.add_rule(
        ChaosFaultRule(
            rule_id="fault-1",
            name="Test failure",
            fault_type="exception",
            probability=1.0,
        )
    )

    decision = engine.evaluate(
        tool_name="add",
        call_id="call-1",
    )

    assert decision.triggered is False


# ============================================================
# 7. Retry executor
# ============================================================

def test_retry_executor_succeeds_without_retry():
    executor = RetryExecutor(
        RetryPolicy(max_attempts=3)
    )

    result = executor.execute(
        lambda: {"ok": True}
    )

    assert result.success is True
    assert result.attempts == 1


def test_retry_executor_retries_transient_failure():
    calls = {"count": 0}

    def operation():
        calls["count"] += 1

        if calls["count"] < 3:
            raise RuntimeError("temporary failure")

        return "success"

    executor = RetryExecutor(
        RetryPolicy(
            max_attempts=3,
            initial_delay_seconds=0,
            max_delay_seconds=0,
        )
    )

    result = executor.execute(operation)

    assert result.success is True
    assert result.attempts == 3
    assert calls["count"] == 3


def test_retry_policy_rejects_zero_attempts():
    with pytest.raises(ConfigurationError):
        RetryPolicy(max_attempts=0)


# ============================================================
# 8. Idempotency store
# ============================================================

def test_idempotency_store_executes_once_and_replays():
    store = IdempotencyStore()
    calls = {"count": 0}

    def operation():
        calls["count"] += 1
        return {"order": "A-100"}

    first = store.execute_once(
        "key-1",
        {"amount": 100},
        operation,
    )

    second = store.execute_once(
        "key-1",
        {"amount": 100},
        operation,
    )

    assert first.replayed is False
    assert second.replayed is True
    assert second.output == {"order": "A-100"}
    assert calls["count"] == 1


def test_idempotency_store_rejects_key_argument_conflict():
    store = IdempotencyStore()

    store.execute_once(
        "key-1",
        {"amount": 100},
        lambda: {"ok": True},
    )

    with pytest.raises(IdempotencyConflict):
        store.execute_once(
            "key-1",
            {"amount": 200},
            lambda: {"ok": True},
        )


def test_idempotency_store_blocks_uncertain_replay():
    store = IdempotencyStore()

    class UncertainError(RuntimeError):
        execution_may_have_committed = True

    def operation():
        raise UncertainError("commit status unknown")

    with pytest.raises(IdempotencyUncertain):
        store.execute_once(
            "uncertain-key",
            {"action": "transfer"},
            operation,
        )

    with pytest.raises(IdempotencyUncertain):
        store.execute_once(
            "uncertain-key",
            {"action": "transfer"},
            lambda: {"should": "not run"},
        )


# ============================================================
# 9. Recovery verifier
# ============================================================

def test_recovery_verifier_passes_required_check():
    verifier = RecoveryVerifier()

    verifier.add_check(
        RecoveryCheck(
            check_id="database-healthy",
            name="Database healthy",
            predicate=lambda snapshot: (
                snapshot.get("database") == "healthy"
            ),
        )
    )

    report = verifier.run(
        {"database": "healthy"}
    )

    assert report.success is True


def test_recovery_verifier_fails_required_check():
    verifier = RecoveryVerifier()

    verifier.add_check(
        RecoveryCheck(
            check_id="database-healthy",
            name="Database healthy",
            predicate=lambda snapshot: (
                snapshot.get("database") == "healthy"
            ),
        )
    )

    report = verifier.run(
        {"database": "down"}
    )

    assert report.success is False


# ============================================================
# 10. Resilient execution
# ============================================================

def test_resilient_executor_success():
    interceptor = ToolInterceptor(make_registry())
    executor = ResilientToolExecutor(interceptor)

    report = executor.execute(
        make_request()
    )

    assert report.success is True
    assert report.output == {"result": 5}
    assert report.attempts == 1


def test_resilient_executor_idempotency_replay():
    registry = ToolRegistry()
    calls = {"count": 0}

    def handler():
        calls["count"] += 1
        return {"value": calls["count"]}

    registry.register(
        name="count",
        handler=handler,
        input_schema={"type": "object"},
    )

    executor = ResilientToolExecutor(
        ToolInterceptor(registry)
    )

    first = executor.execute(
        make_request("count", {}),
        idempotency_key="stable-key",
    )

    second = executor.execute(
        make_request("count", {}),
        idempotency_key="stable-key",
    )

    assert first.success is True
    assert second.success is True
    assert second.idempotency_replayed is True
    assert calls["count"] == 1


# ============================================================
# 11. Timeout executor
# ============================================================

def test_timeout_executor_returns_normal_result():
    class SuccessfulExecutor:
        def execute(self, request):
            return {"success": True, "output": "done"}

    executor = ExecutionTimeoutExecutor(
        SuccessfulExecutor(),
        timeout_seconds=1,
    )

    result = executor.execute(
        make_request()
    )

    assert result == {"success": True, "output": "done"}


def test_timeout_executor_reports_uncertain_timeout():
    class SlowExecutor:
        def execute(self, request):
            time.sleep(0.2)
            return {"success": True}

    executor = ExecutionTimeoutExecutor(
        SlowExecutor(),
        timeout_seconds=0.02,
    )

    result = executor.execute(
        make_request()
    )

    assert result.timed_out is True
    assert result.uncertain is True
    assert result.execution_may_have_committed is True


def test_timeout_executor_rejects_invalid_timeout():
    class SimpleExecutor:
        def execute(self, request):
            return {"success": True}

    with pytest.raises(ValidationError):
        ExecutionTimeoutExecutor(
            SimpleExecutor(),
            timeout_seconds=0,
        )


# ============================================================
# 12. Concurrent execution
# ============================================================

def test_concurrent_runner_executes_multiple_requests():
    registry = make_registry()
    interceptor = ToolInterceptor(registry)
    resilient = ResilientToolExecutor(interceptor)

    runner = ConcurrentExecutionRunner(
        resilient,
        max_workers=3,
    )

    requests = [
        make_request(arguments={"a": 1, "b": 2}),
        make_request(arguments={"a": 3, "b": 4}),
        make_request(arguments={"a": 5, "b": 6}),
    ]

    report = runner.run(requests)

    assert report.request_count == 3
    assert report.success_count == 3
    assert report.failure_count == 0


def test_concurrent_runner_rejects_empty_requests():
    registry = make_registry()
    resilient = ResilientToolExecutor(
        ToolInterceptor(registry)
    )

    runner = ConcurrentExecutionRunner(resilient)

    with pytest.raises(ValidationError):
        runner.run([])


def test_concurrent_stress_runner_runs_multiple_rounds():
    registry = make_registry()
    resilient = ResilientToolExecutor(
        ToolInterceptor(registry)
    )

    concurrent = ConcurrentExecutionRunner(
        resilient,
        max_workers=2,
    )

    stress = ConcurrentStressRunner(concurrent)

    requests = [
        make_request(arguments={"a": 1, "b": 2}),
        make_request(arguments={"a": 3, "b": 4}),
    ]

    report = stress.run(
        requests,
        rounds=2,
    )

    assert report.rounds == 2
    assert report.total_requests == 4
    assert report.total_successes == 4


# ============================================================
# 13. Resource locking
# ============================================================

def test_resource_lock_manager_executes_operation():
    manager = ResourceLockManager()

    result = manager.run_with_locks(
        resource_keys=[("account_id", "A-1")],
        operation=lambda: "completed",
    )

    assert result == "completed"


def test_resource_lock_manager_releases_locks_after_error():
    manager = ResourceLockManager()

    def failing_operation():
        raise RuntimeError("failure")

    with pytest.raises(RuntimeError):
        manager.run_with_locks(
            [("account_id", "A-1")],
            failing_operation,
        )

    snapshot = manager.snapshot()

    assert snapshot["active_resource_locks"] == 0


def test_resource_locking_executor_supports_custom_resource_fields():
    registry = make_registry()
    interceptor = ToolInterceptor(registry)

    executor = ResourceLockingExecutor(
        interceptor,
        resource_fields=("tenant_ref", "workspace_ref"),
    )

    request = make_request(
        arguments={
            "a": 1,
            "b": 2,
            "tenant_ref": "tenant-1",
            "workspace_ref": "workspace-1",
        }
    )

    keys = executor.get_resource_keys(request)

    assert len(keys) == 2
    assert {key[0] for key in keys} == {
        "tenant_ref",
        "workspace_ref",
    }


# ============================================================
# 14. Tool concurrency limiter
# ============================================================

def test_tool_concurrency_limiter_executes_request():
    registry = make_registry()
    interceptor = ToolInterceptor(registry)

    limiter = ToolConcurrencyLimiter(
        interceptor,
        max_concurrent_by_tool={"add": 2},
    )

    result = limiter.execute(make_request())

    assert result.success is True
    assert result.output == {"result": 5}


def test_tool_concurrency_limiter_rejects_invalid_limit():
    registry = make_registry()
    interceptor = ToolInterceptor(registry)

    with pytest.raises(ValidationError):
        ToolConcurrencyLimiter(
            interceptor,
            max_concurrent_by_tool={"add": 0},
        )


# ============================================================
# Critical integrity regression tests
# ============================================================

def test_idempotency_serialization_failure_is_uncertain():
    store = IdempotencyStore()
    calls = {"count": 0}

    def operation():
        calls["count"] += 1
        return object()

    with pytest.raises(IdempotencyUncertain):
        store.execute_once(
            "serialization-after-side-effect",
            {"action": "charge"},
            operation,
        )

    with pytest.raises(IdempotencyUncertain):
        store.execute_once(
            "serialization-after-side-effect",
            {"action": "charge"},
            operation,
        )

    assert calls["count"] == 1


def test_chaos_max_triggers_is_atomic_under_concurrency():
    engine = ChaosEngine(enabled=True)

    engine.add_rule(
        ChaosFaultRule(
            rule_id="single-trigger",
            name="Only one trigger",
            fault_type="exception",
            probability=1.0,
            max_triggers=1,
        )
    )

    results = []
    result_lock = threading.Lock()

    def evaluate(index):
        result = engine.evaluate(
            tool_name="charge",
            call_id=f"parallel-{index}",
            phase="before",
        )

        with result_lock:
            results.append(result.triggered)

    threads = [
        threading.Thread(target=evaluate, args=(index,))
        for index in range(30)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    assert sum(results) == 1


def test_timeout_executor_preserves_original_exception():
    class UncertainExecutionError(RuntimeError):
        execution_may_have_committed = True
        retryable = False
        failure_phase = "post_execution"

    error = UncertainExecutionError("commit outcome unknown")
    executor = FakeExecutor(error=error)

    timeout_executor = ExecutionTimeoutExecutor(
        executor,
        timeout_seconds=1,
    )

    with pytest.raises(UncertainExecutionError) as captured:
        timeout_executor.execute(make_request())

    assert captured.value.execution_may_have_committed is True
    assert captured.value.retryable is False
    assert captured.value.failure_phase == "post_execution"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_attempts": True},
        {"max_attempts": 1.5},
        {"initial_delay_seconds": float("nan")},
        {"initial_delay_seconds": float("inf")},
        {"backoff_multiplier": float("nan")},
        {"max_delay_seconds": float("inf")},
        {"jitter_ratio": float("nan")},
        {"jitter_ratio": 1.1},
        {"retry_uncertain_operations": 1},
    ],
)
def test_retry_policy_rejects_invalid_configuration(kwargs):
    with pytest.raises(ConfigurationError):
        RetryPolicy(**kwargs)


def test_retry_policy_rejects_non_integer_attempt():
    policy = RetryPolicy()

    with pytest.raises(ValidationError):
        policy.delay_for_attempt(1.5)


def test_deadline_rejects_invalid_timeout():
    from agent_integrity import Deadline

    for value in (
        True,
        float("nan"),
        float("inf"),
        float("-inf"),
    ):
        with pytest.raises((TypeError, ValueError)):
            Deadline(value)


def test_engine_config_rejects_boolean_integer_limit():
    from agent_integrity import EngineConfig

    with pytest.raises(ValueError):
        EngineConfig(max_tool_calls=True)

