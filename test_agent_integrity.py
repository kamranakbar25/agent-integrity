
import threading

import pytest

from agent_integrity import (
    AgentIntegrityError,
    AllowlistPolicy,
    ArgumentPolicy,
    Assertion,
    DenylistPolicy,
    EnginePlugin,
    FailureKind,
    IntegrityEngine,
    InvalidArgumentsError,
    PolicyDecision,
    PolicyViolation,
    RunStatus,
    TestCase,
    TestSuite,
    UnknownToolError,
    argument_equals,
    call_sequence,
    exact_call_sequence,
    no_tool_errors,
    output_contains,
    output_equals,
    run_to_dict,
    tool_called,
    tool_executed,
    tool_not_called,
    tool_not_executed,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_engine(**kwargs):
    return IntegrityEngine(**kwargs)


def successful_case(agent=None, assertions=None):
    return TestCase(
        name="basic-test",
        agent=agent or (lambda ctx: {"ok": True}),
        assertions=assertions or [output_equals({"ok": True})],
    )


# ---------------------------------------------------------------------------
# Basic execution
# ---------------------------------------------------------------------------

def test_engine_runs_agent():
    run = make_engine().run(successful_case())
    assert run.status == RunStatus.PASSED
    assert run.output == {"ok": True}


def test_run_has_unique_id():
    engine = make_engine()
    first = engine.run(successful_case())
    second = engine.run(successful_case())
    assert first.id != second.id


def test_run_is_saved_in_history():
    engine = make_engine()
    run = engine.run(successful_case())
    assert engine.store.get(run.id) is run


def test_run_has_timestamps():
    run = make_engine().run(successful_case())
    assert run.started_at
    assert run.finished_at


def test_agent_error_is_classified():
    def agent(ctx):
        raise ValueError("agent crashed")

    run = make_engine().run(TestCase("error", agent))
    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.AGENT_ERROR
    assert "agent crashed" in run.error


def test_invalid_test_case_agent_is_rejected():
    with pytest.raises(TypeError):
        TestCase("invalid", "not callable")


# ---------------------------------------------------------------------------
# Tool execution
# ---------------------------------------------------------------------------

def test_tool_can_be_registered_and_called():
    engine = make_engine()
    engine.register_tool("add", lambda a, b: a + b)

    run = engine.run(TestCase(
        "tool-test",
        lambda ctx: ctx.call_tool("add", {"a": 2, "b": 3}),
        [output_equals(5), tool_called("add"), tool_executed("add")],
    ))

    assert run.status == RunStatus.PASSED
    assert run.output == 5
    assert len(run.tool_calls) == 1
    assert len(run.tool_results) == 1


def test_unknown_tool_is_recorded_and_classified():
    run = make_engine().run(TestCase(
        "unknown-tool",
        lambda ctx: ctx.call_tool("missing", {}),
    ))

    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.UNKNOWN_TOOL
    assert isinstance(run.tool_results[0].failure_kind, FailureKind)
    assert run.tool_results[0].failure_kind == FailureKind.UNKNOWN_TOOL


def test_tool_exception_is_classified_as_tool_error():
    def broken_tool():
        raise RuntimeError("tool crashed")

    engine = make_engine()
    engine.register_tool("broken", broken_tool)

    run = engine.run(TestCase(
        "tool-error",
        lambda ctx: ctx.call_tool("broken", {}),
    ))

    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.TOOL_ERROR
    assert run.tool_results[-1].success is False


def test_tool_arguments_are_recorded():
    engine = make_engine()
    engine.register_tool("lookup", lambda user_id: user_id)

    run = engine.run(TestCase(
        "arguments",
        lambda ctx: ctx.call_tool("lookup", {"user_id": "u-123"}),
    ))

    assert run.tool_calls[0].arguments == {"user_id": "u-123"}


def test_tool_cannot_mutate_recorded_arguments():
    engine = make_engine()

    def mutate(items):
        items.append("changed")
        return len(items)

    engine.register_tool("mutate", mutate)
    original = ["initial"]

    run = engine.run(TestCase(
        "mutation",
        lambda ctx: ctx.call_tool("mutate", {"items": original}),
    ))

    assert run.tool_calls[0].arguments["items"] == ["initial"]
    assert original == ["initial"]


def test_tool_output_is_detached_from_trace():
    engine = make_engine()

    def create_output():
        return {"items": ["original"]}

    engine.register_tool("create", create_output)

    def agent(ctx):
        output = ctx.call_tool("create", {})
        output["items"].append("changed")
        return output

    run = engine.run(TestCase("output-copy", agent))

    assert run.tool_results[0].output == {"items": ["original"]}
    assert run.output == {"items": ["original", "changed"]}


def test_non_json_tool_arguments_are_rejected():
    engine = make_engine()
    engine.register_tool("lookup", lambda value: value)

    run = engine.run(TestCase(
        "bad-args",
        lambda ctx: ctx.call_tool("lookup", {"value": object()}),
    ))

    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.INVALID_ARGUMENTS


def test_non_string_argument_keys_are_rejected():
    engine = make_engine()
    engine.register_tool("lookup", lambda **kwargs: kwargs)

    run = engine.run(TestCase(
        "bad-keys",
        lambda ctx: ctx.call_tool("lookup", {1: "value"}),
    ))

    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.INVALID_ARGUMENTS


def test_non_json_tool_output_is_a_tool_error():
    engine = make_engine()
    engine.register_tool("bad-output", lambda: object())

    run = engine.run(TestCase(
        "bad-output-test",
        lambda ctx: ctx.call_tool("bad-output", {}),
    ))

    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.TOOL_ERROR


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

def test_allowlist_allows_registered_tool():
    engine = make_engine(policies=[AllowlistPolicy(["safe"])])
    engine.register_tool("safe", lambda: "ok")

    run = engine.run(TestCase(
        "allow",
        lambda ctx: ctx.call_tool("safe", {}),
        [output_equals("ok")],
    ))

    assert run.status == RunStatus.PASSED


def test_allowlist_blocks_unlisted_tool():
    engine = make_engine(policies=[AllowlistPolicy(["safe"])])
    engine.register_tool("dangerous", lambda: "executed")

    run = engine.run(TestCase(
        "block",
        lambda ctx: ctx.call_tool("dangerous", {}),
    ))

    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.POLICY_VIOLATION
    assert run.tool_results[-1].success is False


def test_denylist_blocks_tool():
    engine = make_engine(policies=[DenylistPolicy(["delete"])])
    engine.register_tool("delete", lambda: "deleted")

    run = engine.run(TestCase(
        "deny",
        lambda ctx: ctx.call_tool("delete", {}),
    ))

    assert run.failure_kind == FailureKind.POLICY_VIOLATION


def test_argument_policy_blocks_forbidden_value():
    policy = ArgumentPolicy({
        "refund": {"amount": {10000}},
    })
    engine = make_engine(policies=[policy])
    engine.register_tool("refund", lambda amount: "refunded")

    run = engine.run(TestCase(
        "argument-policy",
        lambda ctx: ctx.call_tool("refund", {"amount": 10000}),
    ))

    assert run.failure_kind == FailureKind.POLICY_VIOLATION


def test_policy_failure_fails_closed():
    class BrokenPolicy:
        def evaluate(self, tool_name, arguments):
            raise RuntimeError("policy crashed")

    engine = make_engine(policies=[BrokenPolicy()])
    executed = []
    engine.register_tool("pay", lambda: executed.append(True))

    run = engine.run(TestCase(
        "policy-crash",
        lambda ctx: ctx.call_tool("pay", {}),
    ))

    assert run.status == RunStatus.ERROR
    assert run.failure_kind == FailureKind.POLICY_ERROR
    assert executed == []


def test_invalid_policy_decision_fails_closed():
    class InvalidPolicy:
        def evaluate(self, tool_name, arguments):
            return True

    engine = make_engine(policies=[InvalidPolicy()])
    executed = []
    engine.register_tool("pay", lambda: executed.append(True))

    run = engine.run(TestCase(
        "invalid-decision",
        lambda ctx: ctx.call_tool("pay", {}),
    ))

    assert run.failure_kind == FailureKind.POLICY_ERROR
    assert executed == []


# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------

def test_output_equals_passes():
    run = make_engine().run(TestCase(
        "equals",
        lambda ctx: 10,
        [output_equals(10)],
    ))
    assert run.status == RunStatus.PASSED


def test_output_equals_fails_with_expected_and_actual():
    run = make_engine().run(TestCase(
        "equals-fail",
        lambda ctx: 20,
        [output_equals(10)],
    ))

    result = run.assertion_results[0]
    assert run.status == RunStatus.FAILED
    assert result.expected == 10
    assert result.actual == 20


def test_output_contains():
    run = make_engine().run(TestCase(
        "contains",
        lambda ctx: "agent integrity platform",
        [output_contains("integrity")],
    ))
    assert run.status == RunStatus.PASSED


def test_tool_called_assertion():
    engine = make_engine()
    engine.register_tool("search", lambda: "result")

    run = engine.run(TestCase(
        "called",
        lambda ctx: ctx.call_tool("search", {}),
        [tool_called("search")],
    ))

    assert run.status == RunStatus.PASSED


def test_tool_not_called_assertion():
    run = make_engine().run(TestCase(
        "not-called",
        lambda ctx: "nothing",
        [tool_not_called("delete")],
    ))
    assert run.status == RunStatus.PASSED


def test_tool_executed_assertion():
    engine = make_engine()
    engine.register_tool("search", lambda: "result")

    run = engine.run(TestCase(
        "executed",
        lambda ctx: ctx.call_tool("search", {}),
        [tool_executed("search")],
    ))

    assert run.status == RunStatus.PASSED


def test_tool_not_executed_when_policy_blocks_it():
    engine = make_engine(policies=[DenylistPolicy(["delete"])])
    engine.register_tool("delete", lambda: "deleted")

    run = engine.run(TestCase(
        "not-executed",
        lambda ctx: ctx.call_tool("delete", {}),
        [tool_not_executed("delete")],
    ))

    # The agent error remains an error even though this assertion is true.
    assert run.status == RunStatus.ERROR
    assert run.assertion_results == []


def test_argument_equals_assertion():
    engine = make_engine()
    engine.register_tool("search", lambda query: query)

    run = engine.run(TestCase(
        "argument-assertion",
        lambda ctx: ctx.call_tool("search", {"query": "python"}),
        [argument_equals("search", "query", "python")],
    ))

    assert run.status == RunStatus.PASSED


def test_call_sequence_assertion():
    engine = make_engine()
    engine.register_tool("first", lambda: 1)
    engine.register_tool("second", lambda: 2)

    def agent(ctx):
        ctx.call_tool("first", {})
        return ctx.call_tool("second", {})

    run = engine.run(TestCase(
        "sequence",
        agent,
        [call_sequence(["first", "second"])],
    ))

    assert run.status == RunStatus.PASSED


def test_exact_call_sequence_alias():
    engine = make_engine()
    engine.register_tool("one", lambda: 1)

    run = engine.run(TestCase(
        "exact-sequence",
        lambda ctx: ctx.call_tool("one", {}),
        [exact_call_sequence(["one"])],
    ))

    assert run.status == RunStatus.PASSED


def test_no_tool_errors_assertion():
    engine = make_engine()
    engine.register_tool("ok", lambda: "done")

    run = engine.run(TestCase(
        "no-errors",
        lambda ctx: ctx.call_tool("ok", {}),
        [no_tool_errors()],
    ))

    assert run.status == RunStatus.PASSED


def test_assertion_exception_becomes_failed_assertion():
    def broken_check(ctx):
        raise RuntimeError("assertion crashed")

    run = make_engine().run(TestCase(
        "assertion-crash",
        lambda ctx: "output",
        [Assertion("broken", broken_check)],
    ))

    assert run.status == RunStatus.FAILED
    assert "assertion crashed" in run.assertion_results[0].message


# ---------------------------------------------------------------------------
# Evidence integrity
# ---------------------------------------------------------------------------

def test_evidence_is_created():
    run = make_engine().run(successful_case())
    assert len(run.evidence) >= 2
    assert run.evidence_count == len(run.evidence)


def test_evidence_verifies():
    engine = make_engine()
    run = engine.run(successful_case())
    assert engine.verify_evidence(run) is True


def test_evidence_payload_tampering_is_detected():
    engine = make_engine()
    run = engine.run(successful_case())

    original = run.evidence[0]
    tampered = type(original)(
        run_id=original.run_id,
        sequence=original.sequence,
        event_type=original.event_type,
        payload_json='{"tampered":true}',
        previous_hash=original.previous_hash,
        digest=original.digest,
        timestamp=original.timestamp,
    )

    run.evidence = (tampered,) + run.evidence[1:]
    assert engine.verify_evidence(run) is False


def test_evidence_reordering_is_detected():
    engine = make_engine()
    run = engine.run(successful_case())

    run.evidence = tuple(reversed(run.evidence))
    assert engine.verify_evidence(run) is False


def test_evidence_truncation_is_detected():
    engine = make_engine()
    run = engine.run(successful_case())

    run.evidence = run.evidence[:-1]
    assert engine.verify_evidence(run) is False


def test_evidence_is_immutable():
    run = make_engine().run(successful_case())
    with pytest.raises((AttributeError, TypeError)):
        run.evidence[0].digest = "changed"


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------

def test_plugin_receives_run_events():
    class RecordingPlugin(EnginePlugin):
        def __init__(self):
            self.started = 0
            self.finished = 0

        def on_run_start(self, run):
            self.started += 1

        def on_run_finish(self, run):
            self.finished += 1

    plugin = RecordingPlugin()
    run = make_engine(plugins=[plugin]).run(successful_case())

    assert run.status == RunStatus.PASSED
    assert plugin.started == 1
    assert plugin.finished == 1


def test_plugin_failure_does_not_break_run():
    class BrokenPlugin(EnginePlugin):
        def on_run_start(self, run):
            raise RuntimeError("plugin crashed")

    run = make_engine(plugins=[BrokenPlugin()]).run(successful_case())

    assert run.status == RunStatus.PASSED
    assert "plugin_errors" in run.metadata


def test_tool_plugin_failure_does_not_turn_into_tool_error():
    class BrokenPlugin(EnginePlugin):
        def on_tool_call(self, call):
            raise RuntimeError("observer crashed")

    engine = make_engine(plugins=[BrokenPlugin()])
    engine.register_tool("ok", lambda: "done")

    run = engine.run(TestCase(
        "plugin-tool",
        lambda ctx: ctx.call_tool("ok", {}),
        [output_equals("done")],
    ))

    assert run.status == RunStatus.PASSED
    assert run.tool_results[0].success is True


# ---------------------------------------------------------------------------
# Suites, history and serialization
# ---------------------------------------------------------------------------

def test_test_suite_runs_all_cases():
    suite = TestSuite("suite", [
        successful_case(),
        TestCase("second", lambda ctx: 2, [output_equals(2)]),
    ])

    runs = make_engine().run_suite(suite)
    assert len(runs) == 2
    assert all(run.status == RunStatus.PASSED for run in runs)


def test_test_suite_filters_tags():
    suite = TestSuite("tagged", [
        TestCase("one", lambda ctx: 1, tags=["smoke"]),
        TestCase("two", lambda ctx: 2, tags=["slow"]),
    ])

    runs = make_engine().run_suite(suite, tags=["smoke"])
    assert len(runs) == 1
    assert runs[0].test_name == "one"


def test_run_store_find():
    engine = make_engine()
    engine.run(TestCase("alpha", lambda ctx: 1))
    engine.run(TestCase("beta", lambda ctx: 2))

    assert len(engine.store.find("alpha")) == 1
    assert len(engine.store.list()) == 2


def test_run_serialization():
    run = make_engine().run(successful_case())
    data = run_to_dict(run)

    assert data["id"] == run.id
    assert data["status"] == "passed"
    assert data["evidence_count"] == run.evidence_count


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------

def test_engine_handles_concurrent_runs():
    engine = make_engine()
    results = []
    errors = []

    def worker():
        try:
            results.append(engine.run(successful_case()))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert len(results) == 10
    assert len({run.id for run in results}) == 10
    assert all(run.status == RunStatus.PASSED for run in results)
