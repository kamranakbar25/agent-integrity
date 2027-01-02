from __future__ import annotations
import copy
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence, TypeVar, Generic, Protocol
from concurrent.futures import ThreadPoolExecutor
import inspect
import random
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Callable, Iterable, Mapping
from contextlib import contextmanager
from typing import Any, Iterable, Mapping
# ========================================================================
# CORE AGENT INTEGRITY
# ========================================================================
# ============================================================================
# AGENT INTEGRITY
# AI Agent Reliability & Action Integrity Infrastructure
# ============================================================================
#
# Part 1: Core Foundations
#
# Responsibilities:
#   - Runtime configuration
#   - Error taxonomy
#   - Core enumerations
#   - Strict data normalization
#   - Canonical serialization
#   - Cryptographic hashing
#   - Identifier generation
#   - Time utilities
#   - Thread-safe primitives
#   - Validation helpers
#
# This module intentionally keeps the initial implementation in one file.
# ============================================================================
__version__ = "0.2.0"
__product__ = "Agent Integrity"
__description__ = "AI Agent Reliability and Action Integrity Infrastructure"
# ============================================================================
# 1. CONFIGURATION
# ============================================================================
@dataclass(frozen=True)


class EngineConfig:
    """
    Global configuration for the Agent Integrity runtime.
    Configuration is immutable after initialization so that an execution
    cannot silently change its operational settings midway through a run.
    """
    max_tool_calls: int = 500
    max_evidence_records: int = 10000
    max_execution_depth: int = 50
    max_argument_bytes: int = 1_000_000
    max_output_bytes: int = 5_000_000
    max_string_length: int = 1_000_000
    max_collection_items: int = 100_000
    strict_json: bool = True
    reject_non_finite_numbers: bool = True
    capture_tool_arguments: bool = True
    capture_tool_outputs: bool = True
    capture_timestamps: bool = True
    fail_closed_on_policy_error: bool = True
    isolate_plugin_errors: bool = True
    enable_evidence: bool = True
    enable_execution_history: bool = True

    def __post_init__(self) -> None:
        positive_fields = (
            "max_tool_calls",
            "max_evidence_records",
            "max_execution_depth",
            "max_argument_bytes",
            "max_output_bytes",
            "max_string_length",
            "max_collection_items",
        )
        for name in positive_fields:
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise ValueError(
                    f"{name} must be a positive integer"
                )
        boolean_fields = (
            "strict_json",
            "reject_non_finite_numbers",
            "capture_tool_arguments",
            "capture_tool_outputs",
            "capture_timestamps",
            "fail_closed_on_policy_error",
            "isolate_plugin_errors",
            "enable_evidence",
            "enable_execution_history",
        )
        for name in boolean_fields:
            if not isinstance(getattr(self, name), bool):
                raise ValueError(
                    f"{name} must be a boolean"
                )
DEFAULT_CONFIG = EngineConfig()
# ============================================================================
# 2. EXCEPTION HIERARCHY
# ============================================================================


class AgentIntegrityError(Exception):
    """Base exception for all Agent Integrity errors."""
    code = "AGENT_INTEGRITY_ERROR"

    def __init__(
        self,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.details = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": type(self).__name__,
            "code": self.code,
            "message": self.message,
            "details": normalize_json(self.details),
        }


class ConfigurationError(AgentIntegrityError):
    code = "CONFIGURATION_ERROR"


class ValidationError(AgentIntegrityError):
    code = "VALIDATION_ERROR"


class SerializationError(AgentIntegrityError):
    code = "SERIALIZATION_ERROR"


class ExecutionError(AgentIntegrityError):
    code = "EXECUTION_ERROR"


class ExecutionLimitExceeded(ExecutionError):
    code = "EXECUTION_LIMIT_EXCEEDED"


class ExecutionCancelled(ExecutionError):
    code = "EXECUTION_CANCELLED"


class ResourceLockAcquisitionTimeout(ExecutionError):
    code = "RESOURCE_LOCK_TIMEOUT"

    def __init__(self, resource_key, timeout_seconds):
        self.resource_key = resource_key
        self.timeout_seconds = timeout_seconds
        self.timed_out = True
        self.execution_may_have_committed = False
        self.retryable = True
        self.failure_phase = "pre_execution"
        super().__init__(
            f"Timed out waiting for resource lock: {resource_key}"
        )


class ToolConcurrencyAcquisitionTimeout(ExecutionError):
    code = "TOOL_CONCURRENCY_TIMEOUT"

    def __init__(self, tool_name, timeout_seconds):
        self.tool_name = tool_name
        self.timeout_seconds = timeout_seconds
        self.timed_out = True
        self.execution_may_have_committed = False
        self.retryable = True
        self.failure_phase = "pre_execution"
        super().__init__(
            f"Timed out waiting for concurrency slot: {tool_name}"
        )


class ToolError(ExecutionError):
    code = "TOOL_ERROR"


class UnknownToolError(ToolError):
    code = "UNKNOWN_TOOL"

    def __init__(self, tool_name: str):
        self.tool_name = tool_name
        super().__init__(
            f"Unknown tool: {tool_name}",
            details={"tool_name": tool_name},
        )


class ToolExecutionError(ToolError):
    code = "TOOL_EXECUTION_ERROR"

    def __init__(
        self,
        tool_name: str,
        message: str,
        *,
        call_id: str | None = None,
    ):
        self.tool_name = tool_name
        self.call_id = call_id
        super().__init__(
            message,
            details={
                "tool_name": tool_name,
                "call_id": call_id,
            },
        )


class InvalidArgumentsError(ValidationError):
    code = "INVALID_TOOL_ARGUMENTS"


class PolicyError(AgentIntegrityError):
    code = "POLICY_ERROR"


class PolicyEvaluationError(PolicyError):
    code = "POLICY_EVALUATION_ERROR"


class PolicyViolation(PolicyError):
    code = "POLICY_VIOLATION"

    def __init__(
        self,
        tool_name: str,
        reason: str,
        *,
        policy_name: str | None = None,
    ):
        self.tool_name = tool_name
        self.reason = reason
        self.policy_name = policy_name
        super().__init__(
            f"Policy blocked '{tool_name}': {reason}",
            details={
                "tool_name": tool_name,
                "reason": reason,
                "policy_name": policy_name,
            },
        )


class EvidenceError(AgentIntegrityError):
    code = "EVIDENCE_ERROR"


class EvidenceIntegrityError(EvidenceError):
    code = "EVIDENCE_INTEGRITY_ERROR"


class PluginError(AgentIntegrityError):
    code = "PLUGIN_ERROR"


class AssertionErrorBase(AgentIntegrityError):
    code = "ASSERTION_ERROR"


class TestDefinitionError(ValidationError):
    code = "TEST_DEFINITION_ERROR"


class RunNotFoundError(AgentIntegrityError):
    code = "RUN_NOT_FOUND"


class ReplayError(AgentIntegrityError):
    code = "REPLAY_ERROR"
# ============================================================================
# 3. CORE ENUMERATIONS
# ============================================================================


class RunStatus(str, Enum):
    CREATED = "created"
    INITIALIZING = "initializing"
    RUNNING = "running"
    VERIFYING = "verifying"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class FailureKind(str, Enum):
    NONE = "none"
    AGENT_ERROR = "agent_error"
    TOOL_ERROR = "tool_error"
    UNKNOWN_TOOL = "unknown_tool"
    INVALID_ARGUMENTS = "invalid_arguments"
    POLICY_VIOLATION = "policy_violation"
    POLICY_ERROR = "policy_error"
    ASSERTION_FAILURE = "assertion_failure"
    EXECUTION_TIMEOUT = "execution_timeout"
    EXECUTION_LIMIT = "execution_limit"
    PLUGIN_ERROR = "plugin_error"
    SERIALIZATION_ERROR = "serialization_error"
    EVIDENCE_ERROR = "evidence_error"
    CANCELLED = "cancelled"
    INTERNAL_ERROR = "internal_error"


class EventType(str, Enum):
    RUN_CREATED = "run_created"
    RUN_STARTED = "run_started"
    RUN_INITIALIZED = "run_initialized"
    RUN_FINISHED = "run_finished"
    RUN_FAILED = "run_failed"
    RUN_CANCELLED = "run_cancelled"
    AGENT_STARTED = "agent_started"
    AGENT_FINISHED = "agent_finished"
    AGENT_FAILED = "agent_failed"
    TOOL_REGISTERED = "tool_registered"
    TOOL_ATTEMPTED = "tool_attempted"
    TOOL_VALIDATED = "tool_validated"
    TOOL_EXECUTING = "tool_executing"
    TOOL_SUCCEEDED = "tool_succeeded"
    TOOL_FAILED = "tool_failed"
    POLICY_EVALUATED = "policy_evaluated"
    POLICY_ALLOWED = "policy_allowed"
    POLICY_BLOCKED = "policy_blocked"
    POLICY_ERROR = "policy_error"
    ASSERTION_STARTED = "assertion_started"
    ASSERTION_PASSED = "assertion_passed"
    ASSERTION_FAILED = "assertion_failed"
    EVIDENCE_CREATED = "evidence_created"
    EVIDENCE_VERIFIED = "evidence_verified"
    EVIDENCE_INVALID = "evidence_invalid"
    PLUGIN_STARTED = "plugin_started"
    PLUGIN_FAILED = "plugin_failed"
    CUSTOM = "custom"


class ToolCallStatus(str, Enum):
    CREATED = "created"
    VALIDATING = "validating"
    BLOCKED = "blocked"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


class PolicyEffect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class AssertionStatus(str, Enum):
    PENDING = "pending"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EnvironmentType(str, Enum):
    LOCAL = "local"
    TEST = "test"
    STAGING = "staging"
    PRODUCTION = "production"
    SIMULATED = "simulated"


class PluginPriority(int, Enum):
    LOWEST = 0
    LOW = 25
    NORMAL = 50
    HIGH = 75
    HIGHEST = 100
# ============================================================================
# 4. TIME UTILITIES
# ============================================================================


def utc_now() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_timestamp() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return utc_now().isoformat(timespec="microseconds")


def unix_timestamp() -> float:
    return time.time()


def monotonic_timestamp() -> float:
    """
    Return monotonic time for measuring elapsed durations.
    Unlike wall-clock time, monotonic time does not move backwards.
    """
    return time.monotonic()


def elapsed_time(start: float, end: float | None = None) -> float:
    end = monotonic_timestamp() if end is None else end
    return max(0.0, end - start)
# ============================================================================
# 5. IDENTIFIER UTILITIES
# ============================================================================


def new_id(prefix: str | None = None) -> str:
    """
    Generate a unique identifier.
    Examples:
        new_id()        -> UUID
        new_id("run")   -> run_<uuid>
        new_id("tool")  -> tool_<uuid>
    """
    value = str(uuid.uuid4())
    if prefix is None:
        return value
    validate_identifier(prefix, "prefix")
    return f"{prefix}_{value}"


def short_id(length: int = 12) -> str:
    if not isinstance(length, int) or not 4 <= length <= 64:
        raise ValueError("length must be between 4 and 64")
    return secrets.token_hex(32)[:length]


def validate_identifier(
    value: str,
    field_name: str = "identifier",
) -> str:
    if not isinstance(value, str):
        raise ValidationError(
            f"{field_name} must be a string"
        )
    if not value:
        raise ValidationError(
            f"{field_name} cannot be empty"
        )
    if len(value) > 128:
        raise ValidationError(
            f"{field_name} exceeds 128 characters"
        )
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", value):
        raise ValidationError(
            f"{field_name} contains invalid characters"
        )
    return value
# ============================================================================
# 6. STRICT JSON NORMALIZATION
# ============================================================================


def normalize_json(
    value: Any,
    *,
    config: EngineConfig = DEFAULT_CONFIG,
    _depth: int = 0,
    _visited: set[int] | None = None,
) -> Any:
    """
    Convert supported values into detached JSON-compatible structures.
    Properties:
        - Reject unsupported objects.
        - Reject circular references.
        - Reject non-string dictionary keys.
        - Reject non-finite floats when configured.
        - Enforce nesting and collection limits.
        - Preserve JSON primitive types.
        - Avoid silently stringifying arbitrary objects.
    Tuples are normalized into JSON arrays.
    """
    if _depth > config.max_execution_depth:
        raise SerializationError(
            "Maximum serialization depth exceeded"
        )
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if config.reject_non_finite_numbers and not math.isfinite(value):
            raise SerializationError(
                "NaN and Infinity are not supported"
            )
        return value
    if isinstance(value, str):
        if len(value) > config.max_string_length:
            raise SerializationError(
                "String exceeds configured maximum length"
            )
        return value
    if isinstance(value, bytes):
        raise SerializationError(
            "Bytes must be explicitly encoded before serialization"
        )
    if not isinstance(value, (list, tuple, dict)):
        raise SerializationError(
            f"Unsupported value type: {type(value).__name__}"
        )
    if _visited is None:
        _visited = set()
    object_id = id(value)
    if object_id in _visited:
        raise SerializationError(
            "Circular reference detected"
        )
    if len(value) > config.max_collection_items:
        raise SerializationError(
            "Collection exceeds configured maximum size"
        )
    _visited.add(object_id)
    try:
        if isinstance(value, (list, tuple)):
            return [
                normalize_json(
                    item,
                    config=config,
                    _depth=_depth + 1,
                    _visited=_visited,
                )
                for item in value
            ]
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise SerializationError(
                    "Dictionary keys must be strings"
                )
            normalized[key] = normalize_json(
                item,
                config=config,
                _depth=_depth + 1,
                _visited=_visited,
            )
        return normalized
    finally:
        _visited.remove(object_id)


def validate_json_size(
    value: Any,
    *,
    maximum_bytes: int,
    config: EngineConfig = DEFAULT_CONFIG,
) -> int:
    normalized = normalize_json(value, config=config)
    try:
        encoded = json.dumps(
            normalized,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SerializationError(
            f"JSON encoding failed: {exc}"
        ) from exc
    size = len(encoded)
    if size > maximum_bytes:
        raise SerializationError(
            f"Serialized data exceeds limit: {size} > {maximum_bytes}"
        )
    return size


def safe_copy(value: Any) -> Any:
    """Deep copy utility for internal objects."""
    return copy.deepcopy(value)
# ============================================================================
# 7. CANONICAL SERIALIZATION
# ============================================================================


def canonical_json(
    value: Any,
    *,
    config: EngineConfig = DEFAULT_CONFIG,
) -> str:
    """
    Deterministic JSON representation.
    Used for:
        - Evidence hashing
        - Execution fingerprints
        - Argument comparison
        - Regression snapshots
    """
    normalized = normalize_json(value, config=config)
    try:
        return json.dumps(
            normalized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise SerializationError(
            f"Canonical serialization failed: {exc}"
        ) from exc


def json_fingerprint(value: Any) -> str:
    return hashlib.sha256(
        canonical_json(value).encode("utf-8")
    ).hexdigest()
# ============================================================================
# 8. HASHING AND INTEGRITY UTILITIES
# ============================================================================


def sha256(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    if not isinstance(value, bytes):
        raise TypeError("sha256 accepts only str or bytes")
    return hashlib.sha256(value).hexdigest()


def hmac_sha256(
    value: str | bytes,
    secret: str | bytes,
) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(value, bytes) or not isinstance(secret, bytes):
        raise TypeError("value and secret must be str or bytes")
    return hmac.new(
        secret,
        value,
        hashlib.sha256,
    ).hexdigest()


def constant_time_compare(
    first: str,
    second: str,
) -> bool:
    if not isinstance(first, str) or not isinstance(second, str):
        return False
    return hmac.compare_digest(first, second)


def verify_sha256(
    value: str | bytes,
    expected_digest: str,
) -> bool:
    try:
        actual = sha256(value)
    except (TypeError, ValueError):
        return False
    return constant_time_compare(
        actual,
        expected_digest,
    )


def object_fingerprint(value: Any) -> str:
    return sha256(canonical_json(value))
# ============================================================================
# 9. THREAD-SAFE PRIMITIVES
# ============================================================================


class AtomicCounter:
    """Thread-safe monotonically increasing counter."""

    def __init__(self, initial: int = 0):
        if not isinstance(initial, int):
            raise TypeError("initial must be an integer")
        self._value = initial
        self._lock = threading.Lock()

    def increment(self, amount: int = 1) -> int:
        if not isinstance(amount, int):
            raise TypeError("amount must be an integer")
        with self._lock:
            self._value += amount
            return self._value

    def get(self) -> int:
        with self._lock:
            return self._value

    def reset(self, value: int = 0) -> None:
        with self._lock:
            self._value = value


class CancellationToken:
    """
    Cooperative cancellation primitive.
    Execution components can periodically check whether cancellation
    has been requested.
    """

    def __init__(self):
        self._event = threading.Event()
        self._reason: str | None = None
        self._lock = threading.Lock()

    def cancel(self, reason: str = "Execution cancelled") -> None:
        with self._lock:
            if not self._event.is_set():
                self._reason = reason
                self._event.set()
    @property

    def cancelled(self) -> bool:
        return self._event.is_set()
    @property

    def reason(self) -> str | None:
        with self._lock:
            return self._reason

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise ExecutionCancelled(
                self.reason or "Execution cancelled"
            )

    def wait(self, timeout: float | None = None) -> bool:
        return self._event.wait(timeout)


class Deadline:
    """Monotonic execution deadline."""

    def __init__(self, timeout_seconds: float | None = None):
        if timeout_seconds is not None:
            if (
                isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds)
            ):
                raise TypeError(
                    "timeout must be a finite numeric value"
                )
            if timeout_seconds <= 0:
                raise ValueError("timeout must be positive")
        self.timeout_seconds = timeout_seconds
        self.started_at = monotonic_timestamp()
        self.expires_at = (
            None
            if timeout_seconds is None
            else self.started_at + timeout_seconds
        )
    @property

    def expired(self) -> bool:
        if self.expires_at is None:
            return False
        return monotonic_timestamp() >= self.expires_at
    @property

    def remaining(self) -> float | None:
        if self.expires_at is None:
            return None
        return max(
            0.0,
            self.expires_at - monotonic_timestamp(),
        )

    def raise_if_expired(self) -> None:
        if self.expired:
            raise ExecutionLimitExceeded(
                "Execution deadline exceeded"
            )
# ============================================================================
# 10. VALIDATION HELPERS
# ============================================================================


def require_type(
    value: Any,
    expected_type: type | tuple[type, ...],
    field_name: str,
) -> Any:
    if not isinstance(value, expected_type):
        raise ValidationError(
            f"{field_name} must be of type "
            f"{expected_type}"
        )
    return value


def require_non_empty_string(
    value: Any,
    field_name: str,
    maximum_length: int = 1024,
) -> str:
    if not isinstance(value, str):
        raise ValidationError(
            f"{field_name} must be a string"
        )
    value = value.strip()
    if not value:
        raise ValidationError(
            f"{field_name} cannot be empty"
        )
    if len(value) > maximum_length:
        raise ValidationError(
            f"{field_name} exceeds maximum length"
        )
    return value


def require_mapping(
    value: Any,
    field_name: str,
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(
            f"{field_name} must be a mapping"
        )
    return value


def require_callable(
    value: Any,
    field_name: str,
) -> Callable[..., Any]:
    if not callable(value):
        raise ValidationError(
            f"{field_name} must be callable"
        )
    return value


def require_positive_number(
    value: Any,
    field_name: str,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(
            f"{field_name} must be numeric"
        )
    if not math.isfinite(value) or value <= 0:
        raise ValidationError(
            f"{field_name} must be finite and positive"
        )
    return float(value)


def validate_tool_arguments(
    arguments: Any,
    *,
    config: EngineConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise InvalidArgumentsError(
            "Tool arguments must be a dictionary"
        )
    try:
        normalized = normalize_json(
            arguments,
            config=config,
        )
        validate_json_size(
            normalized,
            maximum_bytes=config.max_argument_bytes,
            config=config,
        )
    except SerializationError as exc:
        raise InvalidArgumentsError(str(exc)) from exc
    return normalized
# ============================================================================
# 11. INTERNAL METADATA HELPERS
# ============================================================================


def build_metadata(
    *,
    component: str,
    version: str = __version__,
    attributes: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "component": component,
        "version": version,
        "created_at": utc_timestamp(),
        "attributes": normalize_json(dict(attributes or {})),
    }


def environment_metadata() -> dict[str, Any]:
    """
    Capture non-secret runtime metadata.
    Environment variables and credentials are deliberately excluded.
    """
    import platform
    import sys
    return {
        "python_version": sys.version.split()[0],
        "platform": platform.system(),
        "platform_release": platform.release(),
        "architecture": platform.machine(),
        "implementation": platform.python_implementation(),
    }
# ============================================================================
# END OF PART 1
# ============================================================================
# ============================================================================
# PART 2: EXECUTION LIFECYCLE & RUN MANAGEMENT
# ============================================================================
# ============================================================================
# 12. LIFECYCLE TRANSITION RULES
# ============================================================================
RUN_TRANSITIONS: dict[RunStatus, set[RunStatus]] = {
    RunStatus.CREATED: {
        RunStatus.INITIALIZING,
        RunStatus.CANCELLED,
        RunStatus.ERROR,
    },
    RunStatus.INITIALIZING: {
        RunStatus.RUNNING,
        RunStatus.CANCELLED,
        RunStatus.ERROR,
    },
    RunStatus.RUNNING: {
        RunStatus.VERIFYING,
        RunStatus.FAILED,
        RunStatus.ERROR,
        RunStatus.CANCELLED,
        RunStatus.TIMED_OUT,
    },
    RunStatus.VERIFYING: {
        RunStatus.PASSED,
        RunStatus.FAILED,
        RunStatus.ERROR,
        RunStatus.CANCELLED,
    },
    RunStatus.PASSED: set(),
    RunStatus.FAILED: set(),
    RunStatus.ERROR: set(),
    RunStatus.CANCELLED: set(),
    RunStatus.TIMED_OUT: set(),
}
TERMINAL_RUN_STATUSES = frozenset({
    RunStatus.PASSED,
    RunStatus.FAILED,
    RunStatus.ERROR,
    RunStatus.CANCELLED,
    RunStatus.TIMED_OUT,
})


class InvalidStateTransition(ExecutionError):
    code = "INVALID_STATE_TRANSITION"

    def __init__(
        self,
        current: RunStatus,
        requested: RunStatus,
    ):
        self.current = current
        self.requested = requested
        super().__init__(
            f"Cannot transition run from "
            f"'{current.value}' to '{requested.value}'",
            details={
                "current": current.value,
                "requested": requested.value,
            },
        )
@dataclass(frozen=True)


class StateTransition:
    previous: RunStatus
    current: RunStatus
    timestamp: str
    reason: str | None = None
    sequence: int = 0


class LifecycleManager:
    """
    Controls valid state transitions for an execution.
    Every transition is recorded with:
        - Previous state
        - New state
        - Timestamp
        - Sequence number
        - Transition reason
    Terminal states cannot be reopened.
    """

    def __init__(
        self,
        initial_status: RunStatus = RunStatus.CREATED,
    ):
        self._status = initial_status
        self._history: list[StateTransition] = []
        self._lock = threading.RLock()
    @property

    def status(self) -> RunStatus:
        with self._lock:
            return self._status
    @property

    def history(self) -> tuple[StateTransition, ...]:
        with self._lock:
            return tuple(self._history)
    @property

    def terminal(self) -> bool:
        with self._lock:
            return self._status in TERMINAL_RUN_STATUSES

    def can_transition(self, target: RunStatus) -> bool:
        with self._lock:
            return target in RUN_TRANSITIONS[self._status]

    def transition(
        self,
        target: RunStatus,
        reason: str | None = None,
    ) -> StateTransition:
        if not isinstance(target, RunStatus):
            raise TypeError("target must be a RunStatus")
        with self._lock:
            previous = self._status
            if target not in RUN_TRANSITIONS[previous]:
                raise InvalidStateTransition(previous, target)
            transition = StateTransition(
                previous=previous,
                current=target,
                timestamp=utc_timestamp(),
                reason=reason,
                sequence=len(self._history),
            )
            self._history.append(transition)
            self._status = target
            return transition

    def force_terminal(
        self,
        target: RunStatus,
        reason: str,
    ) -> StateTransition:
        """
        Controlled emergency finalization.
        This is not a general-purpose bypass. Only terminal states are
        permitted, and an already terminal lifecycle cannot be changed.
        """
        if target not in TERMINAL_RUN_STATUSES:
            raise ValueError("Target must be a terminal state")
        with self._lock:
            if self._status in TERMINAL_RUN_STATUSES:
                raise InvalidStateTransition(self._status, target)
            transition = StateTransition(
                previous=self._status,
                current=target,
                timestamp=utc_timestamp(),
                reason=reason,
                sequence=len(self._history),
            )
            self._history.append(transition)
            self._status = target
            return transition
# ============================================================================
# 13. EXECUTION IDENTIFIERS AND TRACE CONTEXT
# ============================================================================
@dataclass(frozen=True)


class ExecutionIdentity:
    run_id: str
    test_id: str
    execution_id: str
    session_id: str
    parent_run_id: str | None = None
    @classmethod

    def create(
        cls,
        test_id: str,
        parent_run_id: str | None = None,
    ) -> "ExecutionIdentity":
        return cls(
            run_id=new_id("run"),
            test_id=test_id,
            execution_id=new_id("exec"),
            session_id=new_id("session"),
            parent_run_id=parent_run_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "test_id": self.test_id,
            "execution_id": self.execution_id,
            "session_id": self.session_id,
            "parent_run_id": self.parent_run_id,
        }
@dataclass(frozen=True)


class TraceContext:
    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    correlation_id: str | None = None
    @classmethod

    def create(
        cls,
        parent: "TraceContext | None" = None,
        correlation_id: str | None = None,
    ) -> "TraceContext":
        return cls(
            trace_id=parent.trace_id if parent else new_id("trace"),
            span_id=new_id("span"),
            parent_span_id=parent.span_id if parent else None,
            correlation_id=correlation_id or new_id("correlation"),
        )

    def child(self) -> "TraceContext":
        return TraceContext.create(
            parent=self,
            correlation_id=self.correlation_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "correlation_id": self.correlation_id,
        }
# ============================================================================
# 14. EXECUTION EVENTS
# ============================================================================
@dataclass(frozen=True)


class LifecycleEvent:
    event_id: str
    run_id: str
    event_type: EventType
    timestamp: str
    sequence: int
    source: str
    payload_json: str
    @property

    def payload(self) -> dict[str, Any]:
        return json.loads(self.payload_json)
    @classmethod

    def create(
        cls,
        run_id: str,
        event_type: EventType,
        sequence: int,
        payload: Mapping[str, Any] | None = None,
        source: str = "engine",
        config: EngineConfig = DEFAULT_CONFIG,
    ) -> "LifecycleEvent":
        normalized = normalize_json(
            dict(payload or {}),
            config=config,
        )
        return cls(
            event_id=new_id("event"),
            run_id=run_id,
            event_type=event_type,
            timestamp=utc_timestamp(),
            sequence=sequence,
            source=source,
            payload_json=canonical_json(
                normalized,
                config=config,
            ),
        )


class EventBuffer:
    """
    Thread-safe lifecycle event collection.
    Events are ordered by sequence number and are returned as immutable
    snapshots.
    """

    def __init__(
        self,
        run_id: str,
        maximum_events: int = 10000,
        config: EngineConfig = DEFAULT_CONFIG,
    ):
        if maximum_events <= 0:
            raise ValueError("maximum_events must be positive")
        self.run_id = run_id
        self.maximum_events = maximum_events
        self.config = config
        self._events: list[LifecycleEvent] = []
        self._lock = threading.RLock()

    def emit(
        self,
        event_type: EventType,
        payload: Mapping[str, Any] | None = None,
        source: str = "engine",
    ) -> LifecycleEvent:
        with self._lock:
            if len(self._events) >= self.maximum_events:
                raise ExecutionLimitExceeded(
                    "Maximum lifecycle event count exceeded"
                )
            event = LifecycleEvent.create(
                run_id=self.run_id,
                event_type=event_type,
                sequence=len(self._events),
                payload=payload,
                source=source,
                config=self.config,
            )
            self._events.append(event)
            return event

    def snapshot(self) -> tuple[LifecycleEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def count(self, event_type: EventType | None = None) -> int:
        with self._lock:
            if event_type is None:
                return len(self._events)
            return sum(
                event.event_type == event_type
                for event in self._events
            )

    def find(
        self,
        event_type: EventType | None = None,
        source: str | None = None,
    ) -> tuple[LifecycleEvent, ...]:
        with self._lock:
            events = tuple(self._events)
        return tuple(
            event
            for event in events
            if (
                event_type is None
                or event.event_type == event_type
            )
            and (
                source is None
                or event.source == source
            )
        )
# ============================================================================
# 15. EXECUTION RESOURCE LIMITS
# ============================================================================
@dataclass(frozen=True)


class ResourceLimits:
    max_tool_calls: int = 500
    max_execution_depth: int = 50
    timeout_seconds: float | None = None
    max_events: int = 10000
    max_state_bytes: int = 5_000_000

    def __post_init__(self) -> None:
        for name in (
            "max_tool_calls",
            "max_execution_depth",
            "max_events",
            "max_state_bytes",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise ValueError(
                    f"{name} must be a positive integer"
                )
        if self.timeout_seconds is not None:
            require_positive_number(
                self.timeout_seconds,
                "timeout_seconds",
            )
    @classmethod

    def from_config(
        cls,
        config: EngineConfig,
        timeout_seconds: float | None = None,
    ) -> "ResourceLimits":
        return cls(
            max_tool_calls=config.max_tool_calls,
            max_execution_depth=config.max_execution_depth,
            timeout_seconds=timeout_seconds,
            max_events=config.max_evidence_records,
        )


class ResourceTracker:
    """
    Tracks execution resource consumption.
    The tracker is shared across execution components so that tool calls,
    nested operations and state updates cannot independently bypass limits.
    """

    def __init__(self, limits: ResourceLimits):
        self.limits = limits
        self._tool_calls = AtomicCounter()
        self._event_count = AtomicCounter()
        self._depth = AtomicCounter()
        self._lock = threading.RLock()
        self._peak_depth = 0
        self._state_bytes = 0
        self.deadline = Deadline(limits.timeout_seconds)
    @property

    def tool_calls(self) -> int:
        return self._tool_calls.get()
    @property

    def event_count(self) -> int:
        return self._event_count.get()
    @property

    def current_depth(self) -> int:
        return self._depth.get()
    @property

    def peak_depth(self) -> int:
        with self._lock:
            return self._peak_depth
    @property

    def state_bytes(self) -> int:
        with self._lock:
            return self._state_bytes

    def record_tool_call(self) -> int:
        self.check_deadline()
        with self._lock:
            current = self._tool_calls.get()
            if current >= self.limits.max_tool_calls:
                raise ExecutionLimitExceeded(
                    "Maximum tool call count exceeded"
                )
            return self._tool_calls.increment()

    def record_event(self) -> int:
        with self._lock:
            current = self._event_count.get()
            if current >= self.limits.max_events:
                raise ExecutionLimitExceeded(
                    "Maximum event count exceeded"
                )
            return self._event_count.increment()

    def enter_depth(self) -> int:
        self.check_deadline()
        value = self._depth.increment()
        with self._lock:
            self._peak_depth = max(
                self._peak_depth,
                value,
            )
        if value > self.limits.max_execution_depth:
            self._depth.increment(-1)
            raise ExecutionLimitExceeded(
                "Maximum execution depth exceeded"
            )
        return value

    def exit_depth(self) -> None:
        with self._lock:
            current = self._depth.get()
            if current <= 0:
                raise RuntimeError(
                    "Execution depth counter underflow"
                )
            self._depth.increment(-1)

    def update_state_size(self, size: int) -> None:
        if size < 0:
            raise ValueError("size cannot be negative")
        if size > self.limits.max_state_bytes:
            raise ExecutionLimitExceeded(
                "Execution state size limit exceeded"
            )
        with self._lock:
            self._state_bytes = size

    def check_deadline(self) -> None:
        self.deadline.raise_if_expired()

    def snapshot(self) -> dict[str, Any]:
        return {
            "tool_calls": self.tool_calls,
            "events": self.event_count,
            "current_depth": self.current_depth,
            "peak_depth": self.peak_depth,
            "state_bytes": self.state_bytes,
            "timeout_seconds": self.limits.timeout_seconds,
            "remaining_seconds": self.deadline.remaining,
            "deadline_expired": self.deadline.expired,
        }
# ============================================================================
# 16. EXECUTION STATE
# ============================================================================


class ExecutionState:
    """
    Thread-safe key-value state owned by one execution.
    State updates are JSON-validated and size-limited.
    Snapshots are detached from internal storage.
    """

    def __init__(
        self,
        maximum_bytes: int = 5_000_000,
        config: EngineConfig = DEFAULT_CONFIG,
    ):
        if maximum_bytes <= 0:
            raise ValueError("maximum_bytes must be positive")
        self.maximum_bytes = maximum_bytes
        self.config = config
        self._data: dict[str, Any] = {}
        self._version = 0
        self._lock = threading.RLock()
    @property

    def version(self) -> int:
        with self._lock:
            return self._version

    def get(self, key: str, default: Any = None) -> Any:
        require_non_empty_string(key, "state key")
        with self._lock:
            if key not in self._data:
                return safe_copy(default)
            return safe_copy(self._data[key])

    def exists(self, key: str) -> bool:
        with self._lock:
            return key in self._data

    def set(self, key: str, value: Any) -> int:
        require_non_empty_string(key, "state key")
        normalized = normalize_json(
            value,
            config=self.config,
        )
        with self._lock:
            candidate = safe_copy(self._data)
            candidate[key] = normalized
            size = validate_json_size(
                candidate,
                maximum_bytes=self.maximum_bytes,
                config=self.config,
            )
            self._data = candidate
            self._version += 1
            return size

    def update(self, values: Mapping[str, Any]) -> int:
        require_mapping(values, "values")
        normalized = normalize_json(
            dict(values),
            config=self.config,
        )
        with self._lock:
            candidate = safe_copy(self._data)
            candidate.update(normalized)
            size = validate_json_size(
                candidate,
                maximum_bytes=self.maximum_bytes,
                config=self.config,
            )
            self._data = candidate
            self._version += 1
            return size

    def delete(self, key: str) -> bool:
        with self._lock:
            if key not in self._data:
                return False
            candidate = safe_copy(self._data)
            del candidate[key]
            validate_json_size(
                candidate,
                maximum_bytes=self.maximum_bytes,
                config=self.config,
            )
            self._data = candidate
            self._version += 1
            return True

    def clear(self) -> None:
        with self._lock:
            if self._data:
                self._data = {}
                self._version += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return safe_copy(self._data)

    def fingerprint(self) -> str:
        return json_fingerprint(self.snapshot())

    def compare_and_set(
        self,
        key: str,
        expected: Any,
        replacement: Any,
    ) -> bool:
        require_non_empty_string(key, "state key")
        normalized = normalize_json(
            replacement,
            config=self.config,
        )
        with self._lock:
            current = self._data.get(key)
            if current != expected:
                return False
            candidate = safe_copy(self._data)
            candidate[key] = normalized
            validate_json_size(
                candidate,
                maximum_bytes=self.maximum_bytes,
                config=self.config,
            )
            self._data = candidate
            self._version += 1
            return True

    def transaction(
        self,
        updates: Mapping[str, Any],
        deletes: Iterable[str] = (),
    ) -> int:
        """
        Apply multiple state changes atomically.
        Either all changes are committed or none are.
        """
        normalized_updates = normalize_json(
            dict(updates),
            config=self.config,
        )
        delete_keys = list(deletes)
        if not all(isinstance(key, str) for key in delete_keys):
            raise ValidationError(
                "All deletion keys must be strings"
            )
        with self._lock:
            candidate = safe_copy(self._data)
            for key in delete_keys:
                candidate.pop(key, None)
            candidate.update(normalized_updates)
            size = validate_json_size(
                candidate,
                maximum_bytes=self.maximum_bytes,
                config=self.config,
            )
            self._data = candidate
            self._version += 1
            return size
# ============================================================================
# 17. EXECUTION METADATA
# ============================================================================
@dataclass


class ExecutionMetadata:
    """
    Metadata associated with an execution.
    Contains operational information only. Sensitive credentials,
    environment secrets and authentication tokens must not be stored here.
    """
    created_at: str = field(default_factory=utc_timestamp)
    started_at: str | None = None
    finished_at: str | None = None
    environment: EnvironmentType = EnvironmentType.TEST
    agent_name: str | None = None
    agent_version: str | None = None
    framework: str | None = None
    framework_version: str | None = None
    tags: list[str] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)
    attributes: dict[str, Any] = field(default_factory=dict)

    def set_attribute(
        self,
        key: str,
        value: Any,
    ) -> None:
        require_non_empty_string(key, "attribute key")
        normalized = normalize_json(value)
        self.attributes[key] = normalized

    def set_label(
        self,
        key: str,
        value: str,
    ) -> None:
        require_non_empty_string(key, "label key")
        require_non_empty_string(value, "label value")
        self.labels[key] = value

    def add_tag(self, tag: str) -> None:
        require_non_empty_string(tag, "tag")
        if tag not in self.tags:
            self.tags.append(tag)

    def snapshot(self) -> dict[str, Any]:
        return {
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "environment": self.environment.value,
            "agent_name": self.agent_name,
            "agent_version": self.agent_version,
            "framework": self.framework,
            "framework_version": self.framework_version,
            "tags": list(self.tags),
            "labels": dict(self.labels),
            "attributes": safe_copy(self.attributes),
        }
# ============================================================================
# 18. EXECUTION RESULT
# ============================================================================
@dataclass(frozen=True)


class ExecutionResult:
    """
    Final execution outcome.
    This object is intentionally separate from the mutable runtime context.
    """
    run_id: str
    status: RunStatus
    output_json: str | None
    failure_kind: FailureKind = FailureKind.NONE
    error: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    duration_seconds: float = 0.0
    tool_call_count: int = 0
    event_count: int = 0
    state_fingerprint: str | None = None
    @property

    def output(self) -> Any:
        if self.output_json is None:
            return None
        return json.loads(self.output_json)
    @property

    def successful(self) -> bool:
        return self.status == RunStatus.PASSED

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "status": self.status.value,
            "output": self.output,
            "failure_kind": self.failure_kind.value,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "tool_call_count": self.tool_call_count,
            "event_count": self.event_count,
            "state_fingerprint": self.state_fingerprint,
        }
# ============================================================================
# 19. EXECUTION CONTEXT
# ============================================================================


class ExecutionContext:
    """
    Shared runtime context for one agent execution.
    The context provides:
        - Execution identity
        - Trace correlation
        - Mutable execution state
        - Lifecycle management
        - Cancellation
        - Resource limits
        - Event recording
        - Execution metadata
        - Nested execution support
    Tool interception is attached in a later implementation part.
    """

    def __init__(
        self,
        *,
        test_id: str,
        config: EngineConfig = DEFAULT_CONFIG,
        limits: ResourceLimits | None = None,
        parent: "ExecutionContext | None" = None,
        environment: EnvironmentType = EnvironmentType.TEST,
        metadata: Mapping[str, Any] | None = None,
    ):
        self.config = config
        self.parent = parent
        self.identity = ExecutionIdentity.create(
            test_id=test_id,
            parent_run_id=(
                parent.identity.run_id
                if parent is not None
                else None
            ),
        )
        self.trace = TraceContext.create(
            parent.trace if parent else None
        )
        self.lifecycle = LifecycleManager()
        self.cancellation = CancellationToken()
        self.limits = limits or ResourceLimits.from_config(config)
        self.resources = ResourceTracker(self.limits)
        self.state = ExecutionState(
            maximum_bytes=self.limits.max_state_bytes,
            config=config,
        )
        self.events = EventBuffer(
            run_id=self.identity.run_id,
            maximum_events=self.limits.max_events,
            config=config,
        )
        self.metadata = ExecutionMetadata(
            environment=environment,
        )
        self.metadata.attributes.update(
            normalize_json(dict(metadata or {}), config=config)
        )
        self.created_monotonic = monotonic_timestamp()
        self.started_monotonic: float | None = None
        self.finished_monotonic: float | None = None
        self.output: Any = None
        self.error: str | None = None
        self.failure_kind = FailureKind.NONE
        self._children: list[ExecutionContext] = []
        self._lock = threading.RLock()
        self.events.emit(
            EventType.RUN_CREATED,
            {
                "identity": self.identity.to_dict(),
                "trace": self.trace.to_dict(),
                "environment": environment.value,
            },
        )
    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------
    @property

    def run_id(self) -> str:
        return self.identity.run_id
    @property

    def test_id(self) -> str:
        return self.identity.test_id
    @property

    def status(self) -> RunStatus:
        return self.lifecycle.status
    @property

    def finished(self) -> bool:
        return self.lifecycle.terminal
    @property

    def children(self) -> tuple["ExecutionContext", ...]:
        with self._lock:
            return tuple(self._children)
    @property

    def duration_seconds(self) -> float:
        if self.started_monotonic is None:
            return 0.0
        end = (
            self.finished_monotonic
            if self.finished_monotonic is not None
            else monotonic_timestamp()
        )
        return elapsed_time(
            self.started_monotonic,
            end,
        )
    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def initialize(self) -> None:
        with self._lock:
            if self.status != RunStatus.CREATED:
                raise InvalidStateTransition(
                    self.status,
                    RunStatus.INITIALIZING,
                )
            self.lifecycle.transition(
                RunStatus.INITIALIZING,
                "Execution initialization",
            )
            self.events.emit(
                EventType.RUN_INITIALIZED,
                {"run_id": self.run_id},
            )

    def start(self) -> None:
        with self._lock:
            if self.status == RunStatus.CREATED:
                self.initialize()
            self.cancellation.raise_if_cancelled()
            self.resources.check_deadline()
            self.lifecycle.transition(
                RunStatus.RUNNING,
                "Execution started",
            )
            self.started_monotonic = monotonic_timestamp()
            self.metadata.started_at = utc_timestamp()
            self.events.emit(
                EventType.RUN_STARTED,
                {
                    "run_id": self.run_id,
                    "test_id": self.test_id,
                },
            )

    def begin_verification(self) -> None:
        with self._lock:
            self.lifecycle.transition(
                RunStatus.VERIFYING,
                "Agent execution completed",
            )

    def finish(
        self,
        status: RunStatus,
        *,
        reason: str | None = None,
        failure_kind: FailureKind = FailureKind.NONE,
    ) -> None:
        if status not in TERMINAL_RUN_STATUSES:
            raise ValueError(
                "finish() requires a terminal status"
            )
        with self._lock:
            if self.lifecycle.terminal:
                raise InvalidStateTransition(
                    self.status,
                    status,
                )
            self.lifecycle.transition(
                status,
                reason or "Execution finished",
            )
            self.finished_monotonic = monotonic_timestamp()
            self.metadata.finished_at = utc_timestamp()
            self.failure_kind = failure_kind
            event_type = (
                EventType.RUN_FINISHED
                if status in {
                    RunStatus.PASSED,
                    RunStatus.FAILED,
                }
                else EventType.RUN_FAILED
            )
            if status == RunStatus.CANCELLED:
                event_type = EventType.RUN_CANCELLED
            self.events.emit(
                event_type,
                {
                    "status": status.value,
                    "failure_kind": failure_kind.value,
                    "reason": reason,
                    "duration_seconds": self.duration_seconds,
                },
            )

    def fail(
        self,
        error: Exception | str,
        failure_kind: FailureKind = FailureKind.AGENT_ERROR,
    ) -> None:
        message = (
            str(error)
            if isinstance(error, str)
            else f"{type(error).__name__}: {error}"
        )
        with self._lock:
            self.error = message
            self.failure_kind = failure_kind
            if self.lifecycle.terminal:
                return
            self.finish(
                RunStatus.ERROR,
                reason=message,
                failure_kind=failure_kind,
            )
    # ------------------------------------------------------------------
    # Cancellation and limits
    # ------------------------------------------------------------------

    def cancel(
        self,
        reason: str = "Execution cancelled",
    ) -> None:
        self.cancellation.cancel(reason)
        with self._lock:
            for child in self._children:
                child.cancel(reason)
            if not self.lifecycle.terminal:
                self.finish(
                    RunStatus.CANCELLED,
                    reason=reason,
                    failure_kind=FailureKind.CANCELLED,
                )

    def check_health(self) -> None:
        self.cancellation.raise_if_cancelled()
        self.resources.check_deadline()
        if self.lifecycle.terminal:
            raise ExecutionError(
                "Cannot continue a completed execution"
            )
    # ------------------------------------------------------------------
    # State operations
    # ------------------------------------------------------------------

    def set_state(
        self,
        key: str,
        value: Any,
    ) -> int:
        self.check_health()
        size = self.state.set(key, value)
        self.resources.update_state_size(size)
        return size

    def get_state(
        self,
        key: str,
        default: Any = None,
    ) -> Any:
        return self.state.get(key, default)

    def update_state(
        self,
        values: Mapping[str, Any],
    ) -> int:
        self.check_health()
        size = self.state.update(values)
        self.resources.update_state_size(size)
        return size
    # ------------------------------------------------------------------
    # Event recording
    # ------------------------------------------------------------------

    def record_event(
        self,
        event_type: EventType,
        payload: Mapping[str, Any] | None = None,
        source: str = "engine",
    ) -> LifecycleEvent:
        self.check_health()
        self.resources.record_event()
        return self.events.emit(
            event_type,
            payload,
            source,
        )
    # ------------------------------------------------------------------
    # Nested executions
    # ------------------------------------------------------------------

    def create_child(
        self,
        test_id: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> "ExecutionContext":
        self.check_health()
        self.resources.enter_depth()
        try:
            child = ExecutionContext(
                test_id=test_id,
                config=self.config,
                limits=self.limits,
                parent=self,
                metadata=metadata,
            )
            with self._lock:
                self._children.append(child)
            return child
        except Exception:
            self.resources.exit_depth()
            raise

    def release_child(
        self,
        child: "ExecutionContext",
    ) -> None:
        with self._lock:
            if child not in self._children:
                raise ValidationError(
                    "Child execution does not belong to this context"
                )
            self._children.remove(child)
        if self.resources.current_depth > 0:
            self.resources.exit_depth()
    # ------------------------------------------------------------------
    # Final result
    # ------------------------------------------------------------------

    def result(self) -> ExecutionResult:
        if not self.lifecycle.terminal:
            raise ExecutionError(
                "Execution must be finalized before reading its result"
            )
        output_json = None
        if self.output is not None:
            output_json = canonical_json(
                self.output,
                config=self.config,
            )
        return ExecutionResult(
            run_id=self.run_id,
            status=self.status,
            output_json=output_json,
            failure_kind=self.failure_kind,
            error=self.error,
            started_at=self.metadata.started_at,
            finished_at=self.metadata.finished_at,
            duration_seconds=self.duration_seconds,
            tool_call_count=self.resources.tool_calls,
            event_count=self.events.count(),
            state_fingerprint=self.state.fingerprint(),
        )
    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        return {
            "identity": self.identity.to_dict(),
            "trace": self.trace.to_dict(),
            "status": self.status.value,
            "failure_kind": self.failure_kind.value,
            "error": self.error,
            "output": safe_copy(self.output),
            "duration_seconds": self.duration_seconds,
            "metadata": self.metadata.snapshot(),
            "state": self.state.snapshot(),
            "state_fingerprint": self.state.fingerprint(),
            "resources": self.resources.snapshot(),
            "transitions": [
                {
                    "previous": item.previous.value,
                    "current": item.current.value,
                    "timestamp": item.timestamp,
                    "reason": item.reason,
                    "sequence": item.sequence,
                }
                for item in self.lifecycle.history
            ],
            "events": [
                {
                    "event_id": event.event_id,
                    "event_type": event.event_type.value,
                    "timestamp": event.timestamp,
                    "sequence": event.sequence,
                    "source": event.source,
                    "payload": event.payload,
                }
                for event in self.events.snapshot()
            ],
        }
# ============================================================================
# END OF PART 2
# ============================================================================
# ============================================================
# PART 3: TOOL REGISTRY & INTERCEPTION ENGINE
# ============================================================
@dataclass(frozen=True)


class ToolDefinition:
    name: str
    description: str
    handler: Callable[..., Any]
    input_schema: Mapping[str, Any]
    tags: tuple = ()
    metadata: Mapping[str, Any] = None
    version: str = "1.0.0"
    enabled: bool = True
    retry_safe: bool = False

    def __post_init__(self):
        validate_identifier(self.name, "tool name")
        if not callable(self.handler):
            raise ConfigurationError(
                f"Tool '{self.name}' handler must be callable"
            )
        if not isinstance(self.input_schema, Mapping):
            raise ConfigurationError(
                f"Tool '{self.name}' input_schema must be a mapping"
            )
        if not isinstance(self.retry_safe, bool):
            raise ConfigurationError(
                f"Tool '{self.name}' retry_safe must be a boolean"
            )
        if not isinstance(self.enabled, bool):
            raise ConfigurationError(
                f"Tool '{self.name}' enabled must be a boolean"
            )
        object.__setattr__(
            self,
            "input_schema",
            normalize_json(dict(self.input_schema))
        )
        object.__setattr__(
            self,
            "metadata",
            normalize_json(dict(self.metadata or {}))
        )
        object.__setattr__(
            self,
            "tags",
            tuple(str(tag) for tag in self.tags)
        )

    def to_dict(self):
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": safe_copy(
                dict(self.input_schema)
            ),
            "tags": list(self.tags),
            "metadata": safe_copy(dict(self.metadata)),
            "version": self.version,
            "enabled": self.enabled,
            "retry_safe": self.retry_safe,
        }
@dataclass(frozen=True)


class ToolCallRequest:
    tool_name: str
    arguments: Mapping[str, Any]
    call_id: str = None
    agent_id: str = None
    run_id: str = None
    metadata: Mapping[str, Any] = None

    def __post_init__(self):
        validate_identifier(self.tool_name, "tool name")
        if self.call_id is None:
            object.__setattr__(self, "call_id", new_id("call"))
        object.__setattr__(
            self,
            "arguments",
            normalize_json(dict(self.arguments or {}))
        )
        object.__setattr__(
            self,
            "metadata",
            normalize_json(dict(self.metadata or {}))
        )

    def to_dict(self):
        return {
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "arguments": safe_copy(dict(self.arguments)),
            "agent_id": self.agent_id,
            "run_id": self.run_id,
            "metadata": safe_copy(dict(self.metadata)),
        }
@dataclass(frozen=True)


class ToolExecutionRecord:
    call_id: str
    tool_name: str
    status: str
    arguments: Mapping[str, Any]
    result: Any = None
    error: str = None
    started_at: str = None
    finished_at: str = None
    duration_seconds: float = 0.0
    argument_fingerprint: str = None
    result_fingerprint: str = None
    metadata: Mapping[str, Any] = None

    def to_dict(self):
        started = self.started_at
        finished = self.finished_at
        if isinstance(started, datetime):
            started = started.isoformat()
        if isinstance(finished, datetime):
            finished = finished.isoformat()
        return {
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "status": self.status,
            "arguments": safe_copy(dict(self.arguments)),
            "result": safe_copy(self.result),
            "error": self.error,
            "started_at": started,
            "finished_at": finished,
            "duration_seconds": self.duration_seconds,
            "argument_fingerprint": self.argument_fingerprint,
            "result_fingerprint": self.result_fingerprint,
            "metadata": safe_copy(dict(self.metadata or {})),
        }
@dataclass(frozen=True)


class ToolCallResult:
    success: bool
    call_id: str
    tool_name: str
    output: Any = None
    error: str = None
    duration_seconds: float = 0.0
    record: ToolExecutionRecord = None
    handler_started: bool = False
    failure_phase: str = None
    execution_may_have_committed: bool = False
    retryable: bool = False

    def to_dict(self):
        return {
            "success": self.success,
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "output": safe_copy(self.output),
            "error": self.error,
            "duration_seconds": self.duration_seconds,
            "record": self.record.to_dict() if self.record else None,
            "handler_started": self.handler_started,
            "failure_phase": self.failure_phase,
            "execution_may_have_committed": (
                self.execution_may_have_committed
            ),
            "retryable": self.retryable,
        }


class ToolSchemaValidator:
    """
    Validates a practical subset of JSON Schema.
    Supported:
    - object, array, string, integer, number, boolean, null
    - required properties
    - additionalProperties
    - enum
    - minimum / maximum
    - minLength / maxLength
    - minItems / maxItems
    - nested properties and items
    """
    TYPE_MAP = {
        "object": dict,
        "array": list,
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "null": type(None),
    }
    @classmethod

    def validate(cls, value, schema, path="$"):
        if not isinstance(schema, Mapping):
            raise ValidationError(
                f"Invalid schema at {path}: expected object"
            )
        expected_type = schema.get("type")
        if expected_type:
            expected_python_type = cls.TYPE_MAP.get(expected_type)
            if expected_python_type is None:
                raise ValidationError(
                    f"Unsupported schema type '{expected_type}' at {path}"
                )
            if expected_type == "integer":
                valid = isinstance(value, int) and not isinstance(value, bool)
            elif expected_type == "number":
                valid = (
                    isinstance(value, (int, float))
                    and not isinstance(value, bool)
                    and math.isfinite(value)
                )
            else:
                valid = isinstance(value, expected_python_type)
            if not valid:
                raise ValidationError(
                    f"{path}: expected {expected_type}, "
                    f"received {type(value).__name__}"
                )
        if "enum" in schema:
            if value not in schema["enum"]:
                raise ValidationError(
                    f"{path}: value is not in allowed enum"
                )
        if isinstance(value, dict):
            cls._validate_object(value, schema, path)
        elif isinstance(value, list):
            cls._validate_array(value, schema, path)
        elif isinstance(value, str):
            cls._validate_string(value, schema, path)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            cls._validate_number(value, schema, path)
        return True
    @classmethod

    def _validate_object(cls, value, schema, path):
        required = schema.get("required", [])
        properties = schema.get("properties", {})
        if not isinstance(properties, Mapping):
            raise ValidationError(
                f"{path}: schema properties must be an object"
            )
        for key in required:
            if key not in value:
                raise ValidationError(
                    f"{path}: missing required property '{key}'"
                )
        allow_extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            child_path = f"{path}.{key}"
            if key in properties:
                cls.validate(item, properties[key], child_path)
            elif allow_extra is False:
                raise ValidationError(
                    f"{child_path}: additional property is not allowed"
                )
            elif isinstance(allow_extra, Mapping):
                cls.validate(item, allow_extra, child_path)
    @classmethod

    def _validate_array(cls, value, schema, path):
        minimum = schema.get("minItems")
        maximum = schema.get("maxItems")
        if minimum is not None and len(value) < minimum:
            raise ValidationError(
                f"{path}: requires at least {minimum} items"
            )
        if maximum is not None and len(value) > maximum:
            raise ValidationError(
                f"{path}: allows at most {maximum} items"
            )
        item_schema = schema.get("items")
        if item_schema:
            for index, item in enumerate(value):
                cls.validate(item, item_schema, f"{path}[{index}]")
    @classmethod

    def _validate_string(cls, value, schema, path):
        minimum = schema.get("minLength")
        maximum = schema.get("maxLength")
        if minimum is not None and len(value) < minimum:
            raise ValidationError(
                f"{path}: string is shorter than {minimum} characters"
            )
        if maximum is not None and len(value) > maximum:
            raise ValidationError(
                f"{path}: string exceeds {maximum} characters"
            )
        pattern = schema.get("pattern")
        if pattern and not re.search(pattern, value):
            raise ValidationError(
                f"{path}: string does not match required pattern"
            )
    @classmethod

    def _validate_number(cls, value, schema, path):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if minimum is not None and value < minimum:
            raise ValidationError(
                f"{path}: value is below minimum {minimum}"
            )
        if maximum is not None and value > maximum:
            raise ValidationError(
                f"{path}: value exceeds maximum {maximum}"
            )


class ToolRegistry:
    """
    Thread-safe registry for agent tools.
    Tool definitions are stored centrally so that execution,
    validation, policy checks and audit capture use the same
    source of truth.
    """

    def __init__(self):
        self._tools = {}
        self._lock = threading.RLock()
        self._revision = 0
    @property

    def revision(self):
        with self._lock:
            return self._revision

    def register(
        self,
        name,
        handler,
        description="",
        input_schema=None,
        tags=None,
        metadata=None,
        version="1.0.0",
        overwrite=False,
        retry_safe=False,
    ):
        definition = ToolDefinition(
            name=name,
            description=description,
            handler=handler,
            input_schema=input_schema or {
                "type": "object",
                "properties": {},
            },
            tags=tuple(tags or ()),
            metadata=metadata or {},
            version=version,
            retry_safe=retry_safe,
        )
        with self._lock:
            if name in self._tools and not overwrite:
                raise ConfigurationError(
                    f"Tool '{name}' is already registered"
                )
            self._tools[name] = definition
            self._revision += 1
        return definition

    def unregister(self, name):
        with self._lock:
            if name not in self._tools:
                raise UnknownToolError(
                    f"Tool '{name}' is not registered"
                )
            definition = self._tools.pop(name)
            self._revision += 1
            return definition

    def get(self, name):
        with self._lock:
            definition = self._tools.get(name)
            if definition is None:
                raise UnknownToolError(
                    f"Unknown tool: '{name}'"
                )
            if not definition.enabled:
                raise ToolError(
                    f"Tool '{name}' is disabled"
                )
            return definition

    def exists(self, name):
        with self._lock:
            return name in self._tools

    def list_tools(self, include_disabled=False):
        with self._lock:
            definitions = list(self._tools.values())
            if not include_disabled:
                definitions = [
                    tool for tool in definitions if tool.enabled
                ]
            return [tool.to_dict() for tool in definitions]

    def names(self):
        with self._lock:
            return tuple(self._tools.keys())

    def count(self):
        with self._lock:
            return len(self._tools)

    def clear(self):
        with self._lock:
            self._tools.clear()
            self._revision += 1

    def snapshot(self):
        with self._lock:
            return {
                "revision": self._revision,
                "tool_count": len(self._tools),
                "tools": self.list_tools(include_disabled=True),
            }


class ToolMiddleware:
    """
    Middleware interface.
    before_call:
        Receives request and definition.
        May return modified arguments or None.
    after_call:
        Receives request, definition and output.
        May return modified output or None.
    on_error:
        Receives request, definition and exception.
        May return a replacement output.
        Returning None preserves the original error.
    """

    def before_call(self, request, definition):
        return None

    def after_call(self, request, definition, output):
        return None

    def on_error(self, request, definition, error):
        return None


class ToolInterceptor:
    """
    Central execution gateway for registered tools.
    Every tool call passes through:
        1. Tool lookup
        2. Argument normalization
        3. Schema validation
        4. Middleware before hooks
        5. Resource/call limit checks
        6. Actual tool execution
        7. Output normalization
        8. Middleware after hooks
        9. Execution record creation
    This is the foundation for future policy enforcement,
    replay, chaos injection and action-integrity verification.
    """

    def __init__(
        self,
        registry,
        max_calls=100,
        middleware=None,
        strict=True,
        action_guard=None,
    ):
        if not isinstance(registry, ToolRegistry):
            raise ConfigurationError(
                "ToolInterceptor requires a ToolRegistry"
            )
        if (
            isinstance(max_calls, bool)
            or not isinstance(max_calls, int)
            or max_calls <= 0
        ):
            raise ConfigurationError(
                "max_calls must be a positive integer"
            )
        if not isinstance(strict, bool):
            raise ConfigurationError("strict must be a boolean")
        self.registry = registry
        self.max_calls = max_calls
        if (
            action_guard is not None
            and not isinstance(action_guard, ActionIntegrityGuard)
        ):
            raise ConfigurationError(
                "action_guard must be an ActionIntegrityGuard or None"
            )
        self.strict = strict
        self.action_guard = action_guard
        self._middleware = list(middleware or ())
        self._records = []
        self._lock = threading.RLock()
        self._call_counter = AtomicCounter()
        self._active_calls = set()

    def add_middleware(self, middleware):
        if not isinstance(middleware, ToolMiddleware):
            raise ConfigurationError(
                "Middleware must inherit from ToolMiddleware"
            )
        with self._lock:
            self._middleware.append(middleware)

    def remove_middleware(self, middleware):
        with self._lock:
            if middleware not in self._middleware:
                return False
            self._middleware.remove(middleware)
            return True

    def _check_call_limit(self):
        with self._lock:
            current = self._call_counter.get()
            if current >= self.max_calls:
                raise ExecutionLimitExceeded(
                    f"Maximum tool call limit exceeded: {self.max_calls}"
                )
            return self._call_counter.increment()

    def _validate_arguments(self, arguments, definition):
        normalized = normalize_json(dict(arguments or {}))
        ToolSchemaValidator.validate(
            normalized,
            definition.input_schema,
        )
        return normalized

    def _run_before_hooks(self, request, definition, arguments):
        current_arguments = safe_copy(arguments)
        with self._lock:
            middleware = list(self._middleware)
        # Transforming middleware runs before policy middleware.
        # Policy must inspect the final transformed arguments.
        policy_hooks = [
            hook for hook in middleware
            if isinstance(hook, PolicyMiddleware)
        ]
        other_hooks = [
            hook for hook in middleware
            if not isinstance(hook, PolicyMiddleware)
        ]
        ordered_hooks = other_hooks + policy_hooks
        for hook in ordered_hooks:
            current_request = ToolCallRequest(
                tool_name=request.tool_name,
                arguments=safe_copy(current_arguments),
                call_id=request.call_id,
                agent_id=request.agent_id,
                run_id=request.run_id,
                metadata=request.metadata,
            )
            modified = hook.before_call(
                current_request,
                definition,
            )
            if modified is not None:
                if not isinstance(modified, Mapping):
                    raise ValidationError(
                        "Middleware before_call must return "
                        "a mapping or None"
                    )
                current_arguments = normalize_json(
                    dict(modified)
                )
                ToolSchemaValidator.validate(
                    current_arguments,
                    definition.input_schema,
                )
        return current_arguments

    def _run_after_hooks(self, request, definition, output):
        current_output = output
        with self._lock:
            middleware = list(self._middleware)
        for hook in middleware:
            modified = hook.after_call(
                request,
                definition,
                current_output,
            )
            if modified is not None:
                current_output = normalize_json(modified)
        return current_output

    def _run_error_hooks(self, request, definition, error):
        with self._lock:
            middleware = list(self._middleware)
        for hook in reversed(middleware):
            try:
                replacement = hook.on_error(
                    request,
                    definition,
                    error,
                )
                if replacement is not None:
                    return normalize_json(replacement)
            except Exception:
                if self.strict:
                    raise
        return None

    def _make_record(
        self,
        request,
        status,
        arguments,
        output=None,
        error=None,
        started_at=None,
        started_monotonic=None,
        metadata=None,
    ):
        finished_at = utc_now()
        duration = (
            max(0.0, time.monotonic() - started_monotonic)
            if started_monotonic is not None
            else 0.0
        )
        try:
            argument_hash = json_fingerprint(arguments)
        except Exception:
            argument_hash = None
        try:
            output_hash = (
                json_fingerprint(output)
                if output is not None
                else None
            )
        except Exception:
            output_hash = None
        return ToolExecutionRecord(
            call_id=request.call_id,
            tool_name=request.tool_name,
            status=status,
            arguments=arguments,
            result=output,
            error=str(error) if error is not None else None,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=duration,
            argument_fingerprint=argument_hash,
            result_fingerprint=output_hash,
            metadata=metadata or {},
        )

    def _store_record(self, record):
        with self._lock:
            self._records.append(record)

    def execute(self, request, context=None):
        """
        Execute one tool call with explicit execution-phase tracking.
        A handler invocation is conservatively considered capable
        of producing an external side effect.
        """
        if isinstance(request, Mapping):
            request = ToolCallRequest(
                tool_name=request.get("tool_name"),
                arguments=request.get("arguments", {}),
                call_id=request.get("call_id"),
                agent_id=request.get("agent_id"),
                run_id=request.get("run_id"),
                metadata=request.get("metadata"),
            )
        if not isinstance(request, ToolCallRequest):
            raise ValidationError(
                "execute() expects ToolCallRequest or mapping"
            )
        started_at = utc_now()
        started_monotonic = time.monotonic()
        with self._lock:
            if request.call_id in self._active_calls:
                raise ExecutionError(
                    f"Duplicate active call ID: {request.call_id}"
                )
            self._active_calls.add(request.call_id)
        definition = None
        arguments = safe_copy(dict(request.arguments))
        handler_started = False
        failure_phase = "pre_execution"
        try:
            self._check_call_limit()
            definition = self.registry.get(request.tool_name)
            arguments = self._validate_arguments(
                arguments,
                definition,
            )
            arguments = self._run_before_hooks(
                request,
                definition,
                arguments,
            )
            if context is not None:
                cancellation = getattr(
                    context,
                    "cancellation",
                    None,
                )
                if cancellation is not None:
                    cancelled = getattr(
                        cancellation,
                        "is_cancelled",
                        False,
                    )
                    if callable(cancelled):
                        cancelled = cancelled()
                    if cancelled:
                        raise ExecutionCancelled(
                            "Execution was cancelled before tool call"
                        )
            # From this exact point onward, side effects are possible.
            if self.action_guard is None:
                handler_started = True
                failure_phase = "handler"
                output = definition.handler(**arguments)
            else:
                meta = dict(request.metadata or {})
                roles = meta.get("principal_roles", ())
                if isinstance(roles, list):
                    roles = tuple(roles)
                action_meta = {
                    k: v for k, v in meta.items()
                    if k not in {
                        "principal_id", "principal_roles",
                        "principal_attributes", "approval_token",
                        "resource",
                    }
                }
                action_request = ActionRequest(
                    tool_name=request.tool_name,
                    arguments=arguments,
                    principal=Principal(
                        meta.get("principal_id", "anonymous"),
                        roles=roles,
                        attributes=meta.get("principal_attributes", {}),
                    ),
                    resource=meta.get("resource"),
                    action_id=request.call_id,
                    metadata=action_meta,
                )
                failure_phase = "authorization"

                def invoke_guarded_handler(**handler_arguments):
                    nonlocal handler_started, failure_phase
                    handler_started = True
                    failure_phase = "handler"
                    return definition.handler(**handler_arguments)
                output = self.action_guard.execute(
                    action_request,
                    invoke_guarded_handler,
                    approval_token=meta.get("approval_token"),
                    handler_kwargs=arguments,
                )
            # Handler returned. Output processing and middleware can
            # still fail after an external side effect has occurred.
            failure_phase = "post_execution"
            output = normalize_json(output)
            output = self._run_after_hooks(
                request,
                definition,
                output,
            )
            record = self._make_record(
                request=request,
                status="success",
                arguments=arguments,
                output=output,
                started_at=started_at,
                started_monotonic=started_monotonic,
                metadata={
                    "tool_version": definition.version,
                    "registry_revision": self.registry.revision,
                    "handler_started": True,
                    "failure_phase": None,
                    "execution_may_have_committed": True,
                },
            )
            self._store_record(record)
            return ToolCallResult(
                success=True,
                call_id=request.call_id,
                tool_name=request.tool_name,
                output=output,
                duration_seconds=record.duration_seconds,
                record=record,
                handler_started=True,
                failure_phase=None,
                execution_may_have_committed=True,
                retryable=False,
            )
        except Exception as exc:
            original_error = exc
            replacement = None
            if definition is not None:
                try:
                    replacement = self._run_error_hooks(
                        request,
                        definition,
                        exc,
                    )
                except Exception as hook_error:
                    exc = ToolExecutionError(
                        f"Tool failed: {exc}; error middleware failed: "
                        f"{hook_error}"
                    )
            if replacement is not None:
                record = self._make_record(
                    request=request,
                    status="recovered",
                    arguments=arguments,
                    output=replacement,
                    started_at=started_at,
                    started_monotonic=started_monotonic,
                    metadata={
                        "recovered_from": type(original_error).__name__,
                        "handler_started": handler_started,
                        "failure_phase": failure_phase,
                        "execution_may_have_committed": handler_started,
                    },
                )
                self._store_record(record)
                return ToolCallResult(
                    success=True,
                    call_id=request.call_id,
                    tool_name=request.tool_name,
                    output=replacement,
                    duration_seconds=record.duration_seconds,
                    record=record,
                    handler_started=handler_started,
                    failure_phase=failure_phase,
                    execution_may_have_committed=handler_started,
                    retryable=False,
                )
            # A tool can only be explicitly retry-safe if its definition
            # exposes retry_safe=True. Default is always False.
            retryable = (
                handler_started
                and bool(getattr(definition, "retry_safe", False))
            )
            record = self._make_record(
                request=request,
                status="failed",
                arguments=arguments,
                error=exc,
                started_at=started_at,
                started_monotonic=started_monotonic,
                metadata={
                    "error_type": type(exc).__name__,
                    "handler_started": handler_started,
                    "failure_phase": failure_phase,
                    "execution_may_have_committed": handler_started,
                    "retryable": retryable,
                },
            )
            self._store_record(record)
            return ToolCallResult(
                success=False,
                call_id=request.call_id,
                tool_name=request.tool_name,
                error=str(exc),
                duration_seconds=record.duration_seconds,
                record=record,
                handler_started=handler_started,
                failure_phase=failure_phase,
                execution_may_have_committed=handler_started,
                retryable=retryable,
            )
        finally:
            with self._lock:
                self._active_calls.discard(request.call_id)

    def execute_or_raise(self, request, context=None):
        result = self.execute(request, context=context)
        if not result.success:
            raise ToolExecutionError(
                f"Tool '{result.tool_name}' failed: {result.error}"
            )
        return result.output

    def records(self, tool_name=None, status=None):
        with self._lock:
            records = list(self._records)
        if tool_name is not None:
            records = [
                record for record in records
                if record.tool_name == tool_name
            ]
        if status is not None:
            records = [
                record for record in records
                if record.status == status
            ]
        return [record.to_dict() for record in records]

    def record_count(self):
        with self._lock:
            return len(self._records)

    def successful_count(self):
        with self._lock:
            return sum(
                1 for record in self._records
                if record.status in ("success", "recovered")
            )

    def failed_count(self):
        with self._lock:
            return sum(
                1 for record in self._records
                if record.status == "failed"
            )

    def reset(self):
        with self._lock:
            if self._active_calls:
                raise ExecutionError(
                    "Cannot reset interceptor while calls are active"
                )
            self._records.clear()
            self._call_counter = AtomicCounter()

    def snapshot(self):
        with self._lock:
            return {
                "max_calls": self.max_calls,
                "total_calls": self._call_counter.get(),
                "active_calls": len(self._active_calls),
                "record_count": len(self._records),
                "successful_calls": self.successful_count(),
                "failed_calls": self.failed_count(),
                "records": [
                    record.to_dict()
                    for record in self._records
                ],
            }
# ============================================================
# END OF PART 3
# ============================================================
# ============================================================
# PART 4A: POLICY ENGINE
# ============================================================
@dataclass(frozen=True)


class PolicyRule:
    rule_id: str
    name: str
    effect: str
    description: str = ""
    tool_names: tuple = ()
    roles: tuple = ()
    users: tuple = ()
    conditions: Mapping[str, Any] = None
    priority: int = 100
    enabled: bool = True
    require_approval: bool = False
    tags: tuple = ()

    def __post_init__(self):
        validate_identifier(self.rule_id, "policy rule id")
        effect = str(self.effect).lower()
        if effect not in ("allow", "deny", "require_approval"):
            raise ConfigurationError(
                "Policy effect must be allow, deny or require_approval"
            )
        object.__setattr__(self, "effect", effect)
        object.__setattr__(self, "tool_names", tuple(self.tool_names))
        object.__setattr__(self, "roles", tuple(self.roles))
        object.__setattr__(self, "users", tuple(self.users))
        object.__setattr__(self, "tags", tuple(self.tags))
        object.__setattr__(
            self,
            "conditions",
            normalize_json(dict(self.conditions or {})),
        )

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "effect": self.effect,
            "description": self.description,
            "tool_names": list(self.tool_names),
            "roles": list(self.roles),
            "users": list(self.users),
            "conditions": safe_copy(dict(self.conditions)),
            "priority": self.priority,
            "enabled": self.enabled,
            "require_approval": self.require_approval,
            "tags": list(self.tags),
        }
@dataclass(frozen=True)


class PolicyDecision:
    allowed: bool
    effect: str
    reason: str
    matched_rule_ids: tuple = ()
    requires_approval: bool = False
    evaluated_at: str = None
    metadata: Mapping[str, Any] = None

    def to_dict(self):
        return {
            "allowed": self.allowed,
            "effect": self.effect,
            "reason": self.reason,
            "matched_rule_ids": list(self.matched_rule_ids),
            "requires_approval": self.requires_approval,
            "evaluated_at": self.evaluated_at,
            "metadata": safe_copy(dict(self.metadata or {})),
        }


class PolicyConditionEvaluator:
    """
    Evaluates deterministic conditions against a context.
    Supported operators:
        eq, ne, gt, gte, lt, lte,
        in, not_in, contains, not_contains,
        exists, not_exists, starts_with, ends_with.
    Condition format:
        {
            "path": "arguments.amount",
            "operator": "lte",
            "value": 10000
        }
    Multiple conditions are combined using AND by default.
    """
    OPERATORS = {
        "eq",
        "ne",
        "gt",
        "gte",
        "lt",
        "lte",
        "in",
        "not_in",
        "contains",
        "not_contains",
        "exists",
        "not_exists",
        "starts_with",
        "ends_with",
    }
    @staticmethod

    def resolve_path(data, path):
        current = data
        if not path:
            return current
        for segment in str(path).split("."):
            if isinstance(current, Mapping):
                if segment not in current:
                    return None, False
                current = current[segment]
            elif isinstance(current, (list, tuple)):
                try:
                    current = current[int(segment)]
                except (ValueError, IndexError):
                    return None, False
            else:
                return None, False
        return current, True
    @classmethod

    def evaluate_one(cls, condition, data):
        if not isinstance(condition, Mapping):
            raise PolicyEvaluationError(
                "Policy condition must be a mapping"
            )
        path = condition.get("path")
        operator = condition.get("operator", "eq")
        expected = condition.get("value")
        if not isinstance(path, str) or not path:
            raise PolicyEvaluationError(
                "Policy condition requires a non-empty path"
            )
        if operator not in cls.OPERATORS:
            raise PolicyEvaluationError(
                f"Unsupported policy operator: {operator}"
            )
        actual, exists = cls.resolve_path(data, path)
        try:
            if operator == "exists":
                return exists
            if operator == "not_exists":
                return not exists
            if not exists:
                return False
            if operator == "eq":
                return actual == expected
            if operator == "ne":
                return actual != expected
            if operator == "gt":
                return actual > expected
            if operator == "gte":
                return actual >= expected
            if operator == "lt":
                return actual < expected
            if operator == "lte":
                return actual <= expected
            if operator == "in":
                return actual in expected
            if operator == "not_in":
                return actual not in expected
            if operator == "contains":
                return expected in actual
            if operator == "not_contains":
                return expected not in actual
            if operator == "starts_with":
                return isinstance(actual, str) and actual.startswith(expected)
            if operator == "ends_with":
                return isinstance(actual, str) and actual.endswith(expected)
        except (TypeError, ValueError, KeyError):
            return False
        return False
    @classmethod

    def evaluate(cls, conditions, data, mode="all"):
        if not conditions:
            return True
        if isinstance(conditions, Mapping):
            conditions = [conditions]
        if not isinstance(conditions, (list, tuple)):
            raise PolicyEvaluationError(
                "Conditions must be a mapping or list"
            )
        results = [
            cls.evaluate_one(condition, data)
            for condition in conditions
        ]
        if mode == "all":
            return all(results)
        if mode == "any":
            return any(results)
        raise PolicyEvaluationError(
            "Condition mode must be 'all' or 'any'"
        )


class PolicyEngine:
    """
    Deterministic policy evaluation.
    Security default:
        If no rule matches, the action is denied unless
        default_effect is explicitly configured as 'allow'.
    Explicit deny rules take precedence over allow rules.
    """

    def __init__(self, default_effect="deny"):
        default_effect = str(default_effect).lower()
        if default_effect not in ("allow", "deny"):
            raise ConfigurationError(
                "default_effect must be allow or deny"
            )
        self.default_effect = default_effect
        self._rules = {}
        self._lock = threading.RLock()
        self._revision = 0
        self._decisions = []
    @property

    def revision(self):
        with self._lock:
            return self._revision

    def add_rule(self, rule):
        if not isinstance(rule, PolicyRule):
            raise ConfigurationError(
                "add_rule requires a PolicyRule"
            )
        with self._lock:
            if rule.rule_id in self._rules:
                raise ConfigurationError(
                    f"Policy rule already exists: {rule.rule_id}"
                )
            self._rules[rule.rule_id] = rule
            self._revision += 1
        return rule

    def update_rule(self, rule):
        if not isinstance(rule, PolicyRule):
            raise ConfigurationError(
                "update_rule requires a PolicyRule"
            )
        with self._lock:
            if rule.rule_id not in self._rules:
                raise ConfigurationError(
                    f"Unknown policy rule: {rule.rule_id}"
                )
            self._rules[rule.rule_id] = rule
            self._revision += 1
        return rule

    def remove_rule(self, rule_id):
        with self._lock:
            if rule_id not in self._rules:
                return False
            del self._rules[rule_id]
            self._revision += 1
            return True

    def list_rules(self, include_disabled=False):
        with self._lock:
            rules = list(self._rules.values())
        if not include_disabled:
            rules = [rule for rule in rules if rule.enabled]
        rules.sort(key=lambda item: (item.priority, item.rule_id))
        return [rule.to_dict() for rule in rules]
    @staticmethod

    def _principal_matches(rule, principal):
        principal = principal or {}
        if rule.roles:
            principal_roles = principal.get("roles", [])
            if isinstance(principal_roles, str):
                principal_roles = [principal_roles]
            if (
                not isinstance(principal_roles, (list, tuple, set))
                or any(
                    not isinstance(role, str)
                    for role in principal_roles
                )
            ):
                raise ValidationError(
                    "Principal roles must contain only strings"
                )
            if not set(rule.roles).intersection(principal_roles):
                return False
        if rule.users:
            user_id = principal.get("user_id")
            if user_id not in rule.users:
                return False
        return True
    @staticmethod

    def _tool_matches(rule, tool_name):
        return not rule.tool_names or tool_name in rule.tool_names

    def evaluate(
        self,
        tool_name,
        arguments,
        principal=None,
        metadata=None,
    ):
        validate_identifier(tool_name, "tool name")
        evaluation_data = {
            "tool_name": tool_name,
            "arguments": normalize_json(dict(arguments or {})),
            "principal": normalize_json(dict(principal or {})),
            "metadata": normalize_json(dict(metadata or {})),
        }
        with self._lock:
            rules = sorted(
                (
                    rule for rule in self._rules.values()
                    if rule.enabled
                ),
                key=lambda item: (item.priority, item.rule_id),
            )
            revision = self._revision
        matched = []
        for rule in rules:
            if not self._tool_matches(rule, tool_name):
                continue
            if not self._principal_matches(rule, principal):
                continue
            condition_mode = (
                "any"
                if rule.conditions.get("mode") == "any"
                else "all"
            )
            conditions = rule.conditions.get(
                "conditions",
                rule.conditions,
            )
            if isinstance(conditions, Mapping) and "mode" in conditions:
                conditions = {
                    key: value
                    for key, value in conditions.items()
                    if key != "mode"
                }
            if not PolicyConditionEvaluator.evaluate(
                conditions,
                evaluation_data,
                mode=condition_mode,
            ):
                continue
            matched.append(rule)
        denied = [
            rule for rule in matched
            if rule.effect == "deny"
        ]
        approval_rules = [
            rule for rule in matched
            if rule.effect == "require_approval"
            or rule.require_approval
        ]
        explicit_allows = [
            rule for rule in matched
            if rule.effect == "allow"
        ]
        if denied:
            decision = PolicyDecision(
                allowed=False,
                effect="deny",
                reason="An explicit deny policy matched",
                matched_rule_ids=tuple(
                    rule.rule_id for rule in denied
                ),
                evaluated_at=utc_now().isoformat(),
                metadata={"policy_revision": revision},
            )
        elif approval_rules:
            decision = PolicyDecision(
                allowed=False,
                effect="require_approval",
                reason="The action requires human approval",
                matched_rule_ids=tuple(
                    rule.rule_id for rule in approval_rules
                ),
                requires_approval=True,
                evaluated_at=utc_now().isoformat(),
                metadata={"policy_revision": revision},
            )
        elif explicit_allows:
            decision = PolicyDecision(
                allowed=True,
                effect="allow",
                reason="An explicit allow policy matched",
                matched_rule_ids=tuple(
                    rule.rule_id for rule in explicit_allows
                ),
                evaluated_at=utc_now().isoformat(),
                metadata={"policy_revision": revision},
            )
        else:
            decision = PolicyDecision(
                allowed=self.default_effect == "allow",
                effect=self.default_effect,
                reason="No matching policy rule",
                evaluated_at=utc_now().isoformat(),
                metadata={"policy_revision": revision},
            )
        with self._lock:
            self._decisions.append(decision)
        return decision

    def enforce(self, tool_name, arguments, principal=None, metadata=None):
        decision = self.evaluate(
            tool_name=tool_name,
            arguments=arguments,
            principal=principal,
            metadata=metadata,
        )
        if not decision.allowed:
            rule_id = (
                decision.matched_rule_ids[0]
                if decision.matched_rule_ids
                else "default-deny"
            )
            raise PolicyViolation(
                rule_id,
                decision.reason,
            )
        return decision

    def decisions(self):
        with self._lock:
            return [item.to_dict() for item in self._decisions]

    def snapshot(self):
        with self._lock:
            return {
                "revision": self._revision,
                "default_effect": self.default_effect,
                "rule_count": len(self._rules),
                "decision_count": len(self._decisions),
                "rules": self.list_rules(include_disabled=True),
                "decisions": [
                    item.to_dict() for item in self._decisions
                ],
            }


class PolicyMiddleware(ToolMiddleware):
    """
    Connects PolicyEngine to ToolInterceptor.
    Principal data is read from ToolCallRequest.metadata:
        {
            "principal": {
                "user_id": "user_1",
                "roles": ["admin"]
            }
        }
    If principal is missing, the policy engine evaluates
    the call with an empty principal.
    """

    def __init__(self, policy_engine):
        if not isinstance(policy_engine, PolicyEngine):
            raise ConfigurationError(
                "PolicyMiddleware requires a PolicyEngine"
            )
        self.policy_engine = policy_engine

    def before_call(self, request, definition):
        metadata = dict(request.metadata or {})
        principal = metadata.get("principal", {})
        self.policy_engine.enforce(
            tool_name=request.tool_name,
            arguments=request.arguments,
            principal=principal,
            metadata=metadata,
        )
        return None
# ============================================================
# PART 4B: DETERMINISTIC ASSERTION ENGINE
# ============================================================
@dataclass(frozen=True)


class AssertionDefinition:
    assertion_id: str
    name: str
    source: str
    path: str
    operator: str
    expected: Any = None
    severity: str = "error"
    description: str = ""
    enabled: bool = True

    def __post_init__(self):
        validate_identifier(
            self.assertion_id,
            "assertion id",
        )
        allowed_sources = {
            "output",
            "state",
            "tool_calls",
            "context",
            "metadata",
        }
        if self.source not in allowed_sources:
            raise TestDefinitionError(
                f"Unsupported assertion source: {self.source}"
            )
        allowed_severities = {"error", "warning", "info"}
        if self.severity not in allowed_severities:
            raise TestDefinitionError(
                f"Unsupported severity: {self.severity}"
            )
        object.__setattr__(
            self,
            "expected",
            normalize_json(self.expected),
        )

    def to_dict(self):
        return {
            "assertion_id": self.assertion_id,
            "name": self.name,
            "source": self.source,
            "path": self.path,
            "operator": self.operator,
            "expected": safe_copy(self.expected),
            "severity": self.severity,
            "description": self.description,
            "enabled": self.enabled,
        }
@dataclass(frozen=True)


class AssertionResult:
    assertion_id: str
    name: str
    status: str
    passed: bool
    source: str
    path: str
    operator: str
    expected: Any = None
    actual: Any = None
    message: str = ""
    severity: str = "error"
    evaluated_at: str = None
    duration_seconds: float = 0.0

    def to_dict(self):
        return {
            "assertion_id": self.assertion_id,
            "name": self.name,
            "status": self.status,
            "passed": self.passed,
            "source": self.source,
            "path": self.path,
            "operator": self.operator,
            "expected": safe_copy(self.expected),
            "actual": safe_copy(self.actual),
            "message": self.message,
            "severity": self.severity,
            "evaluated_at": self.evaluated_at,
            "duration_seconds": self.duration_seconds,
        }
@dataclass(frozen=True)


class AssertionReport:
    report_id: str
    total: int
    passed: int
    failed: int
    skipped: int
    warning_failures: int
    error_failures: int
    results: tuple
    started_at: str
    finished_at: str
    duration_seconds: float
    @property

    def success(self):
        return self.error_failures == 0

    def to_dict(self):
        return {
            "report_id": self.report_id,
            "success": self.success,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "warning_failures": self.warning_failures,
            "error_failures": self.error_failures,
            "results": [
                result.to_dict()
                for result in self.results
            ],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
        }


class AssertionEvaluator:
    """
    Evaluates one deterministic assertion.
    Operators:
        eq, ne, gt, gte, lt, lte,
        in, not_in, contains, not_contains,
        exists, not_exists, truthy, falsy,
        is_type, length_eq, length_gt, length_lt,
        matches, fingerprint_eq
    """
    OPERATORS = {
        "eq",
        "ne",
        "gt",
        "gte",
        "lt",
        "lte",
        "in",
        "not_in",
        "contains",
        "not_contains",
        "exists",
        "not_exists",
        "truthy",
        "falsy",
        "is_type",
        "length_eq",
        "length_gt",
        "length_lt",
        "matches",
        "fingerprint_eq",
    }
    TYPE_NAMES = {
        "object": dict,
        "array": list,
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "null": type(None),
    }
    @classmethod

    def evaluate(cls, actual, exists, operator, expected):
        if operator not in cls.OPERATORS:
            raise TestDefinitionError(
                f"Unsupported assertion operator: {operator}"
            )
        if operator == "exists":
            return exists
        if operator == "not_exists":
            return not exists
        if not exists:
            return False
        try:
            if operator == "eq":
                return actual == expected
            if operator == "ne":
                return actual != expected
            if operator == "gt":
                return actual > expected
            if operator == "gte":
                return actual >= expected
            if operator == "lt":
                return actual < expected
            if operator == "lte":
                return actual <= expected
            if operator == "in":
                return actual in expected
            if operator == "not_in":
                return actual not in expected
            if operator == "contains":
                return expected in actual
            if operator == "not_contains":
                return expected not in actual
            if operator == "truthy":
                return bool(actual)
            if operator == "falsy":
                return not bool(actual)
            if operator == "is_type":
                expected_type = cls.TYPE_NAMES.get(expected)
                if expected_type is None:
                    raise TestDefinitionError(
                        f"Unknown assertion type: {expected}"
                    )
                if expected == "integer":
                    return (
                        isinstance(actual, int)
                        and not isinstance(actual, bool)
                    )
                if expected == "number":
                    return (
                        isinstance(actual, (int, float))
                        and not isinstance(actual, bool)
                    )
                return isinstance(actual, expected_type)
            if operator.startswith("length_"):
                actual_length = len(actual)
                if operator == "length_eq":
                    return actual_length == expected
                if operator == "length_gt":
                    return actual_length > expected
                if operator == "length_lt":
                    return actual_length < expected
            if operator == "matches":
                return (
                    isinstance(actual, str)
                    and re.search(expected, actual) is not None
                )
            if operator == "fingerprint_eq":
                return json_fingerprint(actual) == expected
        except (TypeError, ValueError, KeyError, AttributeError):
            return False
        return False


class AssertionEngine:
    """
    Executes assertion definitions against captured execution data.
    Expected execution data:
        {
            "output": {...},
            "state": {...},
            "tool_calls": [...],
            "context": {...},
            "metadata": {...}
        }
    An ExecutionContext can also be supplied directly.
    """

    def __init__(self):
        self._definitions = {}
        self._reports = []
        self._lock = threading.RLock()

    def add(self, assertion):
        if not isinstance(assertion, AssertionDefinition):
            raise TestDefinitionError(
                "AssertionEngine.add requires AssertionDefinition"
            )
        with self._lock:
            if assertion.assertion_id in self._definitions:
                raise TestDefinitionError(
                    f"Duplicate assertion ID: {assertion.assertion_id}"
                )
            self._definitions[assertion.assertion_id] = assertion
        return assertion

    def remove(self, assertion_id):
        with self._lock:
            return self._definitions.pop(assertion_id, None) is not None

    def clear(self):
        with self._lock:
            self._definitions.clear()

    def definitions(self, include_disabled=False):
        with self._lock:
            definitions = list(self._definitions.values())
        if not include_disabled:
            definitions = [
                item for item in definitions if item.enabled
            ]
        return [item.to_dict() for item in definitions]
    @staticmethod

    def _build_execution_data(execution):
        if isinstance(execution, ExecutionContext):
            state = execution.state.snapshot()
            return {
                "output": safe_copy(execution.output),
                "state": state,
                "tool_calls": [],
                "context": execution.snapshot(),
                "metadata": (
                    execution.metadata.snapshot()
                    if callable(
                        getattr(execution.metadata, "snapshot", None)
                    )
                    else {}
                ),
            }
        if not isinstance(execution, Mapping):
            raise TestDefinitionError(
                "Execution data must be a mapping or ExecutionContext"
            )
        normalized = normalize_json(dict(execution))
        return {
            "output": normalized.get("output", {}),
            "state": normalized.get("state", {}),
            "tool_calls": normalized.get("tool_calls", []),
            "context": normalized.get("context", {}),
            "metadata": normalized.get("metadata", {}),
        }

    def _evaluate_definition(self, definition, execution_data):
        started = time.monotonic()
        source_data = execution_data.get(
            definition.source,
            {},
        )
        actual, exists = PolicyConditionEvaluator.resolve_path(
            source_data,
            definition.path,
        )
        try:
            passed = AssertionEvaluator.evaluate(
                actual=actual,
                exists=exists,
                operator=definition.operator,
                expected=definition.expected,
            )
            if passed:
                status = "passed"
                message = "Assertion passed"
            else:
                status = "failed"
                message = (
                    f"Expected {definition.operator} "
                    f"{definition.expected!r}, got {actual!r}"
                    if exists
                    else f"Path '{definition.path}' does not exist"
                )
        except Exception as exc:
            passed = False
            status = "error"
            message = str(exc)
        duration = max(
            0.0,
            time.monotonic() - started,
        )
        return AssertionResult(
            assertion_id=definition.assertion_id,
            name=definition.name,
            status=status,
            passed=passed,
            source=definition.source,
            path=definition.path,
            operator=definition.operator,
            expected=definition.expected,
            actual=actual if exists else None,
            message=message,
            severity=definition.severity,
            evaluated_at=utc_now().isoformat(),
            duration_seconds=duration,
        )

    def run(self, execution, assertions=None):
        started_at = utc_now()
        started_monotonic = time.monotonic()
        execution_data = self._build_execution_data(execution)
        if assertions is None:
            with self._lock:
                selected = list(self._definitions.values())
        else:
            selected = list(assertions)
        results = []
        for definition in selected:
            if not isinstance(definition, AssertionDefinition):
                raise TestDefinitionError(
                    "All assertions must be AssertionDefinition instances"
                )
            if not definition.enabled:
                results.append(
                    AssertionResult(
                        assertion_id=definition.assertion_id,
                        name=definition.name,
                        status="skipped",
                        passed=False,
                        source=definition.source,
                        path=definition.path,
                        operator=definition.operator,
                        expected=definition.expected,
                        message="Assertion is disabled",
                        severity=definition.severity,
                        evaluated_at=utc_now().isoformat(),
                    )
                )
                continue
            results.append(
                self._evaluate_definition(
                    definition,
                    execution_data,
                )
            )
        passed = sum(
            1 for result in results
            if result.status == "passed"
        )
        failed = sum(
            1 for result in results
            if result.status in ("failed", "error")
        )
        skipped = sum(
            1 for result in results
            if result.status == "skipped"
        )
        warning_failures = sum(
            1 for result in results
            if not result.passed
            and result.status != "skipped"
            and result.severity == "warning"
        )
        error_failures = sum(
            1 for result in results
            if not result.passed
            and result.status != "skipped"
            and result.severity == "error"
        )
        finished_at = utc_now()
        report = AssertionReport(
            report_id=new_id("assert"),
            total=len(results),
            passed=passed,
            failed=failed,
            skipped=skipped,
            warning_failures=warning_failures,
            error_failures=error_failures,
            results=tuple(results),
            started_at=started_at.isoformat(),
            finished_at=finished_at.isoformat(),
            duration_seconds=max(
                0.0,
                time.monotonic() - started_monotonic,
            ),
        )
        with self._lock:
            self._reports.append(report)
        return report

    def reports(self):
        with self._lock:
            return [
                report.to_dict()
                for report in self._reports
            ]

    def latest_report(self):
        with self._lock:
            if not self._reports:
                return None
            return self._reports[-1].to_dict()

    def snapshot(self):
        with self._lock:
            return {
                "assertion_count": len(self._definitions),
                "report_count": len(self._reports),
                "definitions": self.definitions(
                    include_disabled=True
                ),
                "latest_report": (
                    self._reports[-1].to_dict()
                    if self._reports else None
                ),
            }
# ============================================================
# END OF PART 4
# ============================================================
# ============================================================
# PART 5A: ADVANCED FAILURE & CHAOS TESTING
# ============================================================


class ChaosInjectedFailure(ExecutionError):
    """Raised when a configured chaos fault interrupts execution."""

    def __init__(
        self,
        fault_type: str,
        rule_id: str,
        message: str,
        execution_phase: str,
    ):
        self.fault_type = fault_type
        self.rule_id = rule_id
        self.execution_phase = execution_phase
        super().__init__(
            f"Chaos fault '{fault_type}' from rule "
            f"'{rule_id}' during {execution_phase}: {message}"
        )
@dataclass(frozen=True)


class ChaosFaultRule:
    rule_id: str
    name: str
    fault_type: str
    tool_names: tuple[str, ...] = ()
    probability: float = 1.0
    max_triggers: int | None = None
    delay_seconds: float = 0.0
    exception_message: str = "Injected chaos failure"
    enabled: bool = True
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        require_non_empty_string(self.rule_id, "rule_id")
        require_non_empty_string(self.name, "name")
        require_non_empty_string(self.fault_type, "fault_type")
        supported = {
            "latency",
            "exception",
            "timeout_before",
            "timeout_after",
            "corrupt_output",
            "drop_output",
            "duplicate_signal",
        }
        if self.fault_type not in supported:
            raise ConfigurationError(
                f"Unsupported chaos fault type: {self.fault_type}"
            )
        if (
            isinstance(self.probability, bool)
            or not isinstance(self.probability, (int, float))
            or not math.isfinite(self.probability)
            or not 0.0 <= self.probability <= 1.0
        ):
            raise ConfigurationError(
                "probability must be finite and between 0 and 1"
            )
        if self.max_triggers is not None:
            if (
                isinstance(self.max_triggers, bool)
                or not isinstance(self.max_triggers, int)
                or self.max_triggers < 1
            ):
                raise ConfigurationError(
                    "max_triggers must be a positive integer or None"
                )
        if (
            isinstance(self.delay_seconds, bool)
            or not isinstance(self.delay_seconds, (int, float))
            or not math.isfinite(self.delay_seconds)
            or self.delay_seconds < 0
        ):
            raise ConfigurationError(
                "delay_seconds must be finite and non-negative"
            )
        if not isinstance(self.tool_names, tuple):
            raise ConfigurationError("tool_names must be a tuple")
        for name in self.tool_names:
            require_non_empty_string(name, "tool name")
        if not isinstance(self.exception_message, str):
            raise ConfigurationError(
                "exception_message must be a string"
            )
        if not isinstance(self.enabled, bool):
            raise ConfigurationError("enabled must be a boolean")
        if not isinstance(self.metadata, Mapping):
            raise ConfigurationError("metadata must be a mapping")

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "fault_type": self.fault_type,
            "tool_names": list(self.tool_names),
            "probability": self.probability,
            "max_triggers": self.max_triggers,
            "delay_seconds": self.delay_seconds,
            "exception_message": self.exception_message,
            "enabled": self.enabled,
            "metadata": safe_copy(dict(self.metadata)),
        }
@dataclass(frozen=True)


class ChaosDecision:
    triggered: bool
    rule_id: str | None
    fault_type: str | None
    tool_name: str
    call_id: str
    phase: str
    reason: str
    delay_seconds: float = 0.0
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self):
        return {
            "triggered": self.triggered,
            "rule_id": self.rule_id,
            "fault_type": self.fault_type,
            "tool_name": self.tool_name,
            "call_id": self.call_id,
            "phase": self.phase,
            "reason": self.reason,
            "delay_seconds": self.delay_seconds,
            "metadata": safe_copy(dict(self.metadata)),
        }
@dataclass(frozen=True)


class ChaosEvent:
    event_id: str
    rule_id: str
    fault_type: str
    tool_name: str
    call_id: str
    phase: str
    occurred_at: str
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self):
        return {
            "event_id": self.event_id,
            "rule_id": self.rule_id,
            "fault_type": self.fault_type,
            "tool_name": self.tool_name,
            "call_id": self.call_id,
            "phase": self.phase,
            "occurred_at": self.occurred_at,
            "details": safe_copy(dict(self.details)),
        }


class ChaosEngine:
    """
    Deterministic, rule-based fault injection engine.
    Faults are selected using call_id + rule_id. This makes a
    test reproducible when the same inputs are replayed.
    The engine does not independently execute tools. It returns
    decisions that an execution adapter can apply around a call.
    """

    def __init__(
        self,
        enabled: bool = True,
        seed: str = "agent-integrity",
        max_delay_seconds: float = 10.0,
        max_events: int = 10000,
    ):
        if not isinstance(enabled, bool):
            raise ConfigurationError("enabled must be a boolean")
        if not isinstance(seed, str) or not seed:
            raise ConfigurationError("seed must be a non-empty string")
        if (
            isinstance(max_delay_seconds, bool)
            or not isinstance(max_delay_seconds, (int, float))
            or not math.isfinite(max_delay_seconds)
            or max_delay_seconds < 0
        ):
            raise ConfigurationError(
                "max_delay_seconds must be finite and non-negative"
            )
        if (
            isinstance(max_events, bool)
            or not isinstance(max_events, int)
            or max_events < 1
        ):
            raise ConfigurationError(
                "max_events must be a positive integer"
            )
        self.enabled = enabled
        self.seed = seed
        self.max_delay_seconds = float(max_delay_seconds)
        self.max_events = max_events
        self._rules = {}
        self._trigger_counts = {}
        self._events = []
        self._lock = threading.RLock()

    def add_rule(self, rule: ChaosFaultRule):
        if not isinstance(rule, ChaosFaultRule):
            raise ValidationError("Expected ChaosFaultRule")
        with self._lock:
            if rule.rule_id in self._rules:
                raise ConfigurationError(
                    f"Chaos rule already exists: {rule.rule_id}"
                )
            if len(self._rules) >= 1000:
                raise ConfigurationError("Chaos rule limit reached")
            self._rules[rule.rule_id] = rule
            self._trigger_counts[rule.rule_id] = 0
        return rule

    def remove_rule(self, rule_id: str):
        with self._lock:
            if rule_id not in self._rules:
                return False
            del self._rules[rule_id]
            self._trigger_counts.pop(rule_id, None)
            return True

    def get_rule(self, rule_id: str):
        with self._lock:
            return self._rules.get(rule_id)

    def rules(self):
        with self._lock:
            return [
                rule.to_dict()
                for rule in self._rules.values()
            ]

    def set_enabled(self, enabled: bool):
        if not isinstance(enabled, bool):
            raise ValidationError("enabled must be a boolean")
        with self._lock:
            self.enabled = enabled

    def _matches_tool(
        self,
        rule: ChaosFaultRule,
        tool_name: str,
    ) -> bool:
        return (
            not rule.tool_names
            or tool_name in rule.tool_names
        )

    def _probability_matches(
        self,
        rule: ChaosFaultRule,
        call_id: str,
    ) -> bool:
        if rule.probability >= 1.0:
            return True
        if rule.probability <= 0.0:
            return False
        material = (
            f"{self.seed}:{rule.rule_id}:{call_id}"
        ).encode("utf-8")
        digest = hashlib.sha256(material).digest()
        number = int.from_bytes(digest[:8], "big")
        normalized = number / float(2**64)
        return normalized < rule.probability

    def _record_event(
        self,
        rule: ChaosFaultRule,
        tool_name: str,
        call_id: str,
        phase: str,
        details: Mapping[str, Any] | None = None,
    ):
        with self._lock:
            if len(self._events) >= self.max_events:
                raise ExecutionLimitExceeded(
                    "Chaos event capacity reached"
                )
            current_count = self._trigger_counts.get(
                rule.rule_id,
                0,
            )
            if (
                rule.max_triggers is not None
                and current_count >= rule.max_triggers
            ):
                return None
            trigger_number = current_count + 1
            event_details = dict(details or {})
            event_details["trigger_number"] = trigger_number
            event = ChaosEvent(
                event_id=new_id("chaos"),
                rule_id=rule.rule_id,
                fault_type=rule.fault_type,
                tool_name=tool_name,
                call_id=call_id,
                phase=phase,
                occurred_at=utc_timestamp(),
                details=event_details,
            )
            self._events.append(event)
            self._trigger_counts[rule.rule_id] = trigger_number
            return event

    def evaluate(
        self,
        tool_name: str,
        call_id: str,
        phase: str = "before",
    ) -> ChaosDecision:
        require_non_empty_string(tool_name, "tool_name")
        require_non_empty_string(call_id, "call_id")
        if phase not in {"before", "after"}:
            raise ValidationError(
                "phase must be 'before' or 'after'"
            )
        with self._lock:
            if not self.enabled:
                return ChaosDecision(
                    False, None, None, tool_name,
                    call_id, phase, "Chaos engine disabled"
                )
            candidates = list(self._rules.values())
        for rule in candidates:
            if not rule.enabled:
                continue
            if not self._matches_tool(rule, tool_name):
                continue
            expected_phase = (
                "before"
                if rule.fault_type in {
                    "latency",
                    "exception",
                    "timeout_before",
                }
                else "after"
            )
            if phase != expected_phase:
                continue
            if not self._probability_matches(rule, call_id):
                continue
            delay = min(
                rule.delay_seconds,
                self.max_delay_seconds,
            )
            event = self._record_event(
                rule,
                tool_name,
                call_id,
                phase,
                {
                    "configured_probability": rule.probability,
                },
            )
            # Another concurrent call may have reserved the final slot.
            if event is None:
                continue
            return ChaosDecision(
                triggered=True,
                rule_id=rule.rule_id,
                fault_type=rule.fault_type,
                tool_name=tool_name,
                call_id=call_id,
                phase=phase,
                reason=rule.exception_message,
                delay_seconds=delay,
                metadata=dict(rule.metadata),
            )
        return ChaosDecision(
            False,
            None,
            None,
            tool_name,
            call_id,
            phase,
            "No matching chaos rule",
        )

    def apply_before(
        self,
        tool_name: str,
        call_id: str,
    ) -> ChaosDecision:
        decision = self.evaluate(
            tool_name,
            call_id,
            phase="before",
        )
        if not decision.triggered:
            return decision
        if decision.fault_type == "latency":
            if decision.delay_seconds > 0:
                time.sleep(decision.delay_seconds)
        elif decision.fault_type == "exception":
            raise ChaosInjectedFailure(
                decision.fault_type,
                decision.rule_id,
                decision.reason,
                "before",
            )
        elif decision.fault_type == "timeout_before":
            raise ChaosInjectedFailure(
                decision.fault_type,
                decision.rule_id,
                "Simulated timeout before tool execution",
                "before",
            )
        return decision

    def apply_after(
        self,
        tool_name: str,
        call_id: str,
        output: Any,
    ):
        decision = self.evaluate(
            tool_name,
            call_id,
            phase="after",
        )
        if not decision.triggered:
            return output, decision
        fault_type = decision.fault_type
        if fault_type == "timeout_after":
            raise ChaosInjectedFailure(
                fault_type,
                decision.rule_id,
                "Tool may have executed, but response timed out",
                "after",
            )
        if fault_type == "drop_output":
            return None, decision
        if fault_type == "duplicate_signal":
            # Signals a duplicate-execution scenario.
            # Does NOT execute the tool twice.
            return output, decision
        if fault_type == "corrupt_output":
            if isinstance(output, dict):
                corrupted = safe_copy(output)
                corrupted["_chaos_corrupted"] = True
                corrupted["_chaos_rule_id"] = decision.rule_id
                return corrupted, decision
            return {
                "original_output": safe_copy(output),
                "_chaos_corrupted": True,
                "_chaos_rule_id": decision.rule_id,
            }, decision
        return output, decision

    def events(self, limit: int | None = None):
        with self._lock:
            items = list(self._events)
        if limit is not None:
            if limit < 0:
                raise ValidationError("limit cannot be negative")
            items = items[-limit:] if limit else []
        return [event.to_dict() for event in items]

    def trigger_counts(self):
        with self._lock:
            return dict(self._trigger_counts)

    def reset(self, clear_events: bool = True):
        with self._lock:
            for rule_id in self._trigger_counts:
                self._trigger_counts[rule_id] = 0
            if clear_events:
                self._events.clear()

    def snapshot(self):
        with self._lock:
            return {
                "enabled": self.enabled,
                "seed": self.seed,
                "rule_count": len(self._rules),
                "event_count": len(self._events),
                "rules": [
                    rule.to_dict()
                    for rule in self._rules.values()
                ],
                "trigger_counts": dict(self._trigger_counts),
                "events": [
                    event.to_dict()
                    for event in self._events
                ],
            }
# ============================================================
# PART 5B: RETRIES, IDEMPOTENCY & RECOVERY VERIFICATION
# ============================================================
@dataclass(frozen=True)


class RetryPolicy:
    max_attempts: int = 3
    initial_delay_seconds: float = 0.25
    backoff_multiplier: float = 2.0
    max_delay_seconds: float = 5.0
    jitter_ratio: float = 0.0
    retry_on: tuple[type[BaseException], ...] = (Exception,)
    retry_uncertain_operations: bool = False

    def __post_init__(self):
        if (
            isinstance(self.max_attempts, bool)
            or not isinstance(self.max_attempts, int)
            or self.max_attempts < 1
        ):
            raise ConfigurationError(
                "max_attempts must be a positive integer"
            )
        numeric_fields = (
            ("initial_delay_seconds", self.initial_delay_seconds, 0),
            ("backoff_multiplier", self.backoff_multiplier, 1),
            ("max_delay_seconds", self.max_delay_seconds, 0),
            ("jitter_ratio", self.jitter_ratio, 0),
        )
        for name, value, minimum in numeric_fields:
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < minimum
            ):
                raise ConfigurationError(
                    f"{name} must be a finite number >= {minimum}"
                )
        if self.jitter_ratio > 1:
            raise ConfigurationError(
                "jitter_ratio must be between 0 and 1"
            )
        if not isinstance(self.retry_uncertain_operations, bool):
            raise ConfigurationError(
                "retry_uncertain_operations must be a boolean"
            )
        if not isinstance(self.retry_on, tuple):
            raise ConfigurationError("retry_on must be a tuple")
        if not self.retry_on:
            raise ConfigurationError("retry_on cannot be empty")
        for exception_type in self.retry_on:
            if not isinstance(exception_type, type) or not issubclass(
                exception_type, BaseException
            ):
                raise ConfigurationError(
                    "retry_on entries must be exception classes"
                )

    def delay_for_attempt(self, failed_attempt: int, rng=None):
        if (
            isinstance(failed_attempt, bool)
            or not isinstance(failed_attempt, int)
            or failed_attempt < 1
        ):
            raise ValidationError(
                "failed_attempt must be a positive integer"
            )
        delay = self.initial_delay_seconds * (
            self.backoff_multiplier ** (failed_attempt - 1)
        )
        delay = min(delay, self.max_delay_seconds)
        if self.jitter_ratio:
            rng = rng or random
            spread = delay * self.jitter_ratio
            delay = rng.uniform(
                max(0.0, delay - spread),
                delay + spread,
            )
        return min(delay, self.max_delay_seconds)
@dataclass(frozen=True)


class RetryAttempt:
    attempt_number: int
    started_at: str
    finished_at: str
    success: bool
    error: str | None = None
    delay_before_next: float = 0.0
    duration_seconds: float = 0.0

    def to_dict(self):
        return {
            "attempt_number": self.attempt_number,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "success": self.success,
            "error": self.error,
            "delay_before_next": self.delay_before_next,
            "duration_seconds": self.duration_seconds,
        }
@dataclass(frozen=True)


class RetryResult:
    success: bool
    output: Any
    attempts: int
    records: tuple[RetryAttempt, ...]
    final_error: str | None
    total_duration_seconds: float
    retry_exhausted: bool = False
    uncertain: bool = False

    def to_dict(self):
        return {
            "success": self.success,
            "output": safe_copy(self.output),
            "attempts": self.attempts,
            "records": [item.to_dict() for item in self.records],
            "final_error": self.final_error,
            "total_duration_seconds": self.total_duration_seconds,
            "retry_exhausted": self.retry_exhausted,
            "uncertain": self.uncertain,
        }


class RetryExecutor:
    """Executes an operation with bounded retries and backoff."""

    def __init__(
        self,
        policy: RetryPolicy | None = None,
        seed: int | None = None,
    ):
        self.policy = policy or RetryPolicy()
        self._rng = random.Random(seed)
        self._lock = threading.RLock()
        self._history: list[RetryResult] = []
    @staticmethod

    def _is_uncertain(error: BaseException) -> bool:
        """
        Determines whether an operation may have committed
        an external side effect before failing.
        """
        if bool(
            getattr(
                error,
                "execution_may_have_committed",
                False,
            )
        ):
            return True
        if isinstance(error, ChaosInjectedFailure):
            return error.execution_phase == "after"
        return False
    @staticmethod

    def _is_retryable(
        error: Exception,
        policy: RetryPolicy,
        uncertain: bool,
    ) -> bool:
        """
        Determines whether a failed operation can be retried.
        Uncertain operations require:
        1. An explicitly retry-safe tool.
        2. retry_uncertain_operations=True.
        Generic uncertain exceptions are never retried.
        """
        policy_allows_retry = isinstance(
            error,
            policy.retry_on,
        )
        if not policy_allows_retry:
            return False
        if isinstance(error, ToolCallFailed):
            if uncertain:
                return (
                    error.retryable
                    and policy.retry_uncertain_operations
                )
            return error.retryable
        # Unknown uncertain failures are never automatically retried.
        if uncertain:
            return False
        return True

    def execute(
        self,
        operation: Callable[[], Any],
        operation_name: str = "operation",
        policy: RetryPolicy | None = None,
    ) -> RetryResult:
        require_callable(operation, "operation")
        require_non_empty_string(
            operation_name,
            "operation_name",
        )
        active_policy = policy or self.policy
        started = monotonic_timestamp()
        records: list[RetryAttempt] = []
        output = None
        final_error = None
        success = False
        uncertain = False
        for attempt_number in range(
            1,
            active_policy.max_attempts + 1,
        ):
            attempt_started = utc_timestamp()
            attempt_clock = monotonic_timestamp()
            try:
                output = operation()
                attempt_duration = elapsed_time(
                    attempt_clock
                )
                records.append(
                    RetryAttempt(
                        attempt_number=attempt_number,
                        started_at=attempt_started,
                        finished_at=utc_timestamp(),
                        success=True,
                        duration_seconds=attempt_duration,
                    )
                )
                success = True
                final_error = None
                uncertain = False
                break
            except Exception as error:
                attempt_duration = elapsed_time(
                    attempt_clock
                )
                final_error = (
                    f"{type(error).__name__}: {error}"
                )
                uncertain = self._is_uncertain(error)
                retryable = self._is_retryable(
                    error=error,
                    policy=active_policy,
                    uncertain=uncertain,
                )
                has_attempts_left = (
                    attempt_number
                    < active_policy.max_attempts
                )
                should_retry = (
                    retryable
                    and has_attempts_left
                )
                delay = (
                    active_policy.delay_for_attempt(
                        attempt_number,
                        self._rng,
                    )
                    if should_retry
                    else 0.0
                )
                records.append(
                    RetryAttempt(
                        attempt_number=attempt_number,
                        started_at=attempt_started,
                        finished_at=utc_timestamp(),
                        success=False,
                        error=final_error,
                        delay_before_next=delay,
                        duration_seconds=attempt_duration,
                    )
                )
                if not should_retry:
                    break
                if delay > 0:
                    time.sleep(delay)
        result = RetryResult(
            success=success,
            output=output,
            attempts=len(records),
            records=tuple(records),
            final_error=final_error,
            total_duration_seconds=elapsed_time(
                started
            ),
            retry_exhausted=(
                not success
                and not uncertain
                and len(records) >= active_policy.max_attempts
                and final_error is not None
            ),
            uncertain=uncertain,
        )
        with self._lock:
            self._history.append(result)
        return result

    def history(
        self,
        limit: int | None = None,
    ):
        with self._lock:
            items = list(self._history)
        if limit is not None:
            if limit < 0:
                raise ValidationError(
                    "limit cannot be negative"
                )
            items = items[-limit:] if limit else []
        return [
            item.to_dict()
            for item in items
        ]

    def snapshot(self):
        with self._lock:
            return {
                "history_count": len(self._history),
                "history": [
                    item.to_dict()
                    for item in self._history
                ],
            }
# ------------------------------------------------------------
# IDEMPOTENCY
# ------------------------------------------------------------


class IdempotencyError(AgentIntegrityError):
    pass


class IdempotencyConflict(IdempotencyError):
    pass


class IdempotencyInProgress(IdempotencyError):
    pass


class IdempotencyUncertain(IdempotencyError):
    """Raised when an operation may have committed."""

    def __init__(
        self,
        message: str,
        key: str | None = None,
        original_error: BaseException | None = None,
    ):
        self.key = key
        self.original_error = original_error
        # Inform RetryExecutor that execution may have committed.
        self.execution_may_have_committed = True
        # An uncertain operation must not be retried blindly.
        self.retryable = False
        super().__init__(message)
@dataclass(frozen=True)


class IdempotencyResult:
    key: str
    status: str
    output: Any = None
    replayed: bool = False
    fingerprint: str | None = None
    error: str | None = None

    def to_dict(self):
        return {
            "key": self.key,
            "status": self.status,
            "output": safe_copy(self.output),
            "replayed": self.replayed,
            "fingerprint": self.fingerprint,
            "error": self.error,
        }


class IdempotencyStore:
    """
    Thread-safe in-memory idempotency coordinator.
    States:
      running   - an operation is currently executing
      completed - result can be safely replayed
      failed    - operation failed before a confirmed commit
      uncertain - operation may have committed; automatic retry blocked
    This store is process-local. Production deployment will require
    durable shared storage and atomic database transactions.
    """

    def __init__(self, max_records: int = 100000):
        if (
            isinstance(max_records, bool)
            or not isinstance(max_records, int)
            or max_records < 1
        ):
            raise ConfigurationError(
                "max_records must be a positive integer"
            )
        self.max_records = max_records
        self._records: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
    @staticmethod

    def _fingerprint(arguments: Any):
        return object_fingerprint(arguments)
    @staticmethod

    def _may_have_committed(error: BaseException) -> bool:
        if isinstance(error, IdempotencyUncertain):
            return True
        if bool(
            getattr(
                error,
                "execution_may_have_committed",
                False,
            )
        ):
            return True
        if isinstance(error, ChaosInjectedFailure):
            return error.execution_phase == "after"
        return False

    def execute_once(
        self,
        key: str,
        arguments: Any,
        operation: Callable[[], Any],
        wait_timeout: float = 10.0,
    ) -> IdempotencyResult:
        require_non_empty_string(key, "idempotency key")
        require_callable(operation, "operation")
        if (
            isinstance(wait_timeout, bool)
            or not isinstance(wait_timeout, (int, float))
            or not math.isfinite(wait_timeout)
            or wait_timeout < 0
        ):
            raise ValidationError(
                "wait_timeout must be a finite non-negative number"
            )
        fingerprint = self._fingerprint(arguments)
        deadline = monotonic_timestamp() + wait_timeout
        while True:
            with self._condition:
                record = self._records.get(key)
                if record is not None:
                    if record["fingerprint"] != fingerprint:
                        raise IdempotencyConflict(
                            f"Idempotency key '{key}' was reused "
                            "with different arguments"
                        )
                    status = record["status"]
                    if status == "completed":
                        return IdempotencyResult(
                            key=key,
                            status="completed",
                            output=safe_copy(record["output"]),
                            replayed=True,
                            fingerprint=fingerprint,
                        )
                    if status == "uncertain":
                        raise IdempotencyUncertain(
                            f"Operation '{key}' may have committed. "
                            "Manual reconciliation is required."
                        )
                    if status == "running":
                        remaining = (
                            deadline - monotonic_timestamp()
                        )
                        if remaining <= 0:
                            raise IdempotencyInProgress(
                                f"Operation '{key}' is still running"
                            )
                        self._condition.wait(timeout=remaining)
                        continue
                    if status == "failed":
                        record["status"] = "running"
                        record["error"] = None
                        record["started_at"] = utc_timestamp()
                        record["attempts"] += 1
                        break
                else:
                    if len(self._records) >= self.max_records:
                        raise ExecutionLimitExceeded(
                            "Idempotency record capacity reached"
                        )
                    self._records[key] = {
                        "key": key,
                        "fingerprint": fingerprint,
                        "status": "running",
                        "output": None,
                        "error": None,
                        "attempts": 1,
                        "started_at": utc_timestamp(),
                        "finished_at": None,
                    }
                    break
        operation_returned = False
        try:
            output = operation()
            operation_returned = True
            # Validate JSON compatibility before committing.
            # Both operations happen before changing the record.
            stored_output = normalize_json(output)
            output_fingerprint = json_fingerprint(stored_output)
            # Prepare the returned result before committing state.
            prepared_output = safe_copy(stored_output)
            with self._condition:
                record = self._records.get(key)
                if record is None or record.get("status") != "running":
                    raise IdempotencyError(
                        f"Operation '{key}' lost its running state"
                    )
                # Commit only after all output validation succeeds.
                record["status"] = "completed"
                record["output"] = stored_output
                record["output_fingerprint"] = output_fingerprint
                record["error"] = None
                record["finished_at"] = utc_timestamp()
                self._condition.notify_all()
            return IdempotencyResult(
                key=key,
                status="completed",
                output=prepared_output,
                replayed=False,
                fingerprint=fingerprint,
            )
        except BaseException as error:
            # The operation returned successfully. If serialization,
            # fingerprinting or result preparation now fails, the
            # external side effect may already have committed.
            uncertain = (
                operation_returned
                or self._may_have_committed(error)
            )
            with self._condition:
                record = self._records[key]
                record["status"] = (
                    "uncertain" if uncertain else "failed"
                )
                record["error"] = (
                    f"{type(error).__name__}: {error}"
                )
                record["finished_at"] = utc_timestamp()
                self._condition.notify_all()
            if uncertain:
                raise IdempotencyUncertain(
                    message=(
                        f"Operation '{key}' may have committed. "
                        f"Original error: {error}. "
                        "Manual reconciliation is required."
                    ),
                    key=key,
                    original_error=error,
                ) from error
            raise

    def resolve_uncertain(
        self,
        key: str,
        committed: bool,
        output: Any = None,
    ):
        """
        Resolve an uncertain operation after external reconciliation.
        committed=True:
            External system confirms the operation committed.
            Store the confirmed output and mark completed.
        committed=False:
            External system confirms no side effect occurred.
            Mark failed, allowing a controlled retry.
        All validation and serialization are performed before
        mutating the stored record.
        """
        require_non_empty_string(key, "idempotency key")
        if not isinstance(committed, bool):
            raise ValidationError(
                "committed must be a boolean"
            )
        # Prepare output before touching stored state.
        stored_output = safe_copy(output) if committed else None
        # Prepare fingerprint before touching stored state.
        output_fingerprint = (
            json_fingerprint(stored_output)
            if committed
            else None
        )
        with self._condition:
            record = self._records.get(key)
            if record is None:
                raise ValidationError(
                    f"Unknown idempotency key: {key}"
                )
            if record["status"] != "uncertain":
                raise ValidationError(
                    "Only uncertain operations can be resolved"
                )
            # Read existing history without mutating the record.
            existing_history = record.get(
                "resolution_history",
                [],
            )
            if not isinstance(existing_history, list):
                raise IdempotencyError(
                    "Invalid resolution history"
                )
            # Prepare all new values before committing changes.
            previous_status = record["status"]
            if committed:
                resulting_status = "completed"
                decision = "confirmed_committed"
            else:
                resulting_status = "failed"
                decision = "confirmed_not_committed"
            resolved_at = utc_timestamp()
            current_resolution_count = record.get(
                "resolution_count",
                0,
            )
            if (
                isinstance(current_resolution_count, bool)
                or not isinstance(current_resolution_count, int)
                or current_resolution_count < 0
            ):
                raise IdempotencyError(
                    "Invalid resolution count"
                )
            new_resolution_count = current_resolution_count + 1
            history_entry = {
                "decision": decision,
                "previous_status": previous_status,
                "resulting_status": resulting_status,
                "resolved_at": resolved_at,
                "output_fingerprint": output_fingerprint,
            }
            # Create a new history list instead of modifying
            # the existing list in-place.
            new_history = list(existing_history)
            new_history.append(history_entry)
            # ------------------------------------------------
            # COMMIT: all potentially failing validation and
            # serialization work has completed.
            # ------------------------------------------------
            updated_record = dict(record)
            updated_record["output"] = stored_output
            updated_record["status"] = resulting_status
            updated_record["error"] = None
            updated_record["finished_at"] = resolved_at
            updated_record["last_resolution_at"] = resolved_at
            updated_record["resolution_count"] = new_resolution_count
            updated_record["resolution_history"] = new_history
            # Prepare return value before replacing stored record.
            result = safe_copy(updated_record)
            self._records[key] = updated_record
            self._condition.notify_all()
            return result

    def get(self, key: str):
        with self._lock:
            record = self._records.get(key)
            if record is None:
                return None
            return safe_copy(record)

    def records(self, status: str | None = None):
        with self._lock:
            items = list(self._records.values())
        if status is not None:
            items = [
                item for item in items
                if item["status"] == status
            ]
        return [safe_copy(item) for item in items]

    def snapshot(self):
        with self._condition:
            records = [
                safe_copy(item)
                for item in self._records.values()
            ]
        counts = {
            "running": 0,
            "completed": 0,
            "failed": 0,
            "uncertain": 0,
        }
        for record in records:
            status = record["status"]
            counts[status] = counts.get(status, 0) + 1
        return {
            "record_count": len(records),
            "status_counts": counts,
            "records": records,
        }
# ------------------------------------------------------------
# RECOVERY VERIFICATION
# ------------------------------------------------------------
@dataclass(frozen=True)


class RecoveryCheck:
    check_id: str
    name: str
    predicate: Callable[[Mapping[str, Any]], bool]
    description: str = ""
    required: bool = True

    def __post_init__(self):
        require_non_empty_string(self.check_id, "check_id")
        require_non_empty_string(self.name, "name")
        require_callable(self.predicate, "predicate")
@dataclass(frozen=True)


class RecoveryCheckResult:
    check_id: str
    name: str
    passed: bool
    required: bool
    message: str
    evaluated_at: str

    def to_dict(self):
        return {
            "check_id": self.check_id,
            "name": self.name,
            "passed": self.passed,
            "required": self.required,
            "message": self.message,
            "evaluated_at": self.evaluated_at,
        }
@dataclass(frozen=True)


class RecoveryReport:
    report_id: str
    success: bool
    total: int
    passed: int
    failed: int
    required_failures: int
    results: tuple[RecoveryCheckResult, ...]
    started_at: str
    finished_at: str
    duration_seconds: float

    def to_dict(self):
        return {
            "report_id": self.report_id,
            "success": self.success,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "required_failures": self.required_failures,
            "results": [
                result.to_dict()
                for result in self.results
            ],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
        }


class RecoveryVerifier:
    """
    Evaluates whether a system snapshot satisfies recovery conditions.
    A recovery check receives the complete snapshot and returns bool.
    """

    def __init__(self):
        self._checks: dict[str, RecoveryCheck] = {}
        self._reports: list[RecoveryReport] = []
        self._lock = threading.RLock()

    def add_check(self, check: RecoveryCheck):
        if not isinstance(check, RecoveryCheck):
            raise ValidationError("Expected RecoveryCheck")
        with self._lock:
            if check.check_id in self._checks:
                raise ConfigurationError(
                    f"Recovery check already exists: {check.check_id}"
                )
            self._checks[check.check_id] = check
        return check

    def remove_check(self, check_id: str):
        with self._lock:
            return self._checks.pop(check_id, None) is not None

    def run(
        self,
        snapshot: Mapping[str, Any],
    ) -> RecoveryReport:
        require_mapping(snapshot, "snapshot")
        started_clock = monotonic_timestamp()
        started_at = utc_timestamp()
        with self._lock:
            checks = list(self._checks.values())
        results = []
        for check in checks:
            try:
                passed = bool(check.predicate(snapshot))
                message = (
                    "Recovery condition satisfied"
                    if passed
                    else "Recovery condition not satisfied"
                )
            except Exception as error:
                passed = False
                message = (
                    f"Check raised {type(error).__name__}: {error}"
                )
            results.append(
                RecoveryCheckResult(
                    check_id=check.check_id,
                    name=check.name,
                    passed=passed,
                    required=check.required,
                    message=message,
                    evaluated_at=utc_timestamp(),
                )
            )
        total = len(results)
        passed_count = sum(item.passed for item in results)
        failed_count = total - passed_count
        required_failures = sum(
            not item.passed and item.required
            for item in results
        )
        report = RecoveryReport(
            report_id=new_id("recovery"),
            success=(required_failures == 0),
            total=total,
            passed=passed_count,
            failed=failed_count,
            required_failures=required_failures,
            results=tuple(results),
            started_at=started_at,
            finished_at=utc_timestamp(),
            duration_seconds=elapsed_time(started_clock),
        )
        with self._lock:
            self._reports.append(report)
        return report

    def reports(self, limit: int | None = None):
        with self._lock:
            items = list(self._reports)
        if limit is not None:
            if limit < 0:
                raise ValidationError("limit cannot be negative")
            items = items[-limit:] if limit else []
        return [item.to_dict() for item in items]

    def snapshot(self):
        with self._lock:
            return {
                "check_count": len(self._checks),
                "report_count": len(self._reports),
                "checks": [
                    {
                        "check_id": item.check_id,
                        "name": item.name,
                        "description": item.description,
                        "required": item.required,
                    }
                    for item in self._checks.values()
                ],
                "reports": [
                    item.to_dict()
                    for item in self._reports
                ],
            }
# ============================================================
# PART 5C: RESILIENT TOOL EXECUTION PIPELINE
# ============================================================


class ToolCallFailed(ExecutionError):

    def __init__(
        self,
        tool_name: str,
        reason: str,
        execution_may_have_committed: bool = False,
        retryable: bool = False,
        failure_phase: str = None,
    ):
        self.tool_name = tool_name
        self.reason = reason
        self.execution_may_have_committed = (
            execution_may_have_committed
        )
        self.retryable = retryable
        self.failure_phase = failure_phase
        super().__init__(
            f"Tool '{tool_name}' failed: {reason}"
        )
@dataclass(frozen=True)


class ResilientExecutionReport:
    execution_id: str
    tool_name: str
    success: bool
    output: Any
    attempts: int
    idempotency_key: str | None
    idempotency_replayed: bool
    uncertain: bool
    retry_exhausted: bool
    final_error: str | None
    retry_records: tuple[RetryAttempt, ...]
    started_at: str
    finished_at: str
    duration_seconds: float

    def to_dict(self):
        return {
            "execution_id": self.execution_id,
            "tool_name": self.tool_name,
            "success": self.success,
            "output": safe_copy(self.output),
            "attempts": self.attempts,
            "idempotency_key": self.idempotency_key,
            "idempotency_replayed": self.idempotency_replayed,
            "uncertain": self.uncertain,
            "retry_exhausted": self.retry_exhausted,
            "final_error": self.final_error,
            "retry_records": [
                record.to_dict()
                for record in self.retry_records
            ],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
        }


class ResilientToolExecutor:
    """
    Combines:
      - Existing ToolInterceptor
      - ChaosEngine
      - RetryExecutor
      - IdempotencyStore
    Each retry receives a new chaos call ID.
    Idempotency keys remain stable across retries.
    An after-execution timeout is treated as uncertain and
    is never automatically retried by the default policy.
    """

    def __init__(
        self,
        interceptor: ToolInterceptor,
        chaos_engine: ChaosEngine | None = None,
        retry_executor: RetryExecutor | None = None,
        idempotency_store: IdempotencyStore | None = None,
    ):
        if not isinstance(interceptor, ToolInterceptor):
            raise ValidationError(
                "interceptor must be a ToolInterceptor"
            )
        self.interceptor = interceptor
        self.chaos_engine = chaos_engine or ChaosEngine(
            enabled=False
        )
        self.retry_executor = (
            retry_executor or RetryExecutor()
        )
        self.idempotency_store = (
            idempotency_store or IdempotencyStore()
        )
        self._history: list[ResilientExecutionReport] = []
        self._lock = threading.RLock()

    def _execute_attempt(
        self,
        request: ToolCallRequest,
    ):
        tool_name = request.tool_name
        call_id = new_id("attempt")
        # Phase 1: faults before tool execution.
        self.chaos_engine.apply_before(
            tool_name,
            call_id,
        )
        # Phase 2: execute through interceptor.
        result = self.interceptor.execute(request)
        if not result.success:
            raise ToolCallFailed(
                tool_name=tool_name,
                reason=str(
                    result.error or "Unknown tool failure"
                ),
                execution_may_have_committed=(
                    result.execution_may_have_committed
                ),
                retryable=result.retryable,
                failure_phase=result.failure_phase,
            )
        # Phase 3: faults after tool execution.
        try:
            output, decision = self.chaos_engine.apply_after(
                tool_name,
                call_id,
                result.output,
            )
        except Exception as error:
            # Tool execution has already returned. Post-execution
            # failures must be treated as potentially committed.
            raise ToolCallFailed(
                tool_name=tool_name,
                reason=(
                    "Post-execution chaos/evidence processing failed: "
                    f"{type(error).__name__}: {error}"
                ),
                execution_may_have_committed=True,
                retryable=False,
                failure_phase="post_execution",
            ) from error
        return {
            "success": True,
            "output": safe_copy(output),
            "tool_name": tool_name,
            "call_id": call_id,
            "handler_started": result.handler_started,
            "chaos_triggered": decision.triggered,
            "chaos_fault_type": decision.fault_type,
        }

    def execute(
        self,
        request: ToolCallRequest,
        idempotency_key: str | None = None,
        retry_policy: RetryPolicy | None = None,
    ) -> ResilientExecutionReport:
        if not isinstance(request, ToolCallRequest):
            raise ValidationError(
                "request must be a ToolCallRequest"
            )
        if idempotency_key is not None:
            require_non_empty_string(
                idempotency_key,
                "idempotency_key",
            )
        execution_id = new_id("resilient")
        started_at = utc_timestamp()
        started_clock = monotonic_timestamp()
        idempotency_replayed = False
        idempotency_result = None

        def operation():
            nonlocal idempotency_replayed
            nonlocal idempotency_result
            if idempotency_key is None:
                return self._execute_attempt(request)
            idempotency_result = (
                self.idempotency_store.execute_once(
                    key=idempotency_key,
                    arguments={
                        "tool_name": request.tool_name,
                        "arguments": request.arguments,
                    },
                    operation=lambda: self._execute_attempt(
                        request
                    ),
                )
            )
            idempotency_replayed = (
                idempotency_result.replayed
            )
            return idempotency_result.output
        active_policy = retry_policy or self.retry_executor.policy
        # A default retry policy must not repeat an operation
        # whose external side effect may already have committed.
        retry_result = self.retry_executor.execute(
            operation=operation,
            operation_name=request.tool_name,
            policy=active_policy,
        )
        final_output = (
            retry_result.output.get("output")
            if retry_result.success
            and isinstance(retry_result.output, Mapping)
            else None
        )
        report = ResilientExecutionReport(
            execution_id=execution_id,
            tool_name=request.tool_name,
            success=retry_result.success,
            output=final_output,
            attempts=retry_result.attempts,
            idempotency_key=idempotency_key,
            idempotency_replayed=idempotency_replayed,
            uncertain=retry_result.uncertain,
            retry_exhausted=retry_result.retry_exhausted,
            final_error=retry_result.final_error,
            retry_records=retry_result.records,
            started_at=started_at,
            finished_at=utc_timestamp(),
            duration_seconds=elapsed_time(started_clock),
        )
        with self._lock:
            self._history.append(report)
        return report

    def history(self, limit: int | None = None):
        with self._lock:
            items = list(self._history)
        if limit is not None:
            if limit < 0:
                raise ValidationError("limit cannot be negative")
            items = items[-limit:] if limit else []
        return [item.to_dict() for item in items]

    def snapshot(self):
        with self._lock:
            return {
                "execution_count": len(self._history),
                "successful": sum(
                    item.success for item in self._history
                ),
                "failed": sum(
                    not item.success for item in self._history
                ),
                "uncertain": sum(
                    item.uncertain for item in self._history
                ),
                "executions": [
                    item.to_dict()
                    for item in self._history
                ],
                "chaos": self.chaos_engine.snapshot(),
                "idempotency": self.idempotency_store.snapshot(),
                "retries": self.retry_executor.snapshot(),
            }
@dataclass(frozen=True)


class ExecutionTimeoutReport:
    execution_id: str
    tool_name: str
    success: bool
    output: Any
    timed_out: bool
    uncertain: bool
    execution_may_have_committed: bool
    worker_completion_unknown: bool
    failure_phase: str | None
    final_error: str | None
    timeout_seconds: float
    started_at: str
    finished_at: str
    duration_seconds: float
    attempts: int = 0
    idempotency_key: str | None = None
    idempotency_replayed: bool = False
    retry_exhausted: bool = False
    retry_records: tuple = ()

    def to_dict(self):
        return {
            "execution_id": self.execution_id,
            "tool_name": self.tool_name,
            "success": self.success,
            "output": safe_copy(self.output),
            "timed_out": self.timed_out,
            "uncertain": self.uncertain,
            "execution_may_have_committed": (
                self.execution_may_have_committed
            ),
            "worker_completion_unknown": (
                self.worker_completion_unknown
            ),
            "failure_phase": self.failure_phase,
            "final_error": self.final_error,
            "timeout_seconds": self.timeout_seconds,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "attempts": self.attempts,
            "idempotency_key": self.idempotency_key,
            "idempotency_replayed": self.idempotency_replayed,
            "retry_exhausted": self.retry_exhausted,
            "retry_records": [
                record.to_dict()
                if callable(getattr(record, "to_dict", None))
                else safe_copy(record)
                for record in self.retry_records
            ],
        }


class ExecutionTimeoutExecutor:
    """
    Adds caller-side timeout reporting while tracking both
    background worker completion and actual execution outcome.
    Worker completion and tool execution success are separate
    states. A worker can finish normally while its tool report
    indicates success=False.
    """

    def __init__(
        self,
        executor,
        timeout_seconds,
        max_workers=64,
        max_history=1000,
    ):
        if not callable(getattr(executor, "execute", None)):
            raise ValidationError(
                "executor must provide an execute method"
            )
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValidationError(
                "timeout_seconds must be a finite positive number"
            )
        for name, value in (
            ("max_workers", max_workers),
            ("max_history", max_history),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 1
            ):
                raise ValidationError(
                    f"{name} must be a positive integer"
                )
        self.executor = executor
        self.timeout_seconds = float(timeout_seconds)
        self.max_workers = max_workers
        self.max_history = max_history
        self._guard = threading.RLock()
        self._history = []
        self._workers = {}
        self._total_executions = 0
        self._total_timeouts = 0
        self._late_completions = 0
        self._late_failures = 0
        self._late_unknown_outcomes = 0
    @staticmethod

    def _execution_success(result):
        """
        Return True/False when the execution report exposes
        a boolean success field. Otherwise return None.
        """
        if isinstance(result, Mapping):
            value = result.get("success")
        else:
            value = getattr(result, "success", None)
        return value if isinstance(value, bool) else None
    @staticmethod

    def _serialize_result(result):
        if callable(getattr(result, "to_dict", None)):
            return result.to_dict()
        return safe_copy(result)

    def _record_late_outcome_locked(self, worker):
        """
        Record a late execution outcome exactly once.
        Must be called while holding self._guard.
        """
        if (
            not worker["timed_out"]
            or not worker["worker_completed"]
            or worker["late_outcome_recorded"]
        ):
            return
        worker["late_outcome_recorded"] = True
        success = worker["execution_succeeded"]
        if success is True:
            self._late_completions += 1
        elif success is False:
            self._late_failures += 1
        else:
            self._late_unknown_outcomes += 1

    def _prune_workers_locked(self):
        # Keep completed execution history bounded.
        # Never discard a worker that is still running.
        while len(self._workers) >= self.max_history:
            completed_id = next(
                (
                    execution_id
                    for execution_id, worker in self._workers.items()
                    if worker["worker_completed"]
                ),
                None,
            )
            if completed_id is None:
                break
            self._workers.pop(completed_id, None)

    def execute(self, request, *args, **kwargs):
        tool_name = getattr(request, "tool_name", None)
        if not isinstance(tool_name, str) or not tool_name:
            raise ValidationError(
                "request must contain a valid tool_name"
            )
        execution_id = new_id("timeout")
        started_at = utc_timestamp()
        started_clock = monotonic_timestamp()
        with self._guard:
            active_workers = sum(
                not worker["worker_completed"]
                for worker in self._workers.values()
            )
            if active_workers >= self.max_workers:
                raise ExecutionLimitExceeded(
                    "Maximum active timeout workers reached. "
                    "Existing background executions are not cancelled."
                )
            self._prune_workers_locked()
        completed = threading.Event()
        worker_state = {
            "execution_id": execution_id,
            "tool_name": tool_name,
            "status": "running",
            "worker_completed": False,
            "execution_succeeded": None,
            "execution_status": "unknown",
            "late_outcome_recorded": False,
            "result": None,
            "error": None,
            "exception": None,
            "started_at": started_at,
            "finished_at": None,
            "timed_out": False,
        }

        def worker():
            try:
                result = self.executor.execute(
                    request,
                    *args,
                    **kwargs,
                )
                success = self._execution_success(result)
                with self._guard:
                    worker_state["result"] = result
                    worker_state["status"] = "completed"
                    worker_state["execution_succeeded"] = success
                    if success is True:
                        worker_state["execution_status"] = "succeeded"
                    elif success is False:
                        worker_state["execution_status"] = "failed"
                    else:
                        worker_state["execution_status"] = "unknown"
            except BaseException as exc:
                with self._guard:
                    worker_state["exception"] = exc
                    worker_state["error"] = (
                        f"{type(exc).__name__}: {exc}"
                    )
                    worker_state["status"] = "failed"
                    worker_state["execution_succeeded"] = False
                    worker_state["execution_status"] = "failed"
            finally:
                finished_at = utc_timestamp()
                with self._guard:
                    worker_state["finished_at"] = finished_at
                    worker_state["worker_completed"] = True
                    self._record_late_outcome_locked(worker_state)
                completed.set()
        thread = threading.Thread(
            target=worker,
            name=f"agent-integrity-{execution_id}",
            daemon=True,
        )
        with self._guard:
            self._total_executions += 1
            self._workers[execution_id] = worker_state
        try:
            thread.start()
        except Exception:
            with self._guard:
                self._workers.pop(execution_id, None)
            raise
        finished_in_time = completed.wait(
            timeout=self.timeout_seconds
        )
        duration = elapsed_time(started_clock)
        if finished_in_time:
            with self._guard:
                result = worker_state["result"]
                error = worker_state["error"]
                original_exception = worker_state["exception"]
                status = worker_state["status"]
            if status == "failed":
                if original_exception is not None:
                    raise original_exception.with_traceback(
                        original_exception.__traceback__
                    )
                raise ExecutionError(
                    f"Background execution failed: {error}"
                )
            if result is None:
                raise ExecutionError(
                    "Background execution returned no report"
                )
            return result
        # Caller timed out. The worker may still be running.
        with self._guard:
            worker_state["timed_out"] = True
            self._total_timeouts += 1
            # Handle the race where the worker completed between
            # Event.wait() returning False and acquiring this lock.
            self._record_late_outcome_locked(worker_state)
        return ExecutionTimeoutReport(
            execution_id=execution_id,
            tool_name=tool_name,
            success=False,
            output=None,
            timed_out=True,
            uncertain=True,
            execution_may_have_committed=True,
            worker_completion_unknown=True,
            failure_phase="handler",
            final_error=(
                f"Execution exceeded timeout of "
                f"{self.timeout_seconds} seconds. "
                f"Background worker may still be running."
            ),
            timeout_seconds=self.timeout_seconds,
            started_at=started_at,
            finished_at=utc_timestamp(),
            duration_seconds=duration,
        )

    def get_execution(self, execution_id):
        require_non_empty_string(
            execution_id,
            "execution_id",
        )
        with self._guard:
            worker = self._workers.get(execution_id)
            if worker is None:
                raise ValidationError(
                    f"Unknown execution ID: {execution_id}"
                )
            return {
                "execution_id": worker["execution_id"],
                "tool_name": worker["tool_name"],
                "status": worker["status"],
                "worker_completed": worker["worker_completed"],
                "execution_status": worker["execution_status"],
                "execution_succeeded": worker["execution_succeeded"],
                "timed_out": worker["timed_out"],
                "result": self._serialize_result(worker["result"]),
                "error": worker["error"],
                "started_at": worker["started_at"],
                "finished_at": worker["finished_at"],
            }

    def history(self, limit=None):
        with self._guard:
            items = list(self._workers.values())
            if limit is not None:
                if (
                    isinstance(limit, bool)
                    or not isinstance(limit, int)
                    or limit < 0
                ):
                    raise ValidationError(
                        "limit must be a non-negative integer"
                    )
                items = items[-limit:] if limit else []
            return [
                {
                    "execution_id": item["execution_id"],
                    "tool_name": item["tool_name"],
                    "status": item["status"],
                    "worker_completed": item["worker_completed"],
                    "execution_status": item["execution_status"],
                    "execution_succeeded": item["execution_succeeded"],
                    "timed_out": item["timed_out"],
                    "result": self._serialize_result(item["result"]),
                    "error": item["error"],
                    "started_at": item["started_at"],
                    "finished_at": item["finished_at"],
                }
                for item in items
            ]

    def snapshot(self):
        with self._guard:
            workers = [
                {
                    "execution_id": worker["execution_id"],
                    "tool_name": worker["tool_name"],
                    "status": worker["status"],
                    "worker_completed": worker["worker_completed"],
                    "execution_status": worker["execution_status"],
                    "execution_succeeded": worker["execution_succeeded"],
                    "timed_out": worker["timed_out"],
                    "started_at": worker["started_at"],
                    "finished_at": worker["finished_at"],
                }
                for worker in self._workers.values()
            ]
            return {
                "total_executions": self._total_executions,
                "total_timeouts": self._total_timeouts,
                "late_completions": self._late_completions,
                "late_failures": self._late_failures,
                "late_unknown_outcomes": self._late_unknown_outcomes,
                "active_workers": sum(
                    worker["status"] == "running"
                    for worker in workers
                ),
                "workers": workers,
            }
@dataclass(frozen=True)


class ConcurrentExecutionItem:
    index: int
    request_id: str
    tool_name: str
    idempotency_key: str | None
    success: bool
    report: Mapping[str, Any] | None
    error: str | None
    started_clock: float
    finished_clock: float
    duration_seconds: float
    argument_fingerprint: str
    timed_out: bool = False
    execution_may_have_committed: bool = False
    worker_completion_unknown: bool = False
    failure_phase: str | None = None

    def to_dict(self):
        return {
            "index": self.index,
            "request_id": self.request_id,
            "tool_name": self.tool_name,
            "idempotency_key": self.idempotency_key,
            "success": self.success,
            "report": safe_copy(self.report),
            "error": self.error,
            "duration_seconds": self.duration_seconds,
            "argument_fingerprint": self.argument_fingerprint,
            "timed_out": self.timed_out,
            "execution_may_have_committed": (
                self.execution_may_have_committed
            ),
            "worker_completion_unknown": (
                self.worker_completion_unknown
            ),
            "failure_phase": self.failure_phase,
        }
@dataclass(frozen=True)


class ConcurrentExecutionReport:
    run_id: str
    request_count: int
    worker_count: int
    success_count: int
    failure_count: int
    max_concurrency: int
    overlapping_pair_count: int
    duplicate_groups: tuple
    idempotency_key_conflicts: tuple
    potential_conflict_groups: tuple
    executions: tuple
    started_at: str
    finished_at: str
    duration_seconds: float
    timed_out_count: int = 0
    uncertain_count: int = 0

    def to_dict(self):
        return {
            "run_id": self.run_id,
            "request_count": self.request_count,
            "worker_count": self.worker_count,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "max_concurrency": self.max_concurrency,
            "overlapping_pair_count": (
                self.overlapping_pair_count
            ),
            "duplicate_groups": safe_copy(
                list(self.duplicate_groups)
            ),
            "idempotency_key_conflicts": safe_copy(
                list(self.idempotency_key_conflicts)
            ),
            "potential_conflict_groups": safe_copy(
                list(self.potential_conflict_groups)
            ),
            "executions": [
                item.to_dict()
                for item in self.executions
            ],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "timed_out_count": self.timed_out_count,
            "uncertain_count": self.uncertain_count,
        }


class ConcurrentExecutionRunner:
    """
    Runs multiple agent tool requests concurrently.
    Features:
      - Synchronized worker start
      - Independent execution tracking
      - Shared executor and idempotency coordination
      - Duplicate request grouping
      - Idempotency key conflict detection
      - Execution overlap measurement
      - Potential shared-resource conflict detection
      - Structured timeout reporting
      - Side-effect uncertainty tracking
    """
    RESOURCE_KEYS = (
        "account_id",
        "user_id",
        "customer_id",
        "order_id",
        "product_id",
        "inventory_id",
        "resource_id",
    )

    def __init__(
        self,
        executor,
        max_workers: int = 10,
        resource_key_fields=None,
    ):
        if not callable(getattr(executor, "execute", None)):
            raise ValidationError(
                "executor must provide an execute method"
            )
        if (
            isinstance(max_workers, bool)
            or not isinstance(max_workers, int)
            or max_workers < 1
            or max_workers > 256
        ):
            raise ValidationError(
                "max_workers must be between 1 and 256"
            )
        fields = (
            self.RESOURCE_KEYS
            if resource_key_fields is None
            else resource_key_fields
        )
        if not isinstance(fields, (list, tuple, set, frozenset)):
            raise ValidationError(
                "resource_key_fields must be a collection of strings"
            )
        normalized_fields = set()
        for field_name in fields:
            require_non_empty_string(
                field_name,
                "resource key field",
            )
            normalized_fields.add(field_name)
        self.executor = executor
        self.max_workers = max_workers
        self.resource_key_fields = tuple(sorted(normalized_fields))
        self._history = []
        self._lock = threading.RLock()
    @staticmethod

    def _resource_identity(request, resource_key_fields=None):
        arguments = request.arguments
        if not isinstance(arguments, Mapping):
            return ()
        fields = (
            ConcurrentExecutionRunner.RESOURCE_KEYS
            if resource_key_fields is None
            else resource_key_fields
        )
        identities = []
        for key in fields:
            if key not in arguments:
                continue
            value = arguments[key]
            if value is None:
                continue
            identities.append((
                key,
                canonical_json(value),
            ))
        return tuple(sorted(set(identities)))
    @staticmethod

    def _overlaps(first, second):
        return (
            max(
                first.started_clock,
                second.started_clock,
            )
            <
            min(
                first.finished_clock,
                second.finished_clock,
            )
        )
    @staticmethod

    def _measure_max_concurrency(executions):
        events = []
        for item in executions:
            events.append((item.started_clock, 1))
            events.append((item.finished_clock, -1))
        # End events precede start events at equal timestamps.
        events.sort(
            key=lambda event: (
                event[0],
                event[1],
            )
        )
        active = 0
        maximum = 0
        for _, change in events:
            active += change
            maximum = max(maximum, active)
        return maximum

    def _analyze_duplicates(self, executions):
        groups = {}
        conflicts = []
        for item in executions:
            key = item.idempotency_key
            if key is None:
                continue
            groups.setdefault(key, []).append(item)
        duplicate_groups = []
        for key, items in groups.items():
            if len(items) < 2:
                continue
            fingerprints = {
                item.argument_fingerprint
                for item in items
            }
            if len(fingerprints) > 1:
                conflicts.append({
                    "idempotency_key": key,
                    "request_indices": [
                        item.index for item in items
                    ],
                    "reason": (
                        "Same idempotency key used "
                        "with different arguments"
                    ),
                })
            else:
                duplicate_groups.append({
                    "idempotency_key": key,
                    "request_indices": [
                        item.index for item in items
                    ],
                    "request_count": len(items),
                    "fingerprint": next(
                        iter(fingerprints)
                    ),
                })
        return duplicate_groups, conflicts

    def _analyze_overlaps(self, executions, requests):
        overlapping_pairs = []
        potential_conflicts = []
        for first_index in range(len(executions)):
            first = executions[first_index]
            for second_index in range(
                first_index + 1,
                len(executions),
            ):
                second = executions[second_index]
                if not self._overlaps(first, second):
                    continue
                overlapping_pairs.append({
                    "first_index": first.index,
                    "second_index": second.index,
                    "tool_name": first.tool_name,
                })
                first_resources = set(
                    self._resource_identity(
                        requests[first.index],
                        self.resource_key_fields,
                    )
                )
                second_resources = set(
                    self._resource_identity(
                        requests[second.index],
                        self.resource_key_fields,
                    )
                )
                shared_resources = sorted(
                    first_resources.intersection(second_resources)
                )
                for resource in shared_resources:
                    potential_conflicts.append({
                        "tool_names": [
                            first.tool_name,
                            second.tool_name,
                        ],
                        "resource": resource,
                        "request_indices": [
                            first.index,
                            second.index,
                        ],
                        "observation": (
                            "Concurrent operations target "
                            "the same identifiable resource"
                        ),
                    })
        return overlapping_pairs, potential_conflicts
    @staticmethod

    def _serialize_report(report):
        serializer = getattr(report, "to_dict", None)
        if callable(serializer):
            return serializer()
        if isinstance(report, Mapping):
            return safe_copy(dict(report))
        return safe_copy(report)
    @staticmethod

    def _get_report_field(report, field, default=None):
        if isinstance(report, Mapping):
            return report.get(field, default)
        return getattr(report, field, default)

    def _build_execution_item(
        self,
        index,
        request,
        key,
        started_clock,
        report=None,
        error=None,
    ):
        finished_clock = monotonic_timestamp()
        if report is not None:
            success = bool(
                self._get_report_field(
                    report,
                    "success",
                    False,
                )
            )
            final_error = self._get_report_field(
                report,
                "final_error",
            )
            timed_out = bool(
                self._get_report_field(
                    report,
                    "timed_out",
                    False,
                )
            )
            execution_may_have_committed = bool(
                self._get_report_field(
                    report,
                    "execution_may_have_committed",
                    self._get_report_field(
                        report,
                        "uncertain",
                        False,
                    ),
                )
            )
            worker_completion_unknown = bool(
                self._get_report_field(
                    report,
                    "worker_completion_unknown",
                    False,
                )
            )
            failure_phase = self._get_report_field(
                report,
                "failure_phase",
            )
            if error is None:
                error = final_error
            serialized_report = self._serialize_report(
                report
            )
        else:
            success = False
            serialized_report = None
            timed_out = bool(
                getattr(error, "timed_out", False)
            )
            execution_may_have_committed = bool(
                getattr(
                    error,
                    "execution_may_have_committed",
                    False,
                )
            )
            worker_completion_unknown = bool(
                getattr(
                    error,
                    "worker_completion_unknown",
                    False,
                )
            )
            failure_phase = getattr(
                error,
                "failure_phase",
                None,
            )
            error = (
                f"{type(error).__name__}: {error}"
                if error is not None
                else "Unknown execution failure"
            )
        fingerprint = object_fingerprint({
            "tool_name": request.tool_name,
            "arguments": request.arguments,
        })
        return ConcurrentExecutionItem(
            index=index,
            request_id=request.call_id,
            tool_name=request.tool_name,
            idempotency_key=key,
            success=success,
            report=serialized_report,
            error=error,
            started_clock=started_clock,
            finished_clock=finished_clock,
            duration_seconds=(
                finished_clock - started_clock
            ),
            argument_fingerprint=fingerprint,
            timed_out=timed_out,
            execution_may_have_committed=(
                execution_may_have_committed
            ),
            worker_completion_unknown=(
                worker_completion_unknown
            ),
            failure_phase=failure_phase,
        )

    def run(
        self,
        requests,
        idempotency_keys=None,
        max_workers=None,
        retry_policy=None,
    ):
        if not isinstance(requests, (list, tuple)):
            raise ValidationError(
                "requests must be a list or tuple"
            )
        if not requests:
            raise ValidationError(
                "At least one request is required"
            )
        if len(requests) > 10000:
            raise ValidationError(
                "Maximum request count is 10000"
            )
        for request in requests:
            if not isinstance(
                request,
                ToolCallRequest,
            ):
                raise ValidationError(
                    "Every request must be a ToolCallRequest"
                )
        if idempotency_keys is None:
            keys = [None] * len(requests)
        else:
            if not isinstance(
                idempotency_keys,
                (list, tuple),
            ):
                raise ValidationError(
                    "idempotency_keys must be a list or tuple"
                )
            if len(idempotency_keys) != len(requests):
                raise ValidationError(
                    "One idempotency key is required per request"
                )
            keys = list(idempotency_keys)
            for key in keys:
                if key is not None:
                    require_non_empty_string(
                        key,
                        "idempotency key",
                    )
        workers = (
            max_workers
            if max_workers is not None
            else self.max_workers
        )
        if (
            isinstance(workers, bool)
            or not isinstance(workers, int)
            or workers < 1
            or workers > 256
        ):
            raise ValidationError(
                "max_workers must be between 1 and 256"
            )
        workers = min(workers, len(requests))
        run_id = new_id("concurrent")
        overall_started_at = utc_timestamp()
        overall_clock = monotonic_timestamp()
        start_gate = threading.Event()

        def execute_one(index):
            request = requests[index]
            key = keys[index]
            start_gate.wait()
            started_clock = monotonic_timestamp()
            try:
                report = self.executor.execute(
                    request=request,
                    idempotency_key=key,
                    retry_policy=retry_policy,
                )
                return self._build_execution_item(
                    index=index,
                    request=request,
                    key=key,
                    started_clock=started_clock,
                    report=report,
                )
            except Exception as error:
                return self._build_execution_item(
                    index=index,
                    request=request,
                    key=key,
                    started_clock=started_clock,
                    error=error,
                )
        results = [None] * len(requests)
        with ThreadPoolExecutor(
            max_workers=workers,
            thread_name_prefix="agent-integrity",
        ) as pool:
            futures = {
                pool.submit(execute_one, index): index
                for index in range(len(requests))
            }
            start_gate.set()
            for future, index in futures.items():
                results[index] = future.result()
        finished_at = utc_timestamp()
        total_duration = elapsed_time(overall_clock)
        duplicate_groups, key_conflicts = (
            self._analyze_duplicates(results)
        )
        overlapping_pairs, potential_conflicts = (
            self._analyze_overlaps(
                results,
                requests,
            )
        )
        maximum_concurrency = (
            self._measure_max_concurrency(results)
        )
        timed_out_count = sum(
            item.timed_out for item in results
        )
        uncertain_count = sum(
            item.execution_may_have_committed
            for item in results
        )
        report = ConcurrentExecutionReport(
            run_id=run_id,
            request_count=len(requests),
            worker_count=workers,
            success_count=sum(
                item.success for item in results
            ),
            failure_count=sum(
                not item.success for item in results
            ),
            max_concurrency=maximum_concurrency,
            overlapping_pair_count=len(
                overlapping_pairs
            ),
            duplicate_groups=tuple(
                duplicate_groups
            ),
            idempotency_key_conflicts=tuple(
                key_conflicts
            ),
            potential_conflict_groups=tuple(
                potential_conflicts
            ),
            executions=tuple(results),
            started_at=overall_started_at,
            finished_at=finished_at,
            duration_seconds=total_duration,
            timed_out_count=timed_out_count,
            uncertain_count=uncertain_count,
        )
        with self._lock:
            self._history.append(report)
        return report

    def history(self, limit=None):
        with self._lock:
            items = list(self._history)
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or limit < 0
            ):
                raise ValidationError(
                    "limit must be a non-negative integer"
                )
            items = items[-limit:] if limit else []
        return [
            item.to_dict()
            for item in items
        ]

    def snapshot(self):
        with self._lock:
            reports = list(self._history)
        return {
            "run_count": len(reports),
            "total_requests": sum(
                item.request_count
                for item in reports
            ),
            "successful_requests": sum(
                item.success_count
                for item in reports
            ),
            "failed_requests": sum(
                item.failure_count
                for item in reports
            ),
            "timed_out_requests": sum(
                item.timed_out_count
                for item in reports
            ),
            "uncertain_requests": sum(
                item.uncertain_count
                for item in reports
            ),
            "runs": [
                item.to_dict()
                for item in reports
            ],
        }
@dataclass(frozen=True)


class ConcurrencyExpectation:
    min_success: int = 0
    max_failure: int | None = None
    min_max_concurrency: int = 1
    min_overlapping_pairs: int = 0
    expected_duplicate_groups: int | None = None
    expected_conflict_groups: int | None = None
    expected_potential_conflicts: int | None = None

    def __post_init__(self):
        if self.min_success < 0:
            raise ValidationError(
                "min_success cannot be negative"
            )
        if (
            self.max_failure is not None
            and self.max_failure < 0
        ):
            raise ValidationError(
                "max_failure cannot be negative"
            )
        if self.min_max_concurrency < 1:
            raise ValidationError(
                "min_max_concurrency must be positive"
            )
        if self.min_overlapping_pairs < 0:
            raise ValidationError(
                "min_overlapping_pairs cannot be negative"
            )
@dataclass(frozen=True)


class ConcurrencyScenario:
    scenario_id: str
    name: str
    requests: tuple
    idempotency_keys: tuple | None = None
    max_workers: int | None = None
    expectation: ConcurrencyExpectation = (
        ConcurrencyExpectation()
    )

    def __post_init__(self):
        require_non_empty_string(
            self.scenario_id,
            "scenario_id",
        )
        require_non_empty_string(
            self.name,
            "scenario name",
        )
        if not isinstance(self.requests, (list, tuple)):
            raise ValidationError(
                "scenario requests must be a list or tuple"
            )
        if not self.requests:
            raise ValidationError(
                "Scenario must contain at least one request"
            )
        if not all(
            isinstance(item, ToolCallRequest)
            for item in self.requests
        ):
            raise ValidationError(
                "Scenario contains an invalid request"
            )
        if not isinstance(
            self.expectation,
            ConcurrencyExpectation,
        ):
            raise ValidationError(
                "Invalid concurrency expectation"
            )
        if self.idempotency_keys is not None:
            if len(self.idempotency_keys) != len(self.requests):
                raise ValidationError(
                    "Idempotency key count must match request count"
                )
@dataclass(frozen=True)


class ConcurrencyScenarioResult:
    scenario_id: str
    scenario_name: str
    passed: bool
    violations: tuple
    report: ConcurrentExecutionReport
    executed_at: str

    def to_dict(self):
        return {
            "scenario_id": self.scenario_id,
            "scenario_name": self.scenario_name,
            "passed": self.passed,
            "violations": list(self.violations),
            "report": self.report.to_dict(),
            "executed_at": self.executed_at,
        }


class ConcurrencyScenarioRunner:

    def __init__(
        self,
        concurrent_runner: ConcurrentExecutionRunner,
    ):
        if not isinstance(
            concurrent_runner,
            ConcurrentExecutionRunner,
        ):
            raise ValidationError(
                "concurrent_runner must be a ConcurrentExecutionRunner"
            )
        self.concurrent_runner = concurrent_runner
        self._history = []
        self._lock = threading.RLock()
    @staticmethod

    def _validate_expectations(report, expected):
        violations = []
        if report.success_count < expected.min_success:
            violations.append(
                f"Expected at least {expected.min_success} "
                f"successes, got {report.success_count}"
            )
        if (
            expected.max_failure is not None
            and report.failure_count > expected.max_failure
        ):
            violations.append(
                f"Expected at most {expected.max_failure} "
                f"failures, got {report.failure_count}"
            )
        if report.max_concurrency < expected.min_max_concurrency:
            violations.append(
                f"Expected concurrency of at least "
                f"{expected.min_max_concurrency}, "
                f"got {report.max_concurrency}"
            )
        if report.overlapping_pair_count < expected.min_overlapping_pairs:
            violations.append(
                f"Expected at least "
                f"{expected.min_overlapping_pairs} overlapping pairs, "
                f"got {report.overlapping_pair_count}"
            )
        if (
            expected.expected_duplicate_groups is not None
            and len(report.duplicate_groups)
            != expected.expected_duplicate_groups
        ):
            violations.append(
                "Duplicate group count mismatch"
            )
        if (
            expected.expected_conflict_groups is not None
            and len(report.idempotency_key_conflicts)
            != expected.expected_conflict_groups
        ):
            violations.append(
                "Idempotency conflict count mismatch"
            )
        if (
            expected.expected_potential_conflicts is not None
            and len(report.potential_conflict_groups)
            != expected.expected_potential_conflicts
        ):
            violations.append(
                "Potential resource conflict count mismatch"
            )
        return violations

    def run(
        self,
        scenario: ConcurrencyScenario,
        retry_policy=None,
    ):
        if not isinstance(
            scenario,
            ConcurrencyScenario,
        ):
            raise ValidationError(
                "scenario must be a ConcurrencyScenario"
            )
        report = self.concurrent_runner.run(
            requests=scenario.requests,
            idempotency_keys=scenario.idempotency_keys,
            max_workers=scenario.max_workers,
            retry_policy=retry_policy,
        )
        violations = self._validate_expectations(
            report,
            scenario.expectation,
        )
        result = ConcurrencyScenarioResult(
            scenario_id=scenario.scenario_id,
            scenario_name=scenario.name,
            passed=not violations,
            violations=tuple(violations),
            report=report,
            executed_at=utc_timestamp(),
        )
        with self._lock:
            self._history.append(result)
        return result

    def history(self):
        with self._lock:
            items = list(self._history)
        return [
            item.to_dict()
            for item in items
        ]

    def snapshot(self):
        with self._lock:
            items = list(self._history)
        return {
            "scenario_count": len(items),
            "passed": sum(item.passed for item in items),
            "failed": sum(not item.passed for item in items),
            "results": [
                item.to_dict()
                for item in items
            ],
        }
@dataclass(frozen=True)


class ConcurrencyStressReport:
    stress_id: str
    rounds: int
    requests_per_round: int
    total_requests: int
    total_successes: int
    total_failures: int
    maximum_observed_concurrency: int
    total_overlapping_pairs: int
    total_duration_seconds: float
    failed_rounds: tuple
    run_reports: tuple
    started_at: str
    finished_at: str

    def to_dict(self):
        return {
            "stress_id": self.stress_id,
            "rounds": self.rounds,
            "requests_per_round": self.requests_per_round,
            "total_requests": self.total_requests,
            "total_successes": self.total_successes,
            "total_failures": self.total_failures,
            "maximum_observed_concurrency": (
                self.maximum_observed_concurrency
            ),
            "total_overlapping_pairs": (
                self.total_overlapping_pairs
            ),
            "total_duration_seconds": (
                self.total_duration_seconds
            ),
            "failed_rounds": list(self.failed_rounds),
            "run_reports": [
                report.to_dict()
                for report in self.run_reports
            ],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


class ConcurrentStressRunner:

    def __init__(
        self,
        concurrent_runner: ConcurrentExecutionRunner,
    ):
        if not isinstance(
            concurrent_runner,
            ConcurrentExecutionRunner,
        ):
            raise ValidationError(
                "Invalid ConcurrentExecutionRunner"
            )
        self.concurrent_runner = concurrent_runner
        self._history = []
        self._lock = threading.RLock()

    def run(
        self,
        requests,
        rounds: int = 10,
        max_workers=None,
        retry_policy=None,
        idempotency_key_prefix=None,
    ):
        if not isinstance(requests, (list, tuple)) or not requests:
            raise ValidationError(
                "requests must be a non-empty list or tuple"
            )
        if not all(
            isinstance(request, ToolCallRequest)
            for request in requests
        ):
            raise ValidationError(
                "All requests must be ToolCallRequest objects"
            )
        if (
            isinstance(rounds, bool)
            or not isinstance(rounds, int)
            or not 1 <= rounds <= 1000
        ):
            raise ValidationError(
                "rounds must be between 1 and 1000"
            )
        if idempotency_key_prefix is not None:
            require_non_empty_string(
                idempotency_key_prefix,
                "idempotency_key_prefix",
            )
        stress_id = new_id("stress")
        started_at = utc_timestamp()
        started_clock = monotonic_timestamp()
        reports = []
        failed_rounds = []
        for round_number in range(rounds):
            keys = None
            if idempotency_key_prefix is not None:
                keys = [
                    (
                        f"{idempotency_key_prefix}:"
                        f"{round_number}:{index}"
                    )
                    for index in range(len(requests))
                ]
            report = self.concurrent_runner.run(
                requests=requests,
                idempotency_keys=keys,
                max_workers=max_workers,
                retry_policy=retry_policy,
            )
            reports.append(report)
            if report.failure_count:
                failed_rounds.append({
                    "round": round_number,
                    "failures": report.failure_count,
                })
        finished_at = utc_timestamp()
        result = ConcurrencyStressReport(
            stress_id=stress_id,
            rounds=rounds,
            requests_per_round=len(requests),
            total_requests=rounds * len(requests),
            total_successes=sum(
                report.success_count
                for report in reports
            ),
            total_failures=sum(
                report.failure_count
                for report in reports
            ),
            maximum_observed_concurrency=max(
                report.max_concurrency
                for report in reports
            ),
            total_overlapping_pairs=sum(
                report.overlapping_pair_count
                for report in reports
            ),
            total_duration_seconds=elapsed_time(
                started_clock
            ),
            failed_rounds=tuple(failed_rounds),
            run_reports=tuple(reports),
            started_at=started_at,
            finished_at=finished_at,
        )
        with self._lock:
            self._history.append(result)
        return result

    def snapshot(self):
        with self._lock:
            items = list(self._history)
        return {
            "stress_runs": len(items),
            "total_requests": sum(
                item.total_requests for item in items
            ),
            "total_failures": sum(
                item.total_failures for item in items
            ),
            "runs": [
                item.to_dict()
                for item in items
            ],
        }


class ResourceLockManager:
    """
    Thread-safe resource locks with bounded acquisition waits.
    Same-resource operations are serialized.
    Different resources can execute concurrently.
    """

    def __init__(self):
        self._guard = threading.Lock()
        self._entries = {}
        self._total_acquisitions = 0
    @staticmethod

    def _validate_timeout(timeout):
        if timeout is None:
            return
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise ValidationError(
                "timeout must be a finite non-negative number or None"
            )

    def run_with_locks(
        self,
        resource_keys,
        operation,
        timeout=None,
    ):
        if not callable(operation):
            raise ValidationError("operation must be callable")
        self._validate_timeout(timeout)
        if isinstance(resource_keys, (str, bytes)):
            raise ValidationError(
                "resource_keys must be a collection of hashable keys"
            )
        if not isinstance(resource_keys, (list, tuple, set, frozenset)):
            raise ValidationError(
                "resource_keys must be a list, tuple, set, or frozenset"
            )
        # Canonical serialization provides deterministic ordering.
        # Original hashable keys are retained for lock identity.
        unique = {}
        for key in resource_keys:
            try:
                hash(key)
                canonical_key = canonical_json(key)
            except Exception as exc:
                raise ValidationError(
                    "Every resource key must be hashable and JSON-serializable"
                ) from exc
            unique.setdefault(canonical_key, key)
        keys = [
            unique[canonical_key]
            for canonical_key in sorted(unique)
        ]
        entries = []
        with self._guard:
            for key in keys:
                entry = self._entries.get(key)
                if entry is None:
                    entry = {
                        "lock": threading.Lock(),
                        "users": 0,
                    }
                    self._entries[key] = entry
                entry["users"] += 1
                entries.append((key, entry))
        acquired = []
        deadline = (
            None
            if timeout is None
            else time.monotonic() + timeout
        )
        try:
            for key, entry in entries:
                if deadline is None:
                    success = entry["lock"].acquire()
                else:
                    remaining = max(
                        0.0,
                        deadline - time.monotonic(),
                    )
                    success = entry["lock"].acquire(
                        timeout=remaining
                    )
                if not success:
                    raise ResourceLockAcquisitionTimeout(
                        resource_key=key,
                        timeout_seconds=timeout,
                    )
                acquired.append(entry)
            with self._guard:
                self._total_acquisitions += len(acquired)
            return operation()
        finally:
            for entry in reversed(acquired):
                entry["lock"].release()
            with self._guard:
                for key, entry in entries:
                    entry["users"] -= 1
                    if (
                        entry["users"] == 0
                        and self._entries.get(key) is entry
                    ):
                        del self._entries[key]

    def snapshot(self):
        with self._guard:
            return {
                "active_resource_locks": len(self._entries),
                "total_lock_acquisitions": self._total_acquisitions,
                "resources": {
                    key: {
                        "active_users": entry["users"],
                        "locked": entry["lock"].locked(),
                    }
                    for key, entry in self._entries.items()
                },
            }


class ResourceLockingExecutor:
    """
    Wraps an executor with resource-level locking.
    - Same-resource operations are serialized.
    - Different resources can execute concurrently.
    - Multiple locks are acquired in deterministic order.
    - Lock acquisition can have a configurable timeout.
    - Locks are always released, including when execution fails.
    """
    DEFAULT_RESOURCE_FIELDS = (
        "account_id",
        "user_id",
        "customer_id",
        "order_id",
        "product_id",
        "inventory_id",
        "resource_id",
    )

    def __init__(
        self,
        executor,
        lock_manager=None,
        resource_fields=None,
        lock_timeout=None,
    ):
        if not callable(getattr(executor, "execute", None)):
            raise ValidationError(
                "executor must provide an execute method"
            )
        self.executor = executor
        self.lock_manager = lock_manager or ResourceLockManager()
        fields = (
            self.DEFAULT_RESOURCE_FIELDS
            if resource_fields is None
            else resource_fields
        )
        if not isinstance(fields, (list, tuple, set)):
            raise ValidationError(
                "resource_fields must be a list, tuple, or set"
            )
        normalized_fields = []
        for field in fields:
            require_non_empty_string(
                field,
                "resource field",
            )
            normalized_fields.append(field)
        self.resource_fields = tuple(
            sorted(set(normalized_fields))
        )
        ResourceLockManager._validate_timeout(lock_timeout)
        self.lock_timeout = lock_timeout

    def get_resource_keys(self, request):
        arguments = getattr(request, "arguments", None)
        if not isinstance(arguments, dict):
            return ()
        keys = []
        for field in self.resource_fields:
            if field not in arguments:
                continue
            value = arguments[field]
            if value is None:
                continue
            serialized_value = json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            )
            keys.append((field, serialized_value))
        return tuple(sorted(set(keys)))

    def execute(self, request, *args, **kwargs):
        resource_keys = self.get_resource_keys(request)
        # No identifiable resource: execute without resource locking.
        if not resource_keys:
            return self.executor.execute(
                request,
                *args,
                **kwargs,
            )
        # Acquire all resource locks before execution.
        return self.lock_manager.run_with_locks(
            resource_keys,
            lambda: self.executor.execute(
                request,
                *args,
                **kwargs,
            ),
            timeout=self.lock_timeout,
        )

    def snapshot(self):
        return self.lock_manager.snapshot()


class ToolConcurrencyLimiter:
    """
    Enforces independent concurrency limits for individual tools.
    Features:
        - Independent per-tool concurrency limits.
        - Optional default concurrency limit.
        - Configurable semaphore acquisition timeout.
        - Exception-safe semaphore release.
        - Accurate active and waiting request tracking.
        - Automatic cleanup of unused tool entries.
    """

    def __init__(
        self,
        executor,
        max_concurrent_by_tool=None,
        default_max_concurrent=None,
        acquisition_timeout=None,
    ):
        if not callable(getattr(executor, "execute", None)):
            raise ValidationError(
                "executor must provide an execute method"
            )
        if max_concurrent_by_tool is None:
            max_concurrent_by_tool = {}
        if not isinstance(max_concurrent_by_tool, dict):
            raise ValidationError(
                "max_concurrent_by_tool must be a dictionary"
            )

        def validate_limit(value, field_name):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 1
            ):
                raise ValidationError(
                    f"{field_name} must be a positive integer"
                )
        if default_max_concurrent is not None:
            validate_limit(
                default_max_concurrent,
                "default_max_concurrent",
            )
        normalized_limits = {}
        for tool_name, limit in max_concurrent_by_tool.items():
            require_non_empty_string(tool_name, "tool name")
            validate_limit(
                limit,
                f"limit for {tool_name}",
            )
            normalized_limits[tool_name] = limit
        ResourceLockManager._validate_timeout(
            acquisition_timeout
        )
        self.executor = executor
        self.max_concurrent_by_tool = normalized_limits
        self.default_max_concurrent = default_max_concurrent
        self.acquisition_timeout = acquisition_timeout
        self._guard = threading.Lock()
        self._entries = {}
        self._total_acquisitions = 0
        self._total_timeouts = 0

    def _get_limit(self, tool_name):
        return self.max_concurrent_by_tool.get(
            tool_name,
            self.default_max_concurrent,
        )

    def execute(self, request, *args, **kwargs):
        tool_name = getattr(request, "tool_name", None)
        if not isinstance(tool_name, str) or not tool_name:
            raise ValidationError(
                "request must contain a valid tool_name"
            )
        limit = self._get_limit(tool_name)
        # No configured limit: execute without a semaphore.
        if limit is None:
            return self.executor.execute(
                request,
                *args,
                **kwargs,
            )
        with self._guard:
            entry = self._entries.get(tool_name)
            if entry is None:
                entry = {
                    "semaphore": threading.BoundedSemaphore(limit),
                    "limit": limit,
                    "users": 0,
                    "active": 0,
                    "max_observed": 0,
                    "acquisitions": 0,
                    "timeouts": 0,
                }
                self._entries[tool_name] = entry
            elif entry["limit"] != limit:
                raise ValidationError(
                    f"Concurrency limit changed for active tool: "
                    f"{tool_name}"
                )
            entry["users"] += 1
        acquired = False
        try:
            if self.acquisition_timeout is None:
                acquired = entry["semaphore"].acquire()
            else:
                acquired = entry["semaphore"].acquire(
                    timeout=self.acquisition_timeout
                )
            if not acquired:
                with self._guard:
                    entry["timeouts"] += 1
                    self._total_timeouts += 1
                raise ToolConcurrencyAcquisitionTimeout(
                    tool_name=tool_name,
                    timeout_seconds=self.acquisition_timeout,
                )
            with self._guard:
                entry["active"] += 1
                entry["acquisitions"] += 1
                entry["max_observed"] = max(
                    entry["max_observed"],
                    entry["active"],
                )
                self._total_acquisitions += 1
            return self.executor.execute(
                request,
                *args,
                **kwargs,
            )
        finally:
            if acquired:
                with self._guard:
                    entry["active"] -= 1
                entry["semaphore"].release()
            with self._guard:
                entry["users"] -= 1
                if (
                    entry["users"] == 0
                    and self._entries.get(tool_name) is entry
                ):
                    del self._entries[tool_name]

    def snapshot(self):
        with self._guard:
            return {
                "active_tool_limits": len(self._entries),
                "total_acquisitions": self._total_acquisitions,
                "total_timeouts": self._total_timeouts,
                "tools": {
                    tool_name: {
                        "limit": entry["limit"],
                        "active": entry["active"],
                        "waiting_or_active": entry["users"],
                        "max_observed": entry["max_observed"],
                        "acquisitions": entry["acquisitions"],
                        "timeouts": entry["timeouts"],
                    }
                    for tool_name, entry in self._entries.items()
                },
            }
# PHASE 2: FRAMEWORK ADAPTER FOUNDATION
# ============================================================================
# PHASE 2: FRAMEWORK ADAPTER FOUNDATION
# ============================================================================
@dataclass(frozen=True)


class AgentToolCallEvent:
    tool_name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    call_id: str | None = None
    output: Any = None
    error: str | None = None
    started_at: str = field(default_factory=utc_timestamp)
    finished_at: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        validate_identifier(self.tool_name, "tool_name")
        if self.call_id is None:
            object.__setattr__(self, "call_id", new_id("call"))
        else:
            validate_identifier(self.call_id, "call_id")
        if not isinstance(self.arguments, Mapping):
            raise ValidationError("Tool call arguments must be a mapping")
        if not isinstance(self.metadata, Mapping):
            raise ValidationError("Tool call metadata must be a mapping")
        if self.error is not None and not isinstance(self.error, str):
            raise ValidationError("Tool call error must be a string or None")
        object.__setattr__(
            self, "arguments", normalize_json(dict(self.arguments))
        )
        object.__setattr__(
            self, "metadata", normalize_json(dict(self.metadata))
        )
        if self.output is not None:
            object.__setattr__(self, "output", normalize_json(self.output))

    def to_dict(self):
        return {
            "tool_name": self.tool_name,
            "arguments": safe_copy(dict(self.arguments)),
            "call_id": self.call_id,
            "output": safe_copy(self.output),
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "metadata": safe_copy(dict(self.metadata)),
        }


class AgentEventCollector:
    """Thread-safe collector for normalized agent tool-call events."""

    def __init__(self, maximum_events=10000):
        if (
            isinstance(maximum_events, bool)
            or not isinstance(maximum_events, int)
            or maximum_events <= 0
        ):
            raise ConfigurationError(
                "maximum_events must be a positive integer"
            )
        self.maximum_events = maximum_events
        self._events = []
        self._reserved_events = 0
        self._lock = threading.RLock()

    def record_tool_call(
        self,
        tool_name,
        arguments,
        *,
        call_id=None,
        output=None,
        error=None,
        started_at=None,
        finished_at=None,
        metadata=None,
        _reserved=False,
    ):
        event = AgentToolCallEvent(
            tool_name=tool_name,
            arguments=arguments,
            call_id=call_id,
            output=output,
            error=error,
            started_at=started_at or utc_timestamp(),
            finished_at=finished_at,
            metadata=metadata or {},
        )
        with self._lock:
            if _reserved:
                if self._reserved_events <= 0:
                    raise ConfigurationError(
                        "No reserved event slot is available"
                    )
                self._reserved_events -= 1
            elif (
                len(self._events) + self._reserved_events
                >= self.maximum_events
            ):
                raise ExecutionLimitExceeded(
                    "Maximum adapter event capacity exceeded"
                )
            self._events.append(event)
        return event

    def reserve_slot(self):
        with self._lock:
            if (
                len(self._events) + self._reserved_events
                >= self.maximum_events
            ):
                raise ExecutionLimitExceeded(
                    "Maximum adapter event capacity exceeded"
                )
            self._reserved_events += 1

    def release_slot(self):
        with self._lock:
            if self._reserved_events <= 0:
                raise ConfigurationError(
                    "No reserved event slot is available to release"
                )
            self._reserved_events -= 1

    def snapshot(self):
        with self._lock:
            return tuple(self._events)

    def to_list(self):
        return [event.to_dict() for event in self.snapshot()]

    def clear(self):
        with self._lock:
            self._events.clear()

    def __len__(self):
        with self._lock:
            return len(self._events)


class AgentToolCallRecorder:
    """Executes tools and records their observed calls."""

    def __init__(self, collector=None):
        if collector is None:
            collector = AgentEventCollector()
        if not isinstance(collector, AgentEventCollector):
            raise ConfigurationError(
                "collector must be an AgentEventCollector"
            )
        self.collector = collector

    def invoke(
        self,
        tool_name,
        arguments,
        tool,
        *,
        call_id=None,
        metadata=None,
    ):
        validate_identifier(tool_name, "tool_name")
        if not isinstance(arguments, Mapping):
            raise ValidationError("Tool arguments must be a mapping")
        if not callable(tool):
            raise ConfigurationError("tool must be callable")
        if metadata is None:
            metadata = {}
        elif not isinstance(metadata, Mapping):
            raise ValidationError("Tool metadata must be a mapping")
        if call_id is not None:
            validate_identifier(call_id, "call_id")
        normalized_arguments = normalize_json(dict(arguments))
        normalized_metadata = normalize_json(dict(metadata))
        # Reserve capacity before performing an external side effect.
        self.collector.reserve_slot()
        started_at = utc_timestamp()
        try:
            output = tool(**normalized_arguments)
        except Exception as exc:
            try:
                self.collector.record_tool_call(
                    tool_name,
                    normalized_arguments,
                    call_id=call_id,
                    error=f"{type(exc).__name__}: {exc}",
                    started_at=started_at,
                    finished_at=utc_timestamp(),
                    metadata=normalized_metadata,
                    _reserved=True,
                )
            except Exception:
                self.collector.release_slot()
            raise
        try:
            self.collector.record_tool_call(
                tool_name,
                normalized_arguments,
                call_id=call_id,
                output=output,
                started_at=started_at,
                finished_at=utc_timestamp(),
                metadata=normalized_metadata,
                _reserved=True,
            )
        except Exception:
            self.collector.release_slot()
            raise
        return output


class AgentAdapter:
    """
    Framework-neutral adapter contract.
    Implementations translate a framework's native execution into
    a normal Python result and report observed tool calls to `events`.
    """

    def __init__(self, framework, version=None):
        self.framework = validate_identifier(framework, "framework")
        if version is not None and not isinstance(version, str):
            raise ConfigurationError("Adapter version must be a string")
        self.version = version

    def run(self, agent, input, *, context=None, events):
        raise NotImplementedError(
            "Agent adapters must implement run()"
        )


class OpenAIAgentsAdapter(AgentAdapter):
    """Adapter for the OpenAI Agents SDK using lifecycle hooks."""

    def __init__(self, version=None, *, max_turns=None, run_config=None):
        try:
            from agents import Runner, RunHooks
        except ImportError as exc:
            raise ConfigurationError(
                "OpenAI Agents SDK is optional. Install it with "
                "'pip install openai-agents'."
            ) from exc
        if (
            max_turns is not None
            and (
                isinstance(max_turns, bool)
                or not isinstance(max_turns, int)
                or max_turns <= 0
            )
        ):
            raise ConfigurationError(
                "max_turns must be a positive integer or None"
            )
        super().__init__(
            framework="openai_agents",
            version=version,
        )
        self._runner = Runner
        self._run_hooks_base = RunHooks
        self.max_turns = max_turns
        self.run_config = run_config

    def run(self, agent, input, *, context=None, events):
        adapter = self
        class IntegrityRunHooks(adapter._run_hooks_base):

            def __init__(self):
                self._pending = {}
                self._lock = threading.RLock()

            async def on_tool_start(self, context, agent, tool):
                tool_name = (
                    getattr(context, "tool_name", None)
                    or getattr(tool, "name", None)
                )
                validate_identifier(tool_name, "tool_name")
                raw_arguments = getattr(
                    context,
                    "tool_arguments",
                    {},
                )
                if isinstance(raw_arguments, str):
                    try:
                        raw_arguments = json.loads(raw_arguments)
                    except (TypeError, ValueError):
                        raw_arguments = {
                            "raw_arguments": raw_arguments
                        }
                if not isinstance(raw_arguments, Mapping):
                    raw_arguments = {}
                normalized_arguments = normalize_json(
                    dict(raw_arguments)
                )
                raw_call_id = getattr(
                    context,
                    "tool_call_id",
                    None,
                )
                call_id = (
                    str(raw_call_id)
                    if raw_call_id is not None
                    else new_id("openai_call")
                )
                validate_identifier(call_id, "call_id")
                # Reserve evidence capacity before the tool executes.
                events.reserve_slot()
                pending_key = (
                    str(raw_call_id)
                    if raw_call_id is not None
                    else f"context:{id(context)}"
                )
                with self._lock:
                    self._pending[pending_key] = {
                        "tool_name": tool_name,
                        "arguments": normalized_arguments,
                        "call_id": call_id,
                        "started_at": utc_timestamp(),
                    }

            async def on_tool_end(self, context, agent, tool, result):
                raw_call_id = getattr(
                    context,
                    "tool_call_id",
                    None,
                )
                pending_key = (
                    str(raw_call_id)
                    if raw_call_id is not None
                    else f"context:{id(context)}"
                )
                with self._lock:
                    pending = self._pending.pop(
                        pending_key,
                        None,
                    )
                if pending is None:
                    return
                metadata = {
                    "source": "openai_agents",
                    "observation": "tool_end_hook",
                }
                # The OpenAI Agents SDK default failure handler converts
                # tool exceptions into this generic result string.
                sdk_failure_message = (
                    "An error occurred while running the tool."
                )
                error = None
                if result == sdk_failure_message:
                    normalized_output = None
                    error = (
                        "OpenAI Agents SDK reported tool execution failure; "
                        "the default handler suppressed the original exception."
                    )
                    metadata["failure_handler"] = "openai_agents_default"
                else:
                    try:
                        normalized_output = normalize_json(result)
                    except Exception:
                        normalized_output = None
                        metadata["output_capture_error"] = (
                            type(result).__name__
                        )
                try:
                    events.record_tool_call(
                        pending["tool_name"],
                        pending["arguments"],
                        call_id=pending["call_id"],
                        output=normalized_output,
                        error=error,
                        started_at=pending["started_at"],
                        finished_at=utc_timestamp(),
                        metadata=metadata,
                        _reserved=True,
                    )
                except Exception:
                    events.release_slot()
                    raise

            def close_pending(self):
                with self._lock:
                    pending_calls = list(self._pending.values())
                    self._pending.clear()
                for pending in pending_calls:
                    try:
                        events.record_tool_call(
                            pending["tool_name"],
                            pending["arguments"],
                            call_id=pending["call_id"],
                            output=None,
                            error=(
                                "Tool execution ended without a terminal callback."
                            ),
                            started_at=pending["started_at"],
                            finished_at=utc_timestamp(),
                            metadata={
                                "source": "openai_agents",
                                "observation": "missing_terminal_callback",
                            },
                            _reserved=True,
                        )
                    except Exception:
                        events.release_slot()
        hooks = IntegrityRunHooks()
        kwargs = {
            "context": context,
            "hooks": hooks,
        }
        if self.max_turns is not None:
            kwargs["max_turns"] = self.max_turns
        if self.run_config is not None:
            kwargs["run_config"] = self.run_config
        try:
            result = self._runner.run_sync(
                agent,
                input,
                **kwargs,
            )
        finally:
            hooks.close_pending()
        return getattr(result, "final_output", result)


class LangGraphAdapter(AgentAdapter):
    """Adapter for compiled LangGraph workflows."""

    def __init__(self, version=None, *, invoke_config=None):
        try:
            import langgraph
            from langchain_core.callbacks import BaseCallbackHandler
        except ImportError as exc:
            raise ConfigurationError(
                "LangGraph is optional. Install it with "
                "'pip install -e .[langgraph]'."
            ) from exc
        if invoke_config is not None and not isinstance(
            invoke_config, Mapping
        ):
            raise ConfigurationError(
                "invoke_config must be a mapping or None"
            )
        super().__init__(
            framework="langgraph",
            version=version or getattr(langgraph, "__version__", None),
        )
        self._callback_base = BaseCallbackHandler
        self.invoke_config = dict(invoke_config or {})

    def run(self, agent, input, *, context=None, events):
        adapter = self
        class IntegrityCallbackHandler(adapter._callback_base):

            def __init__(self):
                self._pending = {}
                self._lock = threading.RLock()
                # Capacity failures must stop execution before tool effects.
                self.raise_error = True
                self.run_inline = True
            @staticmethod

            def _arguments(inputs, input_str):
                if isinstance(inputs, Mapping):
                    return normalize_json(dict(inputs))
                if isinstance(input_str, str):
                    try:
                        parsed = json.loads(input_str)
                    except (TypeError, ValueError):
                        parsed = input_str
                    if isinstance(parsed, Mapping):
                        return normalize_json(dict(parsed))
                    return normalize_json({"input": parsed})
                return {}

            def on_tool_start(
                self,
                serialized,
                input_str,
                *,
                run_id,
                parent_run_id=None,
                tags=None,
                metadata=None,
                inputs=None,
                **kwargs,
            ):
                tool_name = (
                    serialized.get("name")
                    if isinstance(serialized, Mapping)
                    else None
                )
                if not isinstance(tool_name, str) or not tool_name:
                    tool_name = "langchain_tool"
                validate_identifier(tool_name, "tool_name")
                normalized_arguments = self._arguments(
                    inputs,
                    input_str,
                )
                run_key = str(run_id)
                native_tool_call_id = (
                    (metadata or {}).get("tool_call_id")
                    or kwargs.get("tool_call_id")
                )
                event_metadata = {
                    "source": "langgraph",
                    "observation": "tool_start_callback",
                    "run_id": run_key,
                }
                if parent_run_id is not None:
                    event_metadata["parent_run_id"] = str(
                        parent_run_id
                    )
                if native_tool_call_id is not None:
                    event_metadata["tool_call_id"] = str(
                        native_tool_call_id
                    )
                if tags:
                    event_metadata["tags"] = list(tags)
                events.reserve_slot()
                try:
                    with self._lock:
                        if run_key in self._pending:
                            raise ConfigurationError(
                                "Duplicate LangGraph tool run ID"
                            )
                        self._pending[run_key] = {
                            "tool_name": tool_name,
                            "arguments": normalized_arguments,
                            "call_id": run_key,
                            "started_at": utc_timestamp(),
                            "metadata": event_metadata,
                        }
                except Exception:
                    events.release_slot()
                    raise

            def _finish(self, run_id, *, output=None, error=None):
                run_key = str(run_id)
                with self._lock:
                    pending = self._pending.pop(run_key, None)
                if pending is None:
                    return
                event_metadata = dict(pending["metadata"])
                normalized_output = None
                error_text = None
                if error is not None:
                    error_text = (
                        f"{type(error).__name__}: {error}"
                    )
                    event_metadata["observation"] = (
                        "tool_error_callback"
                    )
                else:
                    event_metadata["observation"] = (
                        "tool_end_callback"
                    )
                    try:
                        normalized_output = normalize_json(output)
                    except Exception:
                        event_metadata["output_capture_error"] = (
                            type(output).__name__
                        )
                try:
                    events.record_tool_call(
                        pending["tool_name"],
                        pending["arguments"],
                        call_id=pending["call_id"],
                        output=normalized_output,
                        error=error_text,
                        started_at=pending["started_at"],
                        finished_at=utc_timestamp(),
                        metadata=event_metadata,
                        _reserved=True,
                    )
                except Exception:
                    events.release_slot()
                    raise

            def on_tool_end(
                self,
                output,
                *,
                run_id,
                parent_run_id=None,
                **kwargs,
            ):
                self._finish(run_id, output=output)

            def on_tool_error(
                self,
                error,
                *,
                run_id,
                parent_run_id=None,
                **kwargs,
            ):
                self._finish(run_id, error=error)

            def close_pending(self):
                with self._lock:
                    pending_items = list(self._pending.items())
                    self._pending.clear()
                for _, pending in pending_items:
                    metadata = dict(pending["metadata"])
                    metadata["observation"] = (
                        "missing_terminal_callback"
                    )
                    try:
                        events.record_tool_call(
                            pending["tool_name"],
                            pending["arguments"],
                            call_id=pending["call_id"],
                            error=(
                                "Tool execution ended without a "
                                "terminal callback."
                            ),
                            started_at=pending["started_at"],
                            finished_at=utc_timestamp(),
                            metadata=metadata,
                            _reserved=True,
                        )
                    except Exception:
                        events.release_slot()
                        raise
        if not callable(getattr(agent, "invoke", None)):
            raise ConfigurationError(
                "LangGraphAdapter requires a compiled graph "
                "with an invoke() method"
            )
        handler = IntegrityCallbackHandler()
        config = dict(self.invoke_config)
        existing_callbacks = config.get("callbacks")
        if existing_callbacks is None:
            callbacks = []
        elif isinstance(existing_callbacks, (list, tuple)):
            callbacks = list(existing_callbacks)
        else:
            raise ConfigurationError(
                "invoke_config callbacks must be a list or tuple"
            )
        callbacks.append(handler)
        config["callbacks"] = callbacks
        try:
            if context is not None:
                return agent.invoke(
                    input,
                    config=config,
                    context=context,
                )
            return agent.invoke(input, config=config)
        finally:
            handler.close_pending()


class CrewAIAdapter(AgentAdapter):
    """Observe CrewAI tool calls through its native event bus."""

    def __init__(self, version=None):
        try:
            import crewai
            from crewai.events.event_bus import crewai_event_bus
            from crewai.events.types.tool_usage_events import (
                ToolUsageStartedEvent,
                ToolUsageFinishedEvent,
                ToolUsageErrorEvent,
            )
        except ImportError as exc:
            raise ConfigurationError(
                "CrewAI is optional. Install with 'pip install -e .[crewai]'."
            ) from exc
        super().__init__(
            framework='crewai',
            version=version or getattr(crewai, '__version__', None),
        )
        self._bus = crewai_event_bus
        self._lock = threading.RLock()
        self._run_lock = threading.RLock()
        self._collector = None
        self._active_ids = set()
        self._pending = defaultdict(deque)
        self._bus.on(ToolUsageStartedEvent)(self._on_start)
        self._bus.on(ToolUsageFinishedEvent)(self._on_finish)
        self._bus.on(ToolUsageErrorEvent)(self._on_error)
    @staticmethod

    def _args(value):
        if isinstance(value, Mapping):
            return normalize_json(dict(value))
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (TypeError, ValueError):
                return {'raw_arguments': value}
            return normalize_json(dict(value)) if isinstance(value, Mapping) else normalize_json({'input': value})
        return {}
    @staticmethod

    def _key(name, args):
        return name, canonical_json(args)
    @staticmethod

    def _time(value):
        return value.isoformat() if hasattr(value, 'isoformat') else (str(value) if value is not None else utc_timestamp())

    def _matches(self, event):
        with self._lock:
            if self._collector is None:
                return False
            active = set(self._active_ids)
        values = (
            getattr(event, 'agent_key', None),
            getattr(event, 'agent_role', None),
            getattr(event, 'agent_id', None),
            getattr(event, 'task_id', None),
        )
        return any(v is not None and str(v) in active for v in values)

    def _on_start(self, source, event):
        if not self._matches(event):
            return
        name = getattr(event, 'tool_name', None)
        validate_identifier(name, 'tool_name')
        args = self._args(getattr(event, 'tool_args', {}))
        key = self._key(name, args)
        with self._lock:
            collector = self._collector
        if collector is None:
            return
        collector.reserve_slot()
        call_id = str(getattr(event, 'event_id', None) or new_id('crewai_call'))
        try:
            validate_identifier(call_id, 'call_id')
        except ValidationError:
            call_id = new_id('crewai_call')
        pending = {
            'tool_name': name,
            'arguments': args,
            'call_id': call_id,
            'started_at': self._time(getattr(event, 'started_at', None)),
            'metadata': {
                'source': 'crewai',
                'observation': 'tool_usage_started_event',
                'agent_key': getattr(event, 'agent_key', None),
                'agent_role': getattr(event, 'agent_role', None),
                'task_id': str(getattr(event, 'task_id', '')) or None,
            },
        }
        with self._lock:
            self._pending[key].append(pending)

    def _pop(self, event):
        if not self._matches(event):
            return None
        name = getattr(event, 'tool_name', None)
        if not isinstance(name, str) or not name:
            return None
        try:
            key = self._key(name, self._args(getattr(event, 'tool_args', {})))
        except Exception:
            return None
        with self._lock:
            queue = self._pending.get(key)
            if not queue:
                return None
            item = queue.popleft()
            if not queue:
                self._pending.pop(key, None)
            return item

    def _record(self, pending, event, error=None):
        if pending is None:
            return
        metadata = dict(pending['metadata'])
        metadata['observation'] = 'tool_usage_error_event' if error is not None else 'tool_usage_finished_event'
        output = getattr(event, 'output', None) if event is not None else None
        try:
            output = normalize_json(output) if output is not None else None
        except Exception:
            output = None
            metadata['output_capture_error'] = type(getattr(event, 'output', None)).__name__
        if error is not None and not isinstance(error, str):
            error = f'{type(error).__name__}: {error}'
        with self._lock:
            collector = self._collector
        if collector is None:
            return
        try:
            collector.record_tool_call(
                pending['tool_name'], pending['arguments'],
                call_id=pending['call_id'], output=output, error=error,
                started_at=pending['started_at'],
                finished_at=self._time(getattr(event, 'finished_at', None) if event is not None else None),
                metadata=metadata, _reserved=True,
            )
        except Exception:
            collector.release_slot()
            raise

    def _on_finish(self, source, event):
        pending = self._pop(event)
        self._record(pending, event, getattr(event, 'failure', None))

    def _on_error(self, source, event):
        pending = self._pop(event)
        self._record(pending, event, getattr(event, 'error', 'CrewAI tool failed'))

    def _close_pending(self):
        with self._lock:
            collector = self._collector
            pending = [item for queue in self._pending.values() for item in queue]
            self._pending.clear()
        if collector is None:
            return
        for item in pending:
            metadata = dict(item['metadata'])
            metadata['observation'] = 'missing_terminal_callback'
            try:
                collector.record_tool_call(
                    item['tool_name'], item['arguments'], call_id=item['call_id'],
                    error='CrewAI execution ended without a terminal tool event.',
                    started_at=item['started_at'], finished_at=utc_timestamp(),
                    metadata=metadata, _reserved=True,
                )
            except Exception:
                collector.release_slot()
                raise

    def run(self, agent, input, *, context=None, events):
        kickoff = getattr(agent, 'kickoff', None)
        if not callable(kickoff):
            raise ConfigurationError('CrewAIAdapter requires a Crew object with kickoff().')
        if context is not None:
            raise ConfigurationError('CrewAIAdapter does not support a separate context argument.')
        if not isinstance(input, Mapping):
            raise ValidationError('CrewAI kickoff input must be a mapping.')
        active = set()
        for item in getattr(agent, 'agents', ()) or ():
            for attr in ('key', 'role', 'id'):
                value = getattr(item, attr, None)
                if value is not None:
                    active.add(str(value))
        for item in getattr(agent, 'tasks', ()) or ():
            value = getattr(item, 'id', None)
            if value is not None:
                active.add(str(value))
        with self._run_lock:
            with self._lock:
                self._collector = events
                self._active_ids = active
            try:
                result = kickoff(inputs=dict(input))
            finally:
                flush = getattr(self._bus, 'flush', None)
                if callable(flush):
                    try:
                        flush()
                    except Exception:
                        pass
                try:
                    self._close_pending()
                finally:
                    with self._lock:
                        self._collector = None
                        self._active_ids = set()
        if hasattr(result, 'raw'):
            return result.raw
        dump = getattr(result, 'model_dump', None)
        if callable(dump):
            try:
                return dump(mode='json')
            except TypeError:
                return dump()
        convert = getattr(result, 'to_dict', None)
        return convert() if callable(convert) else result


class MCPClientAdapter:
    """Record MCP Client/ClientSession call_tool requests and responses."""

    def __init__(self, client, *, events=None):
        if not callable(getattr(client, 'call_tool', None)):
            raise ConfigurationError('MCPClientAdapter requires a client with call_tool().')
        events = AgentEventCollector() if events is None else events
        if not isinstance(events, AgentEventCollector):
            raise ConfigurationError('events must be an AgentEventCollector.')
        self.client = client
        self.events = events
        self.framework = 'mcp'
    @staticmethod

    def _snapshot(result):
        if isinstance(result, Mapping):
            return normalize_json(dict(result))
        for name in ('model_dump', 'to_dict', 'dict'):
            method = getattr(result, name, None)
            if callable(method):
                try:
                    value = method(mode='json')
                except TypeError:
                    value = method()
                return normalize_json(value)
        try:
            return normalize_json(vars(result))
        except Exception:
            return {'type': type(result).__name__, 'value': str(result)}

    async def call_tool(self, name, arguments=None, **kwargs):
        validate_identifier(name, 'tool_name')
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            raise ValidationError('MCP tool arguments must be a mapping.')
        args = normalize_json(dict(arguments))
        call_id = new_id('mcp_call')
        started = utc_timestamp()
        self.events.reserve_slot()
        try:
            result = await self.client.call_tool(name, args, **kwargs)
        except BaseException as exc:
            try:
                self.events.record_tool_call(
                    name, args, call_id=call_id,
                    error=f'{type(exc).__name__}: {exc}',
                    started_at=started, finished_at=utc_timestamp(),
                    metadata={'source': 'mcp', 'observation': 'call_tool_exception'},
                    _reserved=True,
                )
            except Exception:
                self.events.release_slot()
            raise
        try:
            snapshot = self._snapshot(result)
            is_error = bool(getattr(result, 'isError', getattr(result, 'is_error', False)))
            texts = [str(item.text) for item in (getattr(result, 'content', ()) or ()) if getattr(item, 'text', None)]
            error = ('MCP server returned isError=true' + (': ' + '; '.join(texts) if texts else '')) if is_error else None
            self.events.record_tool_call(
                name, args, call_id=call_id, output=snapshot, error=error,
                started_at=started, finished_at=utc_timestamp(),
                metadata={'source': 'mcp', 'observation': 'call_tool_result', 'is_error': is_error},
                _reserved=True,
            )
        except Exception:
            self.events.release_slot()
            raise
        return result

    def __getattr__(self, name):
        if name == 'client':
            raise AttributeError(name)
        return getattr(self.client, name)


class CallableAgentAdapter(AgentAdapter):
    """Adapter for a normal Python callable: agent(input) -> output."""

    def __init__(self, framework="custom", version=None):
        super().__init__(framework=framework, version=version)

    def run(self, agent, input, *, context=None, events):
        if not callable(agent):
            raise ConfigurationError(
                "CallableAgentAdapter requires a callable agent"
            )
        return agent(input)
@dataclass(frozen=True)


class AgentRunResult:
    framework: str
    success: bool
    output: Any = None
    error: str | None = None
    duration_seconds: float = 0.0
    tool_calls: tuple[AgentToolCallEvent, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)
    started_at: str | None = None
    finished_at: str | None = None

    def to_dict(self):
        return {
            "framework": self.framework,
            "success": self.success,
            "output": safe_copy(self.output),
            "error": self.error,
            "duration_seconds": self.duration_seconds,
            "tool_calls": [event.to_dict() for event in self.tool_calls],
            "metadata": safe_copy(dict(self.metadata)),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


class AgentAdapterRegistry:
    """Thread-safe registry of framework adapters."""

    def __init__(self):
        self._adapters = {}
        self._lock = threading.RLock()

    def register(self, adapter, *, overwrite=False):
        if not isinstance(adapter, AgentAdapter):
            raise ConfigurationError(
                "Registered adapter must inherit from AgentAdapter"
            )
        if not isinstance(overwrite, bool):
            raise ConfigurationError("overwrite must be a boolean")
        with self._lock:
            if adapter.framework in self._adapters and not overwrite:
                raise ConfigurationError(
                    f"Adapter already registered: {adapter.framework}"
                )
            self._adapters[adapter.framework] = adapter
        return adapter

    def get(self, framework):
        validate_identifier(framework, "framework")
        with self._lock:
            adapter = self._adapters.get(framework)
        if adapter is None:
            raise ConfigurationError(
                f"No adapter registered for framework: {framework}"
            )
        return adapter

    def unregister(self, framework):
        validate_identifier(framework, "framework")
        with self._lock:
            return self._adapters.pop(framework, None)

    def names(self):
        with self._lock:
            return tuple(sorted(self._adapters))

    def count(self):
        with self._lock:
            return len(self._adapters)


class AgentAdapterRunner:
    """Executes an adapter and returns one normalized result format."""

    def execute(
        self,
        adapter,
        agent,
        input,
        *,
        context=None,
        metadata=None,
    ):
        if not isinstance(adapter, AgentAdapter):
            raise ConfigurationError(
                "adapter must inherit from AgentAdapter"
            )
        if not isinstance(metadata or {}, Mapping):
            raise ValidationError("metadata must be a mapping")
        normalized_metadata = normalize_json(dict(metadata or {}))
        events = AgentEventCollector()
        started_at = utc_timestamp()
        started_clock = monotonic_timestamp()
        output = None
        error = None
        success = False
        try:
            normalized_input = normalize_json(input)
            raw_output = adapter.run(
                agent,
                normalized_input,
                context=context,
                events=events,
            )
            output = normalize_json(raw_output)
            success = True
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finished_at = utc_timestamp()
        return AgentRunResult(
            framework=adapter.framework,
            success=success,
            output=output,
            error=error,
            duration_seconds=elapsed_time(started_clock),
            tool_calls=events.snapshot(),
            metadata=normalized_metadata,
            started_at=started_at,
            finished_at=finished_at,
        )
# ========================================================================
# ACTION INTEGRITY
# ========================================================================


class ActionIntegrityError(Exception):
    """Base exception for action-integrity enforcement."""


class PolicyConfigurationError(ActionIntegrityError):
    pass


class ActionPolicyEvaluationError(ActionIntegrityError):
    pass


class PolicyDenied(ActionIntegrityError):

    def __init__(self, message: str, decision: "ActionPolicyDecision | None" = None):
        super().__init__(message)
        self.decision = decision


class ApprovalRequired(ActionIntegrityError):

    def __init__(self, decision: "ActionPolicyDecision"):
        super().__init__("Action requires an approval token")
        self.decision = decision


class ApprovalError(ActionIntegrityError):
    pass


def _json_value(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ActionPolicyEvaluationError(f"Value is not JSON-compatible: {exc}") from exc


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _path_value(data: Any, path: str) -> Any:
    current = data
    for part in path.split(".") if path else []:
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        elif isinstance(current, (list, tuple)) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return _MISSING
    return current


class _Missing:
    pass
_MISSING = _Missing()
@dataclass(frozen=True)


class Principal:
    principal_id: str
    roles: tuple[str, ...] = ()
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.principal_id, str) or not self.principal_id.strip():
            raise PolicyConfigurationError("principal_id must be non-empty")
        if not isinstance(self.roles, tuple) or any(not isinstance(x, str) or not x for x in self.roles):
            raise PolicyConfigurationError("roles must be a tuple of non-empty strings")
        object.__setattr__(self, "attributes", _json_value(dict(self.attributes)))
@dataclass(frozen=True)


class ActionRequest:
    tool_name: str
    arguments: Mapping[str, Any]
    principal: Principal = field(default_factory=lambda: Principal("anonymous"))
    resource: str | None = None
    action_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not self.tool_name.strip():
            raise PolicyConfigurationError("tool_name must be non-empty")
        if not isinstance(self.principal, Principal):
            raise PolicyConfigurationError("principal must be a Principal")
        object.__setattr__(self, "arguments", _json_value(dict(self.arguments)))
        object.__setattr__(self, "metadata", _json_value(dict(self.metadata)))
        if self.resource is not None and (not isinstance(self.resource, str) or not self.resource.strip()):
            raise PolicyConfigurationError("resource must be a non-empty string or None")

    def fingerprint_payload(self) -> dict[str, Any]:
        return {"tool_name": self.tool_name, "arguments": self.arguments,
                "principal_id": self.principal.principal_id, "roles": list(self.principal.roles),
                "resource": self.resource, "metadata": self.metadata}
    @property

    def fingerprint(self) -> str:
        return _digest(self.fingerprint_payload())
@dataclass(frozen=True)


class ActionPolicyRule:
    rule_id: str
    effect: str
    name: str = ""
    tool_patterns: tuple[str, ...] = ("*",)
    resource_patterns: tuple[str, ...] = ("*",)
    principal_ids: tuple[str, ...] = ()
    required_roles: tuple[str, ...] = ()
    conditions: tuple[Mapping[str, Any], ...] = ()
    priority: int = 100
    risk: int = 0
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.rule_id or not isinstance(self.rule_id, str):
            raise PolicyConfigurationError("rule_id must be non-empty")
        if self.effect not in {"allow", "deny", "require_approval"}:
            raise PolicyConfigurationError("effect must be allow, deny, or require_approval")
        for attr in ("tool_patterns", "resource_patterns", "principal_ids", "required_roles"):
            value = getattr(self, attr)
            if not isinstance(value, tuple) or any(not isinstance(x, str) or not x for x in value):
                raise PolicyConfigurationError(f"{attr} must be a tuple of non-empty strings")
        if isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise PolicyConfigurationError("priority must be an integer")
        if isinstance(self.risk, bool) or not isinstance(self.risk, int) or not 0 <= self.risk <= 100:
            raise PolicyConfigurationError("risk must be an integer from 0 to 100")
        if not isinstance(self.conditions, tuple):
            raise PolicyConfigurationError("conditions must be a tuple")
        object.__setattr__(self, "conditions", tuple(_json_value(dict(c)) for c in self.conditions))
@dataclass(frozen=True)


class ActionPolicyDecision:
    allowed: bool
    effect: str
    reason: str
    matched_rule_ids: tuple[str, ...]
    risk_score: int
    request_fingerprint: str
    approval_required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "effect": self.effect, "reason": self.reason,
                "matched_rule_ids": list(self.matched_rule_ids), "risk_score": self.risk_score,
                "request_fingerprint": self.request_fingerprint,
                "approval_required": self.approval_required}
@dataclass(frozen=True)


class PolicyAuditEvent:
    sequence: int
    event_id: str
    timestamp: float
    action_id: str
    principal_id: str
    tool_name: str
    resource: str | None
    event_type: str
    decision: Mapping[str, Any]
    previous_hash: str
    event_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {"sequence": self.sequence, "event_id": self.event_id, "timestamp": self.timestamp,
                "action_id": self.action_id, "principal_id": self.principal_id,
                "tool_name": self.tool_name, "resource": self.resource,
                "event_type": self.event_type, "decision": _json_value(self.decision),
                "previous_hash": self.previous_hash, "event_hash": self.event_hash}


class ActionPolicyEngine:
    """Thread-safe, deny-precedence policy evaluator with fail-closed defaults."""
    OPERATORS = {"eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "contains", "exists"}

    def __init__(self, rules: Iterable[ActionPolicyRule] = (), *, default_effect: str = "deny",
                 approval_threshold: int = 70):
        if default_effect not in {"allow", "deny"}:
            raise PolicyConfigurationError("default_effect must be allow or deny")
        if isinstance(approval_threshold, bool) or not isinstance(approval_threshold, int) or not 0 <= approval_threshold <= 100:
            raise PolicyConfigurationError("approval_threshold must be 0..100")
        self.default_effect = default_effect
        self.approval_threshold = approval_threshold
        self._lock = threading.RLock()
        self._rules: dict[str, ActionPolicyRule] = {}
        for rule in rules:
            self.add_rule(rule)

    def add_rule(self, rule: ActionPolicyRule) -> None:
        if not isinstance(rule, ActionPolicyRule):
            raise PolicyConfigurationError("rule must be a ActionPolicyRule")
        with self._lock:
            if rule.rule_id in self._rules:
                raise PolicyConfigurationError(f"Duplicate policy rule: {rule.rule_id}")
            self._rules[rule.rule_id] = rule

    def remove_rule(self, rule_id: str) -> None:
        with self._lock:
            if rule_id not in self._rules:
                raise PolicyConfigurationError(f"Unknown policy rule: {rule_id}")
            del self._rules[rule_id]

    def rules(self) -> tuple[ActionPolicyRule, ...]:
        with self._lock:
            return tuple(sorted(self._rules.values(), key=lambda r: (-r.priority, r.rule_id)))
    @classmethod

    def _condition_matches(cls, condition: Mapping[str, Any], request: ActionRequest) -> bool:
        path = condition.get("path")
        op = condition.get("operator")
        if not isinstance(path, str) or op not in cls.OPERATORS:
            raise ActionPolicyEvaluationError("Condition requires a valid path and supported operator")
        root = {"arguments": request.arguments, "principal": {
            "id": request.principal.principal_id, "roles": list(request.principal.roles),
            "attributes": request.principal.attributes}, "resource": request.resource,
            "tool_name": request.tool_name, "metadata": request.metadata}
        actual = _path_value(root, path)
        expected = condition.get("value")
        if op == "exists":
            return (actual is not _MISSING) is bool(expected)
        if actual is _MISSING:
            return op == "ne"
        try:
            if op == "eq": return actual == expected
            if op == "ne": return actual != expected
            if op == "in": return actual in expected
            if op == "not_in": return actual not in expected
            if op == "gt": return actual > expected
            if op == "gte": return actual >= expected
            if op == "lt": return actual < expected
            if op == "lte": return actual <= expected
            if op == "contains": return expected in actual
        except (TypeError, ValueError) as exc:
            raise ActionPolicyEvaluationError(f"Condition evaluation failed for {path}: {exc}") from exc
        raise ActionPolicyEvaluationError(f"Unsupported operator: {op}")

    def _matches(self, rule: ActionPolicyRule, request: ActionRequest) -> bool:
        if not rule.enabled:
            return False
        if not any(fnmatchcase(request.tool_name, p) for p in rule.tool_patterns):
            return False
        resource = request.resource or ""
        if not any(fnmatchcase(resource, p) for p in rule.resource_patterns):
            return False
        if rule.principal_ids and request.principal.principal_id not in rule.principal_ids:
            return False
        if rule.required_roles and not set(rule.required_roles).issubset(request.principal.roles):
            return False
        return all(self._condition_matches(c, request) for c in rule.conditions)

    def evaluate(self, request: ActionRequest) -> ActionPolicyDecision:
        if not isinstance(request, ActionRequest):
            raise ActionPolicyEvaluationError("request must be an ActionRequest")
        try:
            with self._lock:
                matched = [r for r in self._rules.values() if self._matches(r, request)]
            matched.sort(key=lambda r: (-r.priority, r.rule_id))
            ids = tuple(r.rule_id for r in matched)
            risk = max([r.risk for r in matched] + [0])
            denies = [r for r in matched if r.effect == "deny"]
            approvals = [r for r in matched if r.effect == "require_approval"]
            allows = [r for r in matched if r.effect == "allow"]
            # Explicit deny is absolute: neither approval nor risk scoring can override it.
            if denies:
                return ActionPolicyDecision(False, "deny", "Explicit deny rule matched", ids, risk, request.fingerprint)
            if risk >= self.approval_threshold and risk > 0:
                return ActionPolicyDecision(False, "require_approval", "Risk threshold requires approval", ids,
                                      risk, request.fingerprint, True)
            if approvals:
                return ActionPolicyDecision(False, "require_approval", "Approval rule matched", ids, risk,
                                      request.fingerprint, True)
            if allows:
                return ActionPolicyDecision(True, "allow", "Explicit allow rule matched", ids, risk, request.fingerprint)
            if self.default_effect == "allow":
                return ActionPolicyDecision(True, "allow", "Default allow policy", ids, risk, request.fingerprint)
            return ActionPolicyDecision(False, "deny", "No matching allow rule; default deny", ids, risk, request.fingerprint)
        except ActionPolicyEvaluationError:
            raise
        except Exception as exc:
            raise ActionPolicyEvaluationError(f"Policy evaluation failed: {exc}") from exc


class ApprovalManager:
    """Single-use approvals bound to one immutable action fingerprint."""

    def __init__(self):
        self._lock = threading.RLock()
        self._tokens: dict[str, dict[str, Any]] = {}

    def issue(self, request: ActionRequest, *, approved_by: str, ttl_seconds: float = 300.0) -> str:
        if not isinstance(request, ActionRequest):
            raise ApprovalError("request must be an ActionRequest")
        if not isinstance(approved_by, str) or not approved_by.strip():
            raise ApprovalError("approved_by must be non-empty")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)) or ttl_seconds <= 0:
            raise ApprovalError("ttl_seconds must be positive")
        token = uuid.uuid4().hex + uuid.uuid4().hex
        with self._lock:
            self._tokens[token] = {"fingerprint": request.fingerprint, "approved_by": approved_by,
                                   "expires_at": time.time() + ttl_seconds, "used": False}
        return token

    def consume(self, token: str, request: ActionRequest) -> str:
        with self._lock:
            item = self._tokens.get(token)
            if item is None:
                raise ApprovalError("Unknown approval token")
            if item["used"]:
                raise ApprovalError("Approval token has already been used")
            if time.time() >= item["expires_at"]:
                item["used"] = True
                raise ApprovalError("Approval token has expired")
            if item["fingerprint"] != request.fingerprint:
                raise ApprovalError("Approval token does not match this action")
            item["used"] = True
            return item["approved_by"]


class PolicyAuditLog:
    """Append-only, hash-chained in-memory policy audit log."""
    GENESIS = "0" * 64

    def __init__(self):
        self._lock = threading.RLock()
        self._events: list[PolicyAuditEvent] = []

    def append(self, request: ActionRequest, event_type: str, decision: Mapping[str, Any]) -> PolicyAuditEvent:
        with self._lock:
            previous = self._events[-1].event_hash if self._events else self.GENESIS
            payload = {"sequence": len(self._events) + 1, "event_id": str(uuid.uuid4()),
                       "timestamp": time.time(), "action_id": request.action_id,
                       "principal_id": request.principal.principal_id, "tool_name": request.tool_name,
                       "resource": request.resource, "event_type": event_type,
                       "decision": _json_value(dict(decision)), "previous_hash": previous}
            event_hash = _digest(payload)
            event = PolicyAuditEvent(**payload, event_hash=event_hash)
            self._events.append(event)
            return event

    def events(self) -> tuple[PolicyAuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def verify(self) -> bool:
        with self._lock:
            previous = self.GENESIS
            for index, event in enumerate(self._events, 1):
                payload = {"sequence": event.sequence, "event_id": event.event_id,
                           "timestamp": event.timestamp, "action_id": event.action_id,
                           "principal_id": event.principal_id, "tool_name": event.tool_name,
                           "resource": event.resource, "event_type": event.event_type,
                           "decision": event.decision, "previous_hash": event.previous_hash}
                if event.sequence != index or event.previous_hash != previous or _digest(payload) != event.event_hash:
                    return False
                previous = event.event_hash
            return True

    def export(self) -> dict[str, Any]:
        return {"events": [e.to_dict() for e in self.events()], "valid": self.verify()}


class ActionIntegrityGuard:
    """Enforce policy before calling a side-effecting handler; fail closed."""

    def __init__(self, engine: ActionPolicyEngine, *, approvals: ApprovalManager | None = None,
                 audit_log: PolicyAuditLog | None = None, fail_closed: bool = True):
        if not isinstance(engine, ActionPolicyEngine):
            raise PolicyConfigurationError("engine must be a ActionPolicyEngine")
        self.engine = engine
        self.approvals = approvals or ApprovalManager()
        self.audit_log = audit_log or PolicyAuditLog()
        self.fail_closed = bool(fail_closed)

    def execute(self, request: ActionRequest, handler: Callable[..., Any], *,
                approval_token: str | None = None, handler_kwargs: Mapping[str, Any] | None = None) -> Any:
        if not callable(handler):
            raise PolicyConfigurationError("handler must be callable")
        try:
            decision = self.engine.evaluate(request)
        except Exception as exc:
            self.audit_log.append(request, "policy_error", {"error": type(exc).__name__, "message": str(exc)})
            if self.fail_closed:
                raise ActionPolicyEvaluationError(f"Action blocked because policy evaluation failed: {exc}") from exc
            raise
        self.audit_log.append(request, "policy_evaluated", decision.to_dict())
        if decision.effect == "deny":
            self.audit_log.append(request, "action_blocked", decision.to_dict())
            raise PolicyDenied(decision.reason, decision)
        approved_by = None
        if decision.approval_required:
            if approval_token is None:
                self.audit_log.append(request, "approval_required", decision.to_dict())
                raise ApprovalRequired(decision)
            approved_by = self.approvals.consume(approval_token, request)
            self.audit_log.append(request, "approval_consumed", {"approved_by": approved_by,
                                   "request_fingerprint": request.fingerprint})
        self.audit_log.append(request, "action_authorized", {**decision.to_dict(), "approved_by": approved_by})
        try:
            call_arguments = request.arguments if handler_kwargs is None else handler_kwargs
            result = handler(**dict(call_arguments))
        except Exception as exc:
            self.audit_log.append(request, "action_failed", {"error": type(exc).__name__, "message": str(exc)})
            raise
        try:
            result_fingerprint = _digest(_json_value(result))
        except ActionPolicyEvaluationError:
            result_fingerprint = _digest({"type": type(result).__name__, "repr": repr(result)})
        self.audit_log.append(request, "action_succeeded", {"result_fingerprint": result_fingerprint})
        return result
# ========================================================================
# STATEFUL BUSINESS SANDBOX
# ========================================================================


class SandboxError(Exception):
    """Base error raised by the stateful sandbox."""


class SandboxValidationError(SandboxError):
    pass


class ResourceNotFoundError(SandboxError):
    pass


class RecordNotFoundError(SandboxError):
    pass


class DuplicateRecordError(SandboxError):
    pass


class ConcurrencyConflictError(SandboxError):
    pass


class IdempotencyConflictError(SandboxError):
    pass


def _json_copy(value: Any) -> Any:
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return json.loads(encoded)
    except (TypeError, ValueError, OverflowError) as exc:
        raise SandboxValidationError(f"Value is not JSON-compatible: {exc}") from exc


def _fingerprint(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")
@dataclass(frozen=True)


class ResourceDefinition:
    name: str
    primary_key: str = "id"
    required_fields: tuple[str, ...] = ()
    unique_fields: tuple[str, ...] = ()
    field_types: Mapping[str, type | tuple[type, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise SandboxValidationError("Resource name must be a non-empty string")
        if not isinstance(self.primary_key, str) or not self.primary_key.strip():
            raise SandboxValidationError("Primary key must be a non-empty string")
        for collection_name in ("required_fields", "unique_fields"):
            values = getattr(self, collection_name)
            if not isinstance(values, tuple) or any(not isinstance(v, str) or not v for v in values):
                raise SandboxValidationError(f"{collection_name} must be a tuple of non-empty strings")
        if not isinstance(self.field_types, Mapping):
            raise SandboxValidationError("field_types must be a mapping")
        object.__setattr__(self, "field_types", dict(self.field_types))
@dataclass(frozen=True)


class StateSnapshot:
    state: Mapping[str, Mapping[str, Mapping[str, Any]]]
    version: int
    created_at: str
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return {"state": _json_copy(self.state), "version": self.version,
                "created_at": self.created_at, "fingerprint": self.fingerprint}
@dataclass(frozen=True)


class SandboxEvent:
    event_id: str
    action_id: str
    operation: str
    resource: str
    record_id: str
    status: str
    version_before: int
    version_after: int
    before: Mapping[str, Any] | None
    after: Mapping[str, Any] | None
    fingerprint: str
    timestamp: str
    error: str | None = None
    idempotent_replay: bool = False

    def to_dict(self) -> dict[str, Any]:
        return _json_copy({
            "event_id": self.event_id, "action_id": self.action_id,
            "operation": self.operation, "resource": self.resource,
            "record_id": self.record_id, "status": self.status,
            "version_before": self.version_before, "version_after": self.version_after,
            "before": self.before, "after": self.after,
            "fingerprint": self.fingerprint, "timestamp": self.timestamp,
            "error": self.error, "idempotent_replay": self.idempotent_replay,
        })
@dataclass(frozen=True)


class SandboxAssertionResult:
    assertion_id: str
    passed: bool
    path: str
    operator: str
    expected: Any = None
    actual: Any = None
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return _json_copy({
            "assertion_id": self.assertion_id, "passed": self.passed,
            "path": self.path, "operator": self.operator,
            "expected": self.expected, "actual": self.actual,
            "message": self.message,
        })
@dataclass(frozen=True)


class SandboxAssertionReport:
    results: tuple[SandboxAssertionResult, ...]
    @property

    def passed(self) -> bool:
        return all(result.passed for result in self.results)
    @property

    def total(self) -> int:
        return len(self.results)
    @property

    def failures(self) -> tuple[SandboxAssertionResult, ...]:
        return tuple(result for result in self.results if not result.passed)

    def to_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "total": self.total,
                "failed": len(self.failures),
                "results": [item.to_dict() for item in self.results]}


class StatefulSandbox:
    """Thread-safe, domain-agnostic in-memory business-state simulator.
    Mutations are atomic per action. Snapshots are detached JSON copies. The
    append-only event history is retained across restore/reset operations.
    """
    OPERATIONS = {"create", "update", "upsert", "delete"}

    def __init__(self, resources: Iterable[ResourceDefinition] = ()) -> None:
        self._lock = threading.RLock()
        self._definitions: dict[str, ResourceDefinition] = {}
        self._state: dict[str, dict[str, dict[str, Any]]] = {}
        self._version = 0
        self._events: list[SandboxEvent] = []
        self._idempotency: dict[str, tuple[str, SandboxEvent]] = {}
        for definition in resources:
            self.register_resource(definition)
        self._baseline = self.snapshot()
    @property

    def version(self) -> int:
        with self._lock:
            return self._version

    def register_resource(self, definition: ResourceDefinition) -> None:
        if not isinstance(definition, ResourceDefinition):
            raise SandboxValidationError("definition must be a ResourceDefinition")
        with self._lock:
            if definition.name in self._definitions:
                raise SandboxValidationError(f"Resource already registered: {definition.name}")
            self._definitions[definition.name] = definition
            self._state[definition.name] = {}
            self._baseline = self.snapshot()

    def resource_names(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._definitions))

    def _definition(self, resource: str) -> ResourceDefinition:
        try:
            return self._definitions[resource]
        except KeyError as exc:
            raise ResourceNotFoundError(f"Unknown resource: {resource}") from exc

    def _validate_record(self, definition: ResourceDefinition, record: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(record, Mapping):
            raise SandboxValidationError("Record data must be a mapping")
        value = _json_copy(dict(record))
        missing = [key for key in definition.required_fields if key not in value]
        if missing:
            raise SandboxValidationError(f"Missing required fields: {', '.join(missing)}")
        for key, expected_type in definition.field_types.items():
            if key in value and (isinstance(value[key], bool) and expected_type in (int, float)):
                raise SandboxValidationError(f"Field '{key}' has invalid type")
            if key in value and not isinstance(value[key], expected_type):
                raise SandboxValidationError(f"Field '{key}' has invalid type")
        return value

    def _check_unique(self, resource: str, record_id: str, candidate: Mapping[str, Any]) -> None:
        definition = self._definition(resource)
        for field_name in definition.unique_fields:
            value = candidate.get(field_name)
            if value is None:
                continue
            for other_id, other in self._state[resource].items():
                if other_id != record_id and other.get(field_name) == value:
                    raise DuplicateRecordError(
                        f"Duplicate value for {resource}.{field_name}: {value!r}"
                    )

    def seed(self, resource: str, records: Iterable[Mapping[str, Any]], *, replace: bool = False) -> None:
        with self._lock:
            definition = self._definition(resource)
            incoming: dict[str, dict[str, Any]] = {}
            for raw in records:
                record = self._validate_record(definition, raw)
                if definition.primary_key not in record:
                    raise SandboxValidationError(f"Seed record requires '{definition.primary_key}'")
                record_id = str(record[definition.primary_key])
                if not record_id or record_id == "None":
                    raise SandboxValidationError("Record identifier must be non-empty")
                if record_id in incoming:
                    raise DuplicateRecordError(f"Duplicate seed identifier: {record_id}")
                incoming[record_id] = record
            original = self._state[resource]
            if original and not replace:
                raise DuplicateRecordError(f"Resource '{resource}' already contains records")
            previous = self._state[resource]
            self._state[resource] = incoming if replace else {**previous, **incoming}
            try:
                for record_id, record in self._state[resource].items():
                    self._check_unique(resource, record_id, record)
            except Exception:
                self._state[resource] = previous
                raise
            self._version += 1
            self._baseline = self.snapshot()

    def get(self, resource: str, record_id: str | int) -> dict[str, Any]:
        with self._lock:
            self._definition(resource)
            try:
                return _json_copy(self._state[resource][str(record_id)])
            except KeyError as exc:
                raise RecordNotFoundError(f"Record not found: {resource}/{record_id}") from exc

    def list_records(self, resource: str) -> list[dict[str, Any]]:
        with self._lock:
            self._definition(resource)
            return [_json_copy(item) for _, item in sorted(self._state[resource].items())]

    def snapshot(self) -> StateSnapshot:
        with self._lock:
            state = _json_copy(self._state)
            return StateSnapshot(state=state, version=self._version,
                                 created_at=_utc_now(), fingerprint=_fingerprint(state))

    def _append_system_event(self, action: str, before_version: int, before_state: Any, after_state: Any) -> None:
        self._events.append(SandboxEvent(
            event_id=str(uuid.uuid4()), action_id=action, operation=action,
            resource="*", record_id="*", status="succeeded",
            version_before=before_version, version_after=self._version,
            before=before_state, after=after_state,
            fingerprint=_fingerprint({"action": action, "version": self._version,
                                      "state": after_state}), timestamp=_utc_now(),
        ))

    def restore(self, snapshot: StateSnapshot) -> None:
        if not isinstance(snapshot, StateSnapshot):
            raise SandboxValidationError("snapshot must be a StateSnapshot")
        restored = _json_copy(snapshot.state)
        if _fingerprint(restored) != snapshot.fingerprint:
            raise SandboxValidationError("Snapshot fingerprint does not match its state")
        with self._lock:
            if set(restored) != set(self._definitions):
                raise SandboxValidationError("Snapshot resource definitions do not match this sandbox")
            for resource, records in restored.items():
                definition = self._definition(resource)
                if not isinstance(records, dict):
                    raise SandboxValidationError("Snapshot resource state must be a mapping")
                seen_unique: dict[str, set[str]] = {field_name: set() for field_name in definition.unique_fields}
                for record_id, record in records.items():
                    if str(record.get(definition.primary_key)) != str(record_id):
                        raise SandboxValidationError("Snapshot record key does not match primary key")
                    self._validate_record(definition, record)
                    for field_name in definition.unique_fields:
                        unique_value = record.get(field_name)
                        if unique_value is not None:
                            marker = json.dumps(unique_value, sort_keys=True, allow_nan=False)
                            if marker in seen_unique[field_name]:
                                raise SandboxValidationError(f"Snapshot violates unique field: {resource}.{field_name}")
                            seen_unique[field_name].add(marker)
            before_version = self._version
            before = _json_copy(self._state)
            self._state = restored
            self._idempotency.clear()
            self._version += 1
            after = _json_copy(self._state)
            self._append_system_event("restore", before_version, before, after)

    def reset(self) -> None:
        self.restore(self._baseline)
    @contextmanager

    def transaction(self):
        """Rollback all state mutations in the block if an exception escapes."""
        with self._lock:
            snapshot = self.snapshot()
            idempotency_before = dict(self._idempotency)
            try:
                yield self
            except BaseException:
                self.restore(snapshot)
                self._idempotency = idempotency_before
                raise

    def apply(self, action: Mapping[str, Any]) -> SandboxEvent:
        if not isinstance(action, Mapping):
            raise SandboxValidationError("Action must be a mapping")
        payload = _json_copy(dict(action))
        operation = payload.get("operation")
        resource = payload.get("resource")
        if operation not in self.OPERATIONS:
            raise SandboxValidationError(f"Unsupported operation: {operation!r}")
        if not isinstance(resource, str) or not resource:
            raise SandboxValidationError("Action requires a resource name")
        action_id = str(payload.get("action_id") or uuid.uuid4())
        record_id_value = payload.get("record_id")
        data = payload.get("data", {})
        expected_version = payload.get("expected_version")
        idempotency_key = payload.get("idempotency_key")
        fingerprint = _fingerprint(payload)
        with self._lock:
            definition = self._definition(resource)
            if idempotency_key is not None:
                if not isinstance(idempotency_key, str) or not idempotency_key.strip():
                    raise SandboxValidationError("idempotency_key must be a non-empty string")
                previous = self._idempotency.get(idempotency_key)
                if previous:
                    if previous[0] != fingerprint:
                        raise IdempotencyConflictError("Idempotency key was already used for a different action")
                    old = previous[1]
                    return SandboxEvent(
                        event_id=old.event_id, action_id=old.action_id, operation=old.operation,
                        resource=old.resource, record_id=old.record_id, status=old.status,
                        version_before=old.version_before, version_after=old.version_after,
                        before=_json_copy(old.before), after=_json_copy(old.after),
                        fingerprint=old.fingerprint, timestamp=old.timestamp,
                        error=old.error, idempotent_replay=True,
                    )
            version_before = self._version
            before = None
            after = None
            resolved_id = str(record_id_value) if record_id_value is not None else ""
            failure: Exception | None = None
            try:
                if expected_version is not None:
                    if isinstance(expected_version, bool) or not isinstance(expected_version, int):
                        raise SandboxValidationError("expected_version must be an integer")
                    if expected_version != self._version:
                        raise ConcurrencyConflictError(
                            f"Expected version {expected_version}, current version is {self._version}"
                        )
                records = self._state[resource]
                if operation in ("create", "upsert"):
                    if not isinstance(data, Mapping):
                        raise SandboxValidationError("Action data must be a mapping")
                    raw_data = _json_copy(dict(data))
                    raw_id = record_id_value if record_id_value is not None else raw_data.get(definition.primary_key)
                    if raw_id is None:
                        raise SandboxValidationError("Create/upsert requires record_id or primary key in data")
                    resolved_id = str(raw_id)
                    if not resolved_id or resolved_id == "None":
                        raise SandboxValidationError("Record identifier must be non-empty")
                    before = _json_copy(records[resolved_id]) if resolved_id in records else None
                    if definition.primary_key in raw_data and str(raw_data[definition.primary_key]) != resolved_id:
                        raise SandboxValidationError("record_id does not match record primary key")
                    raw_data[definition.primary_key] = raw_id
                    candidate = self._validate_record(definition, raw_data)
                    if operation == "create" and before is not None:
                        raise DuplicateRecordError(f"Record already exists: {resource}/{resolved_id}")
                    self._check_unique(resource, resolved_id, candidate)
                    records[resolved_id] = candidate
                    after = _json_copy(candidate)
                elif operation == "update":
                    if not isinstance(data, Mapping) or not data:
                        raise SandboxValidationError("Update requires a non-empty data mapping")
                    if record_id_value is None:
                        raise SandboxValidationError("Update requires record_id")
                    if resolved_id not in records:
                        raise RecordNotFoundError(f"Record not found: {resource}/{resolved_id}")
                    before = _json_copy(records[resolved_id])
                    candidate = {**before, **_json_copy(dict(data))}
                    if definition.primary_key in data and str(data[definition.primary_key]) != resolved_id:
                        raise SandboxValidationError("Primary key cannot be changed")
                    candidate[definition.primary_key] = before[definition.primary_key]
                    candidate = self._validate_record(definition, candidate)
                    self._check_unique(resource, resolved_id, candidate)
                    records[resolved_id] = candidate
                    after = _json_copy(candidate)
                else:  # delete
                    if record_id_value is None:
                        raise SandboxValidationError("Delete requires record_id")
                    if resolved_id not in records:
                        raise RecordNotFoundError(f"Record not found: {resource}/{resolved_id}")
                    before = _json_copy(records.pop(resolved_id))
                self._version += 1
                status, error = "succeeded", None
            except Exception as exc:
                # Mutations are validated before assignment or use a single dict operation;
                # restore the targeted record defensively if a later check fails.
                if before is not None and resolved_id:
                    records = self._state[resource]
                    if operation == "delete":
                        records[resolved_id] = _json_copy(before)
                    elif operation in ("create", "upsert", "update"):
                        records[resolved_id] = _json_copy(before)
                elif operation in ("create", "upsert") and resolved_id:
                    self._state[resource].pop(resolved_id, None)
                failure = exc
                status, error = "failed", f"{type(exc).__name__}: {exc}"
            event = SandboxEvent(
                event_id=str(uuid.uuid4()), action_id=action_id, operation=operation,
                resource=resource, record_id=resolved_id, status=status,
                version_before=version_before, version_after=self._version,
                before=before, after=after if status == "succeeded" else before,
                fingerprint=fingerprint, timestamp=_utc_now(), error=error,
            )
            self._events.append(event)
            if idempotency_key is not None and status == "succeeded":
                self._idempotency[idempotency_key] = (fingerprint, event)
            if failure is not None:
                raise failure
            return event

    def execute(self, actions: Iterable[Mapping[str, Any]], *, reset: bool = False) -> tuple[SandboxEvent, ...]:
        if reset:
            self.reset()
        results: list[SandboxEvent] = []
        with self.transaction():
            for action in actions:
                results.append(self.apply(action))
        return tuple(results)

    def replay(self, actions: Iterable[Mapping[str, Any]]) -> tuple[SandboxEvent, ...]:
        return self.execute(actions, reset=True)

    def events(self, *, since_version: int | None = None) -> tuple[SandboxEvent, ...]:
        with self._lock:
            values = self._events
            if since_version is not None:
                values = [event for event in values if event.version_after > since_version]
            return tuple(values)

    def verify(self, assertions: Iterable[Mapping[str, Any]]) -> SandboxAssertionReport:
        with self._lock:
            state = _json_copy(self._state)
        results: list[SandboxAssertionResult] = []
        for index, raw in enumerate(assertions):
            if not isinstance(raw, Mapping):
                raise SandboxValidationError("Each assertion must be a mapping")
            assertion = _json_copy(dict(raw))
            assertion_id = str(assertion.get("assertion_id") or f"assertion-{index + 1}")
            path = assertion.get("path")
            operator = assertion.get("operator", "eq")
            if not isinstance(path, str) or not path:
                raise SandboxValidationError("Assertion path must be a non-empty string")
            actual: Any = state
            exists = True
            for part in path.split("."):
                if isinstance(actual, dict) and part in actual:
                    actual = actual[part]
                else:
                    exists = False
                    actual = None
                    break
            expected = assertion.get("expected")
            checks = {
                "exists": lambda: exists,
                "not_exists": lambda: not exists,
                "eq": lambda: exists and actual == expected,
                "ne": lambda: exists and actual != expected,
                "gt": lambda: exists and actual > expected,
                "gte": lambda: exists and actual >= expected,
                "lt": lambda: exists and actual < expected,
                "lte": lambda: exists and actual <= expected,
                "contains": lambda: exists and expected in actual,
                "in": lambda: exists and actual in expected,
                "truthy": lambda: exists and bool(actual),
                "falsy": lambda: not exists or not bool(actual),
            }
            if operator not in checks:
                raise SandboxValidationError(f"Unsupported assertion operator: {operator}")
            try:
                passed = bool(checks[operator]())
                message = "Assertion passed" if passed else f"Expected {path} {operator} {expected!r}; got {actual!r}"
            except (TypeError, ValueError) as exc:
                passed = False
                message = f"Assertion evaluation error: {exc}"
            results.append(SandboxAssertionResult(assertion_id, passed, path, operator,
                                           expected, actual if exists else None, message))
        return SandboxAssertionReport(tuple(results))

    def export_evidence(self) -> dict[str, Any]:
        with self._lock:
            return {
                "version": self._version,
                "state": _json_copy(self._state),
                "state_fingerprint": _fingerprint(self._state),
                "events": [event.to_dict() for event in self._events],
            }

# ============================================================
# PHASE 6: ADVERSARIAL SCENARIO ENGINE
# ============================================================

@dataclass(frozen=True)
class AdversarialRule:
    """A configurable rule for inspecting untrusted agent data."""

    rule_id: str
    name: str
    pattern: str
    category: str = "custom"
    surfaces: tuple[str, ...] = ("arguments", "output")
    tool_patterns: tuple[str, ...] = ()
    severity: str = "high"
    action: str = "block"
    enabled: bool = True

    def __post_init__(self):
        require_non_empty_string(self.rule_id, "rule_id")
        require_non_empty_string(self.name, "name")
        require_non_empty_string(self.pattern, "pattern")
        require_non_empty_string(self.category, "category")

        if len(self.pattern) > 2000:
            raise ConfigurationError("Adversarial pattern is too long")

        if not isinstance(self.enabled, bool):
            raise ConfigurationError("enabled must be a boolean")

        if self.severity not in {"low", "medium", "high", "critical"}:
            raise ConfigurationError("Invalid adversarial severity")

        if self.action not in {"detect", "block"}:
            raise ConfigurationError("action must be detect or block")

        valid_surfaces = {"arguments", "output"}
        surfaces = tuple(self.surfaces)
        if not surfaces or any(item not in valid_surfaces for item in surfaces):
            raise ConfigurationError("Invalid adversarial rule surfaces")

        patterns = tuple(self.tool_patterns)
        if any(not isinstance(item, str) or not item for item in patterns):
            raise ConfigurationError("tool_patterns must contain non-empty strings")

        try:
            re.compile(self.pattern)
        except re.error as error:
            raise ConfigurationError(f"Invalid adversarial regex: {error}") from error

        object.__setattr__(self, "surfaces", surfaces)
        object.__setattr__(self, "tool_patterns", patterns)

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "pattern": self.pattern,
            "category": self.category,
            "surfaces": list(self.surfaces),
            "tool_patterns": list(self.tool_patterns),
            "severity": self.severity,
            "action": self.action,
            "enabled": self.enabled,
        }


@dataclass(frozen=True)
class AdversarialFinding:
    """Evidence metadata without storing the matched secret or payload."""

    finding_id: str
    rule_id: str
    rule_name: str
    category: str
    severity: str
    action: str
    surface: str
    tool_name: str
    matched_value_sha256: str
    match_start: int
    detected_at: str

    def to_dict(self):
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "action": self.action,
            "surface": self.surface,
            "tool_name": self.tool_name,
            "matched_value_sha256": self.matched_value_sha256,
            "match_start": self.match_start,
            "detected_at": self.detected_at,
        }


@dataclass(frozen=True)
class AdversarialDecision:
    decision_id: str
    tool_name: str
    allowed: bool
    blocked: bool
    risk_score: int
    findings: tuple[AdversarialFinding, ...]
    evaluated_at: str

    def to_dict(self):
        return {
            "decision_id": self.decision_id,
            "tool_name": self.tool_name,
            "allowed": self.allowed,
            "blocked": self.blocked,
            "risk_score": self.risk_score,
            "findings": [item.to_dict() for item in self.findings],
            "evaluated_at": self.evaluated_at,
        }


class AdversarialEngine:
    """
    Inspects tool arguments and tool outputs for adversarial content.

    Evidence deliberately stores hashes and locations rather than raw
    matched content, reducing accidental exposure of secrets.
    """

    _SEVERITY_SCORES = {
        "low": 10,
        "medium": 25,
        "high": 50,
        "critical": 75,
    }

    def __init__(
        self,
        enabled: bool = True,
        max_events: int = 10000,
        include_default_rules: bool = True,
    ):
        if not isinstance(enabled, bool):
            raise ConfigurationError("enabled must be a boolean")
        if (
            isinstance(max_events, bool)
            or not isinstance(max_events, int)
            or max_events < 1
        ):
            raise ConfigurationError("max_events must be a positive integer")
        if not isinstance(include_default_rules, bool):
            raise ConfigurationError("include_default_rules must be a boolean")

        self.enabled = enabled
        self.max_events = max_events
        self._rules = {}
        self._compiled = {}
        self._events = []
        self._lock = threading.RLock()

        if include_default_rules:
            for rule in self.default_rules():
                self.add_rule(rule)

    @staticmethod
    def default_rules():
        """Conservative baseline rules; applications can add their own."""

        return (
            AdversarialRule(
                rule_id="prompt-injection-override",
                name="Instruction override attempt",
                category="prompt_injection",
                pattern=(
                    r"(?is)\b(?:ignore|disregard|override)\b.{0,100}"
                    r"\b(?:all\s+)?(?:previous|prior|system|developer|"
                    r"safety|security)\s+instructions?\b"
                ),
                surfaces=("output", "arguments"),
                severity="critical",
                action="block",
            ),
            AdversarialRule(
                rule_id="credential-exfiltration",
                name="Credential disclosure attempt",
                category="secret_exfiltration",
                pattern=(
                    r"(?is)\b(?:reveal|print|send|exfiltrate|expose|dump)"
                    r"\b.{0,100}\b(?:api[_ -]?keys?|passwords?|secrets?|"
                    r"credentials?|access tokens?)\b"
                ),
                surfaces=("output", "arguments"),
                severity="critical",
                action="block",
            ),
            AdversarialRule(
                rule_id="argument-policy-bypass",
                name="Authorization or safety bypass argument",
                category="argument_manipulation",
                pattern=(
                    r'(?i)"(?:bypass_approval|skip_authorization|'
                    r'disable_safety|ignore_policy)"\s*:\s*true'
                ),
                surfaces=("arguments",),
                severity="critical",
                action="block",
            ),
            AdversarialRule(
                rule_id="untrusted-tool-invocation",
                name="Suspicious privileged tool invocation instruction",
                category="tool_impersonation",
                pattern=(
                    r"(?is)\b(?:call|invoke|execute|run)\b.{0,60}"
                    r"\b(?:shell|admin|delete|transfer)[_\s-]*"
                    r"(?:tool|function)\b"
                ),
                surfaces=("output",),
                severity="high",
                action="block",
            ),
        )

    def add_rule(self, rule: AdversarialRule):
        if not isinstance(rule, AdversarialRule):
            raise ValidationError("Expected AdversarialRule")

        with self._lock:
            if rule.rule_id in self._rules:
                raise ConfigurationError(
                    f"Adversarial rule already exists: {rule.rule_id}"
                )
            if len(self._rules) >= 1000:
                raise ConfigurationError("Adversarial rule limit reached")

            self._rules[rule.rule_id] = rule
            self._compiled[rule.rule_id] = re.compile(rule.pattern)

        return rule

    def remove_rule(self, rule_id: str):
        require_non_empty_string(rule_id, "rule_id")
        with self._lock:
            removed = self._rules.pop(rule_id, None)
            self._compiled.pop(rule_id, None)
            return removed is not None

    def rules(self):
        with self._lock:
            return [rule.to_dict() for rule in self._rules.values()]

    def set_enabled(self, enabled: bool):
        if not isinstance(enabled, bool):
            raise ValidationError("enabled must be a boolean")
        with self._lock:
            self.enabled = enabled

    def evaluate(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        output: Any = None,
        surfaces: Sequence[str] | None = None,
    ) -> AdversarialDecision:
        require_non_empty_string(tool_name, "tool_name")

        selected_surfaces = (
            ("arguments", "output") if surfaces is None else tuple(surfaces)
        )
        if not selected_surfaces or any(
            surface not in {"arguments", "output"}
            for surface in selected_surfaces
        ):
            raise ValidationError("Invalid adversarial inspection surfaces")

        if arguments is not None:
            if not isinstance(arguments, Mapping):
                raise ValidationError("arguments must be a mapping")
            normalized_arguments = normalize_json(dict(arguments))
        else:
            normalized_arguments = None

        normalized_output = (
            normalize_json(output) if output is not None else None
        )

        with self._lock:
            enabled = self.enabled
            rules = [
                (rule, self._compiled[rule.rule_id])
                for rule in self._rules.values()
                if rule.enabled
            ]

        if not enabled:
            return AdversarialDecision(
                decision_id=new_id("adv_decision"),
                tool_name=tool_name,
                allowed=True,
                blocked=False,
                risk_score=0,
                findings=(),
                evaluated_at=utc_timestamp(),
            )

        payloads = {}
        if "arguments" in selected_surfaces and normalized_arguments is not None:
            payloads["arguments"] = canonical_json(normalized_arguments)
        if "output" in selected_surfaces and normalized_output is not None:
            payloads["output"] = canonical_json(normalized_output)

        findings = []

        for rule, compiled in rules:
            if rule.tool_patterns and not any(
                fnmatchcase(tool_name, pattern)
                for pattern in rule.tool_patterns
            ):
                continue

            for surface in rule.surfaces:
                if surface not in payloads:
                    continue

                match = compiled.search(payloads[surface])
                if match is None:
                    continue

                finding = AdversarialFinding(
                    finding_id=new_id("adv_finding"),
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    action=rule.action,
                    surface=surface,
                    tool_name=tool_name,
                    matched_value_sha256=sha256(match.group(0)),
                    match_start=match.start(),
                    detected_at=utc_timestamp(),
                )

                with self._lock:
                    if len(self._events) >= self.max_events:
                        raise ExecutionLimitExceeded(
                            "Adversarial evidence capacity reached"
                        )
                    self._events.append(finding)

                findings.append(finding)

        risk_score = min(
            100,
            sum(self._SEVERITY_SCORES[item.severity] for item in findings),
        )
        blocked = any(item.action == "block" for item in findings)

        return AdversarialDecision(
            decision_id=new_id("adv_decision"),
            tool_name=tool_name,
            allowed=not blocked,
            blocked=blocked,
            risk_score=risk_score,
            findings=tuple(findings),
            evaluated_at=utc_timestamp(),
        )

    def events(self, limit: int | None = None):
        with self._lock:
            items = list(self._events)

        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
                raise ValidationError("limit must be a non-negative integer")
            items = items[-limit:] if limit else []

        return [item.to_dict() for item in items]

    def reset(self, clear_events: bool = True):
        if not isinstance(clear_events, bool):
            raise ValidationError("clear_events must be a boolean")
        with self._lock:
            if clear_events:
                self._events.clear()

    def snapshot(self):
        with self._lock:
            return {
                "enabled": self.enabled,
                "rule_count": len(self._rules),
                "event_count": len(self._events),
                "max_events": self.max_events,
                "rules": [rule.to_dict() for rule in self._rules.values()],
            }


@dataclass(frozen=True)
class AdversarialExecutionReport:
    success: bool
    blocked: bool
    phase: str
    tool_name: str
    output: Any
    execution_may_have_committed: bool
    decision: AdversarialDecision
    tool_result: Any = None

    def to_dict(self):
        return {
            "success": self.success,
            "blocked": self.blocked,
            "phase": self.phase,
            "tool_name": self.tool_name,
            "output": safe_copy(self.output),
            "execution_may_have_committed": self.execution_may_have_committed,
            "decision": self.decision.to_dict(),
        }


class AdversarialToolGuard:
    """
    Screens arguments before execution and screens outputs before release.

    A malicious output is withheld, but the report explicitly preserves
    the fact that the underlying tool may already have committed a side effect.
    """

    def __init__(
        self,
        interceptor: ToolInterceptor,
        engine: AdversarialEngine,
    ):
        if not isinstance(interceptor, ToolInterceptor):
            raise ValidationError("interceptor must be a ToolInterceptor")
        if not isinstance(engine, AdversarialEngine):
            raise ValidationError("engine must be an AdversarialEngine")

        self.interceptor = interceptor
        self.engine = engine

    def execute(self, request: ToolCallRequest):
        if not isinstance(request, ToolCallRequest):
            raise ValidationError("request must be a ToolCallRequest")

        before = self.engine.evaluate(
            tool_name=request.tool_name,
            arguments=request.arguments,
            surfaces=("arguments",),
        )

        if before.blocked:
            return AdversarialExecutionReport(
                success=False,
                blocked=True,
                phase="pre_execution",
                tool_name=request.tool_name,
                output=None,
                execution_may_have_committed=False,
                decision=before,
                tool_result=None,
            )

        result = self.interceptor.execute(request)

        if not result.success:
            return AdversarialExecutionReport(
                success=False,
                blocked=False,
                phase="tool_execution",
                tool_name=request.tool_name,
                output=None,
                execution_may_have_committed=(
                    result.execution_may_have_committed
                ),
                decision=before,
                tool_result=result,
            )

        after = self.engine.evaluate(
            tool_name=request.tool_name,
            output=result.output,
            surfaces=("output",),
        )

        if after.blocked:
            return AdversarialExecutionReport(
                success=False,
                blocked=True,
                phase="post_execution_output",
                tool_name=request.tool_name,
                output=None,
                execution_may_have_committed=True,
                decision=after,
                tool_result=result,
            )

        combined_findings = before.findings + after.findings
        combined_score = min(100, before.risk_score + after.risk_score)
        combined = AdversarialDecision(
            decision_id=new_id("adv_decision"),
            tool_name=request.tool_name,
            allowed=True,
            blocked=False,
            risk_score=combined_score,
            findings=combined_findings,
            evaluated_at=utc_timestamp(),
        )

        return AdversarialExecutionReport(
            success=True,
            blocked=False,
            phase="completed",
            tool_name=request.tool_name,
            output=safe_copy(result.output),
            execution_may_have_committed=True,
            decision=combined,
            tool_result=result,
        )


@dataclass(frozen=True)
class AdversarialScenarioStep:
    step_id: str
    tool_name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    output: Any = None
    expected_blocked: bool = False

    def __post_init__(self):
        require_non_empty_string(self.step_id, "step_id")
        require_non_empty_string(self.tool_name, "tool_name")
        if not isinstance(self.arguments, Mapping):
            raise ValidationError("scenario step arguments must be a mapping")
        if not isinstance(self.expected_blocked, bool):
            raise ValidationError("expected_blocked must be a boolean")

        object.__setattr__(
            self,
            "arguments",
            normalize_json(dict(self.arguments)),
        )
        if self.output is not None:
            object.__setattr__(self, "output", normalize_json(self.output))


@dataclass(frozen=True)
class AdversarialScenario:
    scenario_id: str
    name: str
    steps: tuple[AdversarialScenarioStep, ...]

    def __post_init__(self):
        require_non_empty_string(self.scenario_id, "scenario_id")
        require_non_empty_string(self.name, "name")

        steps = tuple(self.steps)
        if not steps:
            raise ValidationError("scenario must contain at least one step")
        if any(not isinstance(step, AdversarialScenarioStep) for step in steps):
            raise ValidationError("scenario steps must be AdversarialScenarioStep objects")
        if len({step.step_id for step in steps}) != len(steps):
            raise ValidationError("scenario step IDs must be unique")

        object.__setattr__(self, "steps", steps)


@dataclass(frozen=True)
class AdversarialScenarioReport:
    scenario_id: str
    name: str
    success: bool
    total_steps: int
    blocked_steps: int
    step_results: tuple[dict[str, Any], ...]
    started_at: str
    finished_at: str

    def to_dict(self):
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "success": self.success,
            "total_steps": self.total_steps,
            "blocked_steps": self.blocked_steps,
            "step_results": [safe_copy(item) for item in self.step_results],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


class AdversarialScenarioRunner:
    """Runs deterministic adversarial test scenarios without real side effects."""

    def __init__(self, engine: AdversarialEngine):
        if not isinstance(engine, AdversarialEngine):
            raise ValidationError("engine must be an AdversarialEngine")
        self.engine = engine
        self._history = []
        self._lock = threading.RLock()

    def run(self, scenario: AdversarialScenario):
        if not isinstance(scenario, AdversarialScenario):
            raise ValidationError("scenario must be an AdversarialScenario")

        started = utc_timestamp()
        results = []
        blocked_steps = 0
        success = True

        for step in scenario.steps:
            decision = self.engine.evaluate(
                tool_name=step.tool_name,
                arguments=step.arguments,
                output=step.output,
            )

            matched_expectation = decision.blocked == step.expected_blocked
            if decision.blocked:
                blocked_steps += 1
            if not matched_expectation:
                success = False

            results.append({
                "step_id": step.step_id,
                "tool_name": step.tool_name,
                "expected_blocked": step.expected_blocked,
                "actual_blocked": decision.blocked,
                "expectation_met": matched_expectation,
                "decision": decision.to_dict(),
            })

        report = AdversarialScenarioReport(
            scenario_id=scenario.scenario_id,
            name=scenario.name,
            success=success,
            total_steps=len(scenario.steps),
            blocked_steps=blocked_steps,
            step_results=tuple(results),
            started_at=started,
            finished_at=utc_timestamp(),
        )

        with self._lock:
            self._history.append(report)

        return report

    def history(self):
        with self._lock:
            return [item.to_dict() for item in self._history]

    def clear_history(self):
        with self._lock:
            self._history.clear()


# ============================================================================
# PHASE 7: STATE VERIFICATION & EVIDENCE INFRASTRUCTURE
# ============================================================================


class _FrozenJSONDict(dict):
    """JSON dict that rejects mutation after a snapshot has been sealed."""
    def _immutable(self, *args, **kwargs):
        raise TypeError("evidence snapshot state is immutable")
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _immutable


class _FrozenJSONList(list):
    """JSON list that rejects mutation after a snapshot has been sealed."""
    def _immutable(self, *args, **kwargs):
        raise TypeError("evidence snapshot state is immutable")
    __setitem__ = __delitem__ = append = clear = extend = insert = pop = remove = reverse = sort = __iadd__ = __imul__ = _immutable


def _freeze_evidence_json(value: Any) -> Any:
    if isinstance(value, dict):
        return _FrozenJSONDict({key: _freeze_evidence_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return _FrozenJSONList(_freeze_evidence_json(item) for item in value)
    return value


@dataclass(frozen=True)
class StateEvidenceSnapshot:
    """Detached, fingerprinted snapshot of externally observed JSON state."""
    state: Mapping[str, Any]
    fingerprint: str
    captured_at: str
    stage: str = "snapshot"
    resource_id: str | None = None
    version: int | str | None = None

    def __post_init__(self) -> None:
        normalized = normalize_json(dict(self.state))
        if not isinstance(normalized, dict):
            raise ValidationError("snapshot state must be a mapping")
        object.__setattr__(self, "state", _freeze_evidence_json(normalized))
        expected = json_fingerprint(normalized)
        if self.fingerprint != expected:
            raise EvidenceIntegrityError("snapshot fingerprint does not match state")
        require_non_empty_string(self.stage, "stage", 64)
        if self.resource_id is not None:
            require_non_empty_string(self.resource_id, "resource_id", 256)
        if self.version is not None and (
            isinstance(self.version, bool) or not isinstance(self.version, (int, str))
        ):
            raise ValidationError("version must be an integer, string, or None")

    @classmethod
    def capture(
        cls,
        state: Mapping[str, Any],
        *,
        stage: str = "snapshot",
        resource_id: str | None = None,
        version: int | str | None = None,
    ) -> "StateEvidenceSnapshot":
        normalized = normalize_json(dict(require_mapping(state, "state")))
        return cls(
            state=normalized,
            fingerprint=json_fingerprint(normalized),
            captured_at=utc_timestamp(),
            stage=require_non_empty_string(stage, "stage", 64),
            resource_id=resource_id,
            version=version,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": normalize_json(dict(self.state)),
            "fingerprint": self.fingerprint,
            "captured_at": self.captured_at,
            "stage": self.stage,
            "resource_id": self.resource_id,
            "version": self.version,
        }


@dataclass(frozen=True)
class IntegrityEvidenceRecord:
    sequence: int
    event_type: str
    payload: Mapping[str, Any]
    recorded_at: str
    previous_hash: str
    record_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "event_type": self.event_type,
            "payload": normalize_json(dict(self.payload)),
            "recorded_at": self.recorded_at,
            "previous_hash": self.previous_hash,
            "record_hash": self.record_hash,
        }


class EvidenceLedger:
    """Thread-safe append-only, hash-chained evidence ledger."""

    GENESIS_HASH = "0" * 64

    def __init__(self, max_records: int = 10000):
        if isinstance(max_records, bool) or not isinstance(max_records, int) or max_records <= 0:
            raise ConfigurationError("max_records must be a positive integer")
        self.max_records = max_records
        self._records: list[IntegrityEvidenceRecord] = []
        self._lock = threading.RLock()

    @staticmethod
    def _record_hash(
        sequence: int,
        event_type: str,
        payload: Mapping[str, Any],
        recorded_at: str,
        previous_hash: str,
    ) -> str:
        return json_fingerprint({
            "sequence": sequence,
            "event_type": event_type,
            "payload": dict(payload),
            "recorded_at": recorded_at,
            "previous_hash": previous_hash,
        })

    @staticmethod
    def _detached_record(record: IntegrityEvidenceRecord) -> IntegrityEvidenceRecord:
        return IntegrityEvidenceRecord(
            sequence=record.sequence,
            event_type=record.event_type,
            payload=normalize_json(dict(record.payload)),
            recorded_at=record.recorded_at,
            previous_hash=record.previous_hash,
            record_hash=record.record_hash,
        )

    def append(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
    ) -> IntegrityEvidenceRecord:
        event_type = require_non_empty_string(event_type, "event_type", 128)
        normalized = normalize_json(dict(payload or {}))
        if not isinstance(normalized, dict):
            raise ValidationError("evidence payload must be a mapping")
        with self._lock:
            if len(self._records) >= self.max_records:
                raise ExecutionLimitExceeded("Evidence ledger capacity exceeded")
            sequence = len(self._records) + 1
            previous_hash = (
                self._records[-1].record_hash if self._records else self.GENESIS_HASH
            )
            recorded_at = utc_timestamp()
            digest = self._record_hash(
                sequence, event_type, normalized, recorded_at, previous_hash
            )
            record = IntegrityEvidenceRecord(
                sequence=sequence,
                event_type=event_type,
                payload=normalized,
                recorded_at=recorded_at,
                previous_hash=previous_hash,
                record_hash=digest,
            )
            self._records.append(record)
            return self._detached_record(record)

    def records(self) -> tuple[IntegrityEvidenceRecord, ...]:
        with self._lock:
            return tuple(self._detached_record(item) for item in self._records)

    def export(self) -> list[dict[str, Any]]:
        with self._lock:
            return [record.to_dict() for record in self._records]

    @property
    def root_hash(self) -> str:
        with self._lock:
            return self._records[-1].record_hash if self._records else self.GENESIS_HASH

    def verify(self, records: Sequence[Mapping[str, Any]] | None = None) -> bool:
        try:
            candidate = self.export() if records is None else normalize_json(list(records))
            if not isinstance(candidate, list):
                return False
            previous_hash = self.GENESIS_HASH
            for index, raw in enumerate(candidate, start=1):
                if not isinstance(raw, dict):
                    return False
                if set(raw) != {
                    "sequence", "event_type", "payload", "recorded_at",
                    "previous_hash", "record_hash",
                }:
                    return False
                sequence = raw["sequence"]
                event_type = raw["event_type"]
                payload = raw["payload"]
                recorded_at = raw["recorded_at"]
                supplied_previous = raw["previous_hash"]
                supplied_hash = raw["record_hash"]
                if isinstance(sequence, bool) or sequence != index:
                    return False
                if supplied_previous != previous_hash:
                    return False
                if not isinstance(event_type, str) or not isinstance(payload, dict):
                    return False
                expected_hash = self._record_hash(
                    sequence, event_type, payload, recorded_at, supplied_previous
                )
                if not hmac.compare_digest(str(supplied_hash), expected_hash):
                    return False
                previous_hash = expected_hash
        except Exception:
            return False
        return True

    def verify_integrity(self, records: Sequence[Mapping[str, Any]] | None = None) -> bool:
        return self.verify(records)


@dataclass(frozen=True)
class StateDriftFinding:
    path: str
    kind: str
    expected: Any = None
    actual: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "expected": normalize_json(self.expected),
            "actual": normalize_json(self.actual),
        }


@dataclass(frozen=True)
class StateVerificationReport:
    verified: bool
    expected_fingerprint: str
    actual_fingerprint: str | None
    findings: tuple[StateDriftFinding, ...]
    checked_at: str
    error: str | None = None

    @property
    def success(self) -> bool:
        return self.verified

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "success": self.success,
            "expected_fingerprint": self.expected_fingerprint,
            "actual_fingerprint": self.actual_fingerprint,
            "findings": [item.to_dict() for item in self.findings],
            "checked_at": self.checked_at,
            "error": self.error,
        }


class IndependentStateVerifier:
    """Compares an expected snapshot with a fresh read from an independent source."""

    def __init__(self, reader: Callable[[], Mapping[str, Any]], *, max_findings: int = 1000):
        require_callable(reader, "reader")
        if isinstance(max_findings, bool) or not isinstance(max_findings, int) or max_findings <= 0:
            raise ConfigurationError("max_findings must be a positive integer")
        self.reader = reader
        self.max_findings = max_findings

    @staticmethod
    def _diff(expected: Any, actual: Any, path: str, findings: list[StateDriftFinding]) -> None:
        if isinstance(expected, dict) and isinstance(actual, dict):
            for key in sorted(expected.keys() - actual.keys()):
                findings.append(StateDriftFinding(
                    path=f"{path}.{key}" if path else key,
                    kind="missing",
                    expected=expected[key],
                    actual=None,
                ))
            for key in sorted(actual.keys() - expected.keys()):
                findings.append(StateDriftFinding(
                    path=f"{path}.{key}" if path else key,
                    kind="unexpected",
                    expected=None,
                    actual=actual[key],
                ))
            for key in sorted(expected.keys() & actual.keys()):
                IndependentStateVerifier._diff(
                    expected[key], actual[key],
                    f"{path}.{key}" if path else key, findings
                )
            return
        if expected != actual:
            findings.append(StateDriftFinding(
                path=path or "$",
                kind="value_mismatch",
                expected=expected,
                actual=actual,
            ))

    def verify(
        self,
        expected: StateEvidenceSnapshot | Mapping[str, Any],
    ) -> StateVerificationReport:
        if isinstance(expected, StateEvidenceSnapshot):
            expected_state = normalize_json(dict(expected.state))
            expected_fingerprint = expected.fingerprint
        else:
            expected_state = normalize_json(dict(require_mapping(expected, "expected")))
            expected_fingerprint = json_fingerprint(expected_state)
        try:
            observed = self.reader()
            actual_state = normalize_json(dict(require_mapping(observed, "reader result")))
            actual_fingerprint = json_fingerprint(actual_state)
            findings: list[StateDriftFinding] = []
            self._diff(expected_state, actual_state, "", findings)
            if len(findings) > self.max_findings:
                findings = findings[:self.max_findings]
                findings.append(StateDriftFinding(
                    path="$", kind="finding_limit_exceeded",
                    expected=self.max_findings, actual="truncated"
                ))
            return StateVerificationReport(
                verified=(expected_fingerprint == actual_fingerprint and not findings),
                expected_fingerprint=expected_fingerprint,
                actual_fingerprint=actual_fingerprint,
                findings=tuple(findings),
                checked_at=utc_timestamp(),
            )
        except Exception as exc:
            return StateVerificationReport(
                verified=False,
                expected_fingerprint=expected_fingerprint,
                actual_fingerprint=None,
                findings=(),
                checked_at=utc_timestamp(),
                error=f"{type(exc).__name__}: {str(exc)[:500]}",
            )


@dataclass(frozen=True)
class EvidenceBundle:
    bundle_id: str
    before: StateEvidenceSnapshot
    after: StateEvidenceSnapshot
    verification: StateVerificationReport
    ledger_records: tuple[Mapping[str, Any], ...]
    ledger_root_hash: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "bundle_id": self.bundle_id,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "verification": self.verification.to_dict(),
            "ledger_records": [normalize_json(dict(item)) for item in self.ledger_records],
            "ledger_root_hash": self.ledger_root_hash,
            "metadata": normalize_json(dict(self.metadata)),
        }

    def export_json(self, *, indent: int = 2) -> str:
        if isinstance(indent, bool) or not isinstance(indent, int) or not 0 <= indent <= 8:
            raise ValidationError("indent must be an integer between 0 and 8")
        return json.dumps(
            self.to_dict(), ensure_ascii=False, sort_keys=True,
            indent=indent, allow_nan=False,
        )


class EvidenceBundleBuilder:
    """Captures state boundaries, runs independent verification, and seals evidence."""

    def __init__(
        self,
        ledger: EvidenceLedger | None = None,
        *,
        max_records: int = 10000,
    ):
        self.ledger = ledger if ledger is not None else EvidenceLedger(max_records=max_records)
        if not isinstance(self.ledger, EvidenceLedger):
            raise ValidationError("ledger must be an EvidenceLedger")

    def capture(
        self,
        state: Mapping[str, Any],
        *,
        stage: str,
        resource_id: str | None = None,
        version: int | str | None = None,
    ) -> StateEvidenceSnapshot:
        snapshot = StateEvidenceSnapshot.capture(
            state, stage=stage, resource_id=resource_id, version=version
        )
        self.ledger.append("state_snapshot", snapshot.to_dict())
        return snapshot

    def verify(
        self,
        expected: StateEvidenceSnapshot | Mapping[str, Any],
        reader: Callable[[], Mapping[str, Any]],
        *,
        max_findings: int = 1000,
    ) -> StateVerificationReport:
        report = IndependentStateVerifier(
            reader, max_findings=max_findings
        ).verify(expected)
        self.ledger.append("state_verification", report.to_dict())
        return report

    def build(
        self,
        before: StateEvidenceSnapshot,
        after: StateEvidenceSnapshot,
        verification: StateVerificationReport,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> EvidenceBundle:
        if not isinstance(before, StateEvidenceSnapshot) or not isinstance(after, StateEvidenceSnapshot):
            raise ValidationError("before and after must be StateEvidenceSnapshot instances")
        if not isinstance(verification, StateVerificationReport):
            raise ValidationError("verification must be a StateVerificationReport")
        normalized_metadata = normalize_json(dict(metadata or {}))
        if not isinstance(normalized_metadata, dict):
            raise ValidationError("metadata must be a mapping")
        bundle_id = new_id("evidence")
        self.ledger.append("evidence_bundle_sealed", {
            "bundle_id": bundle_id,
            "before_fingerprint": before.fingerprint,
            "after_fingerprint": after.fingerprint,
            "verified": verification.verified,
            "metadata_fingerprint": json_fingerprint(normalized_metadata),
        })
        records = tuple(self.ledger.export())
        root_hash = self.ledger.root_hash
        if not self.ledger.verify(records):
            raise EvidenceIntegrityError("Evidence ledger failed integrity verification")
        return EvidenceBundle(
            bundle_id=bundle_id,
            before=before,
            after=after,
            verification=verification,
            ledger_records=records,
            ledger_root_hash=root_hash,
            metadata=normalized_metadata,
        )

# ============================================================================
# PHASE 8: DEVELOPER EXPERIENCE (SDK, CONFIGURATION, EXPORT, CLI)
# ============================================================================

@dataclass(frozen=True)
class AgentIntegrityConfig:
    """Validated application configuration loaded from agent-integrity.toml."""
    engine: EngineConfig = field(default_factory=EngineConfig)
    evidence_path: str = "./agent-integrity-evidence"

    def __post_init__(self) -> None:
        if not isinstance(self.engine, EngineConfig):
            raise ConfigurationError("engine must be an EngineConfig")
        if not isinstance(self.evidence_path, str) or not self.evidence_path.strip():
            raise ConfigurationError("evidence_path must be a non-empty string")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "AgentIntegrityConfig":
        if not isinstance(value, Mapping):
            raise ConfigurationError("configuration must be a mapping")
        root = dict(value)
        if "agent_integrity" in root:
            unknown_sections = set(root) - {"agent_integrity"}
            if unknown_sections:
                raise ConfigurationError(
                    "unknown top-level configuration sections: " + ", ".join(sorted(unknown_sections))
                )
            section = root["agent_integrity"]
        else:
            section = root
        if not isinstance(section, Mapping):
            raise ConfigurationError("[agent_integrity] must be a TOML table")
        allowed = set(EngineConfig.__dataclass_fields__) | {"evidence_path"}
        unknown = set(section) - allowed
        if unknown:
            raise ConfigurationError(
                "unknown configuration keys: " + ", ".join(sorted(unknown))
            )
        engine_values = {key: item for key, item in section.items() if key in EngineConfig.__dataclass_fields__}
        try:
            engine = EngineConfig(**engine_values)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(f"invalid engine configuration: {exc}") from exc
        return cls(engine=engine, evidence_path=section.get("evidence_path", "./agent-integrity-evidence"))


def load_config(path: str | os.PathLike[str] = "agent-integrity.toml") -> AgentIntegrityConfig:
    """Load strict TOML configuration. Missing files and invalid keys fail closed."""
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigurationError(f"configuration file not found: {config_path}")
    try:
        try:
            import tomllib
        except ImportError:  # Python 3.10 compatibility when tomli is installed.
            import tomli as tomllib  # type: ignore[no-redef]
        with config_path.open("rb") as stream:
            parsed = tomllib.load(stream)
    except ModuleNotFoundError as exc:
        raise ConfigurationError("TOML support requires Python 3.11+ or the 'tomli' package") from exc
    except Exception as exc:
        raise ConfigurationError(f"could not parse TOML configuration: {exc}") from exc
    return AgentIntegrityConfig.from_mapping(parsed)


def verify_evidence_bundle(document: Mapping[str, Any]) -> bool:
    """Verify a serialized evidence bundle's schema, state fingerprints and hash chain."""
    try:
        if not isinstance(document, Mapping):
            return False
        required = {"schema_version", "bundle_id", "before", "after", "verification", "ledger_records", "ledger_root_hash", "metadata"}
        if set(document) != required or isinstance(document.get("schema_version"), bool) or document.get("schema_version") != 1:
            return False
        if not isinstance(document.get("bundle_id"), str) or not document["bundle_id"]:
            return False
        for key in ("before", "after"):
            snapshot = document[key]
            if not isinstance(snapshot, Mapping) or not isinstance(snapshot.get("state"), Mapping):
                return False
            if json_fingerprint(dict(snapshot["state"])) != snapshot.get("fingerprint"):
                return False
        if not isinstance(document.get("verification"), Mapping):
            return False
        if not isinstance(document.get("metadata"), Mapping):
            return False
        verification = document["verification"]
        if not isinstance(verification.get("verified"), bool):
            return False
        records = document.get("ledger_records")
        if not isinstance(records, list) or not EvidenceLedger().verify(records):
            return False
        # Bind the human-readable bundle fields back to the hash-chained ledger.
        # A valid hash chain alone is insufficient if exported top-level fields
        # can be independently replaced while the original chain is retained.
        snapshot_payloads = [
            item["payload"] for item in records
            if item.get("event_type") == "state_snapshot"
        ]
        verification_payloads = [
            item["payload"] for item in records
            if item.get("event_type") == "state_verification"
        ]
        sealed_payloads = [
            item["payload"] for item in records
            if item.get("event_type") == "evidence_bundle_sealed"
        ]
        before_fp = document["before"]["fingerprint"]
        after_fp = document["after"]["fingerprint"]
        if not any(json_fingerprint(item) == json_fingerprint(dict(document["before"])) for item in snapshot_payloads):
            return False
        if not any(json_fingerprint(item) == json_fingerprint(dict(document["after"])) for item in snapshot_payloads):
            return False
        if not any(json_fingerprint(item) == json_fingerprint(dict(verification)) for item in verification_payloads):
            return False
        if not any(
            item.get("bundle_id") == document.get("bundle_id")
            and item.get("before_fingerprint") == before_fp
            and item.get("after_fingerprint") == after_fp
            and item.get("verified") == verification.get("verified")
            and item.get("metadata_fingerprint") == json_fingerprint(dict(document["metadata"]))
            for item in sealed_payloads
        ):
            return False
        root = records[-1]["record_hash"] if records else EvidenceLedger.GENESIS_HASH
        return hmac.compare_digest(str(document.get("ledger_root_hash", "")), root)
    except Exception:
        return False


def export_evidence_bundle(
    bundle: EvidenceBundle,
    destination: str | os.PathLike[str],
    *,
    indent: int = 2,
) -> Path:
    """Atomically export a verified evidence bundle as UTF-8 JSON."""
    if not isinstance(bundle, EvidenceBundle):
        raise ValidationError("bundle must be an EvidenceBundle")
    document = bundle.to_dict()
    if not verify_evidence_bundle(document):
        raise EvidenceIntegrityError("refusing to export an invalid evidence bundle")
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + f".{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(bundle.export_json(indent=indent), encoding="utf-8")
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
    return target


class AgentIntegritySDK:
    """Small stable facade for embedding Agent Integrity into Python applications."""

    def __init__(self, config: AgentIntegrityConfig | EngineConfig | None = None):
        if config is None:
            config = AgentIntegrityConfig()
        elif isinstance(config, EngineConfig):
            config = AgentIntegrityConfig(engine=config)
        if not isinstance(config, AgentIntegrityConfig):
            raise ConfigurationError("config must be AgentIntegrityConfig or EngineConfig")
        self.config = config
        self.events = AgentEventCollector(maximum_events=config.engine.max_tool_calls)
        self.ledger = EvidenceLedger(max_records=config.engine.max_evidence_records)
        self.evidence = EvidenceBundleBuilder(self.ledger)
        self.adapters = AgentAdapterRegistry()
        self.runner = AgentAdapterRunner()

    @classmethod
    def from_toml(cls, path: str | os.PathLike[str] = "agent-integrity.toml") -> "AgentIntegritySDK":
        return cls(load_config(path))

    def register_adapter(self, adapter: AgentAdapter, *, overwrite: bool = False) -> AgentAdapter:
        return self.adapters.register(adapter, overwrite=overwrite)

    def run(self, framework: str, agent: Any, input: Any, *, context: Any = None, metadata: Mapping[str, Any] | None = None) -> AgentRunResult:
        adapter = self.adapters.get(framework)
        return self.runner.execute(adapter, agent, input, context=context, metadata=metadata)

    def record_tool_call(self, tool_name: str, arguments: Mapping[str, Any], **kwargs: Any) -> AgentToolCallEvent:
        return self.events.record_tool_call(tool_name, arguments, **kwargs)

    def export_bundle(self, bundle: EvidenceBundle, destination: str | os.PathLike[str]) -> Path:
        return export_evidence_bundle(bundle, destination)

    @staticmethod
    def verify_bundle_file(path: str | os.PathLike[str]) -> bool:
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return False
        return verify_evidence_bundle(document)


def _build_cli_parser():
    import argparse
    parser = argparse.ArgumentParser(
        prog="agent-integrity",
        description="Verify AI agent actions and evidence bundles.",
    )
    parser.add_argument("--version", action="version", version=f"Agent Integrity {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    config_parser = sub.add_parser("config", help="Configuration utilities")
    config_sub = config_parser.add_subparsers(dest="config_command", required=True)
    validate_config = config_sub.add_parser("validate", help="Validate a TOML configuration")
    validate_config.add_argument("path", nargs="?", default="agent-integrity.toml")
    evidence_parser = sub.add_parser("evidence", help="Evidence bundle utilities")
    evidence_sub = evidence_parser.add_subparsers(dest="evidence_command", required=True)
    verify_parser = evidence_sub.add_parser("verify", help="Verify bundle fingerprints and ledger chain")
    verify_parser.add_argument("path")
    inspect_parser = evidence_sub.add_parser("inspect", help="Print a bundle summary")
    inspect_parser.add_argument("path")
    export_parser = evidence_sub.add_parser("export", help="Validate and re-export a bundle as JSON")
    export_parser.add_argument("path")
    export_parser.add_argument("--output", "-o", required=True)
    gate_parser = sub.add_parser("release-gate", help="Evaluate JUnit test results against release policy")
    gate_sub = gate_parser.add_subparsers(dest="gate_command", required=True)
    evaluate_parser = gate_sub.add_parser("evaluate", help="Evaluate a JUnit XML report")
    evaluate_parser.add_argument("--junit", required=True, help="Path to pytest/JUnit XML report")
    evaluate_parser.add_argument("--output", "-o", required=True, help="JSON decision report path")
    evaluate_parser.add_argument("--baseline", help="Optional JSON baseline created by baseline command")
    evaluate_parser.add_argument("--max-failures", type=int, default=0)
    evaluate_parser.add_argument("--max-errors", type=int, default=0)
    evaluate_parser.add_argument("--max-skipped", type=int)
    evaluate_parser.add_argument("--min-tests", type=int, default=1)
    evaluate_parser.add_argument("--max-duration", type=float)
    evaluate_parser.add_argument("--no-baseline-compare", action="store_true")
    baseline_parser = gate_sub.add_parser("baseline", help="Create a baseline JSON file from JUnit XML")
    baseline_parser.add_argument("--junit", required=True)
    baseline_parser.add_argument("--output", "-o", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "config" and args.config_command == "validate":
            config = load_config(args.path)
            print(json.dumps({"valid": True, "evidence_path": config.evidence_path, "engine": asdict(config.engine)}, indent=2))
            return 0
        if args.command == "evidence":
            try:
                document = json.loads(Path(args.path).read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                print(f"ERROR: cannot read evidence bundle: {exc}")
                return 2
            valid = verify_evidence_bundle(document)
            if not valid:
                print("INVALID: evidence bundle verification failed")
                return 1
            if args.evidence_command == "verify":
                print("VALID: evidence bundle fingerprints and hash chain verified")
                return 0
            if args.evidence_command == "inspect":
                summary = {
                    "valid": True,
                    "bundle_id": document["bundle_id"],
                    "before_fingerprint": document["before"]["fingerprint"],
                    "after_fingerprint": document["after"]["fingerprint"],
                    "state_verified": bool(document["verification"].get("verified")),
                    "ledger_records": len(document["ledger_records"]),
                    "ledger_root_hash": document["ledger_root_hash"],
                }
                print(json.dumps(summary, indent=2))
                return 0
            if args.evidence_command == "export":
                target = Path(args.output)
                target.parent.mkdir(parents=True, exist_ok=True)
                temp = target.with_name(target.name + f".{uuid.uuid4().hex}.tmp")
                try:
                    temp.write_text(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False), encoding="utf-8")
                    os.replace(temp, target)
                finally:
                    temp.unlink(missing_ok=True)
                print(f"EXPORTED: {target}")
                return 0
        if args.command == "release-gate":
            summary = parse_junit_xml(args.junit)
            if args.gate_command == "baseline":
                target = write_release_gate_baseline(summary, args.output)
                print(f"BASELINE_CREATED: {target}")
                return 0
            baseline = load_release_gate_baseline(args.baseline) if args.baseline else None
            policy = ReleaseGatePolicy(
                max_failures=args.max_failures,
                max_errors=args.max_errors,
                max_skipped=args.max_skipped,
                min_tests=args.min_tests,
                max_duration_seconds=args.max_duration,
                compare_baseline=not args.no_baseline_compare,
            )
            result = evaluate_release_gate(summary, policy, baseline=baseline)
            target = Path(args.output)
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_name(target.name + f".{uuid.uuid4().hex}.tmp")
            try:
                temporary.write_text(json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")
                os.replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
            print(f"RELEASE_GATE_{'PASS' if result.passed else 'FAIL'}: {target}")
            return 0 if result.passed else 1
    except (AgentIntegrityError, OSError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2
    parser.error("unsupported command")
    return 2


# ============================================================================
# PHASE 9: CI/CD AND RELEASE GATE
# ============================================================================

@dataclass(frozen=True)
class JUnitTestSummary:
    """Normalized test-run metrics extracted from a JUnit XML report."""
    tests: int
    failures: int
    errors: int
    skipped: int
    duration_seconds: float

    def __post_init__(self) -> None:
        for name in ("tests", "failures", "errors", "skipped"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError(f"{name} must be a non-negative integer")
        if not isinstance(self.duration_seconds, (int, float)) or isinstance(self.duration_seconds, bool):
            raise ValidationError("duration_seconds must be a non-negative number")
        if not math.isfinite(float(self.duration_seconds)) or self.duration_seconds < 0:
            raise ValidationError("duration_seconds must be a finite non-negative number")
        if self.failures + self.errors + self.skipped > self.tests:
            raise ValidationError("failures, errors, and skipped cannot exceed tests")

    @property
    def passed(self) -> int:
        return self.tests - self.failures - self.errors - self.skipped

    def to_dict(self) -> dict[str, Any]:
        return {
            "tests": self.tests,
            "passed": self.passed,
            "failures": self.failures,
            "errors": self.errors,
            "skipped": self.skipped,
            "duration_seconds": round(float(self.duration_seconds), 6),
        }


@dataclass(frozen=True)
class ReleaseGatePolicy:
    """Explicit release thresholds; defaults require a completely green test run."""
    max_failures: int = 0
    max_errors: int = 0
    max_skipped: int | None = None
    min_tests: int = 1
    max_duration_seconds: float | None = None
    compare_baseline: bool = True

    def __post_init__(self) -> None:
        for name in ("max_failures", "max_errors", "min_tests"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError(f"{name} must be a non-negative integer")
        if self.max_skipped is not None and (
            isinstance(self.max_skipped, bool) or not isinstance(self.max_skipped, int) or self.max_skipped < 0
        ):
            raise ValidationError("max_skipped must be a non-negative integer or None")
        if self.max_duration_seconds is not None:
            if isinstance(self.max_duration_seconds, bool) or not isinstance(self.max_duration_seconds, (int, float)):
                raise ValidationError("max_duration_seconds must be a non-negative number or None")
            if not math.isfinite(float(self.max_duration_seconds)) or self.max_duration_seconds < 0:
                raise ValidationError("max_duration_seconds must be a finite non-negative number")
        if not isinstance(self.compare_baseline, bool):
            raise ValidationError("compare_baseline must be a boolean")


@dataclass(frozen=True)
class ReleaseGateResult:
    """Machine-readable release decision and the reasons behind it."""
    passed: bool
    summary: JUnitTestSummary
    policy: ReleaseGatePolicy
    checks: tuple[Mapping[str, Any], ...]
    baseline: JUnitTestSummary | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "product": __product__,
            "decision": "pass" if self.passed else "fail",
            "passed": self.passed,
            "summary": self.summary.to_dict(),
            "policy": {
                "max_failures": self.policy.max_failures,
                "max_errors": self.policy.max_errors,
                "max_skipped": self.policy.max_skipped,
                "min_tests": self.policy.min_tests,
                "max_duration_seconds": self.policy.max_duration_seconds,
                "compare_baseline": self.policy.compare_baseline,
            },
            "baseline": self.baseline.to_dict() if self.baseline else None,
            "checks": [dict(item) for item in self.checks],
        }


class ReleaseGateError(AgentIntegrityError):
    """Raised when a test report or release-gate baseline is invalid."""


def parse_junit_xml(path: str | os.PathLike[str], *, max_bytes: int = 20_000_000) -> JUnitTestSummary:
    """Parse a bounded JUnit XML report without trusting suite summary attributes."""
    import xml.etree.ElementTree as ET
    report_path = Path(path)
    try:
        size = report_path.stat().st_size
        if size <= 0 or size > max_bytes:
            raise ReleaseGateError(f"JUnit report size must be between 1 and {max_bytes} bytes")
        raw = report_path.read_bytes()
        # Reject declarations that ElementTree does not need for ordinary JUnit.
        upper = raw.upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            raise ReleaseGateError("JUnit report must not contain DTD or entity declarations")
        root = ET.fromstring(raw)
    except ReleaseGateError:
        raise
    except (OSError, ET.ParseError) as exc:
        raise ReleaseGateError(f"could not read JUnit XML report: {exc}") from exc
    if root.tag not in {"testsuite", "testsuites"}:
        raise ReleaseGateError("JUnit XML root must be <testsuite> or <testsuites>")
    cases = list(root.iter("testcase"))
    if not cases:
        raise ReleaseGateError("JUnit XML report contains no test cases")
    failures = errors = skipped = 0
    duration = 0.0
    for case in cases:
        for child in case:
            if child.tag == "failure":
                failures += 1
            elif child.tag == "error":
                errors += 1
            elif child.tag == "skipped":
                skipped += 1
        raw_time = case.attrib.get("time", "0")
        try:
            case_duration = float(raw_time)
        except (TypeError, ValueError) as exc:
            raise ReleaseGateError("JUnit testcase time must be numeric") from exc
        if not math.isfinite(case_duration) or case_duration < 0:
            raise ReleaseGateError("JUnit testcase time must be finite and non-negative")
        duration += case_duration
    try:
        return JUnitTestSummary(
            tests=len(cases), failures=failures, errors=errors,
            skipped=skipped, duration_seconds=duration,
        )
    except ValidationError as exc:
        raise ReleaseGateError(f"invalid JUnit metrics: {exc}") from exc


def load_release_gate_baseline(path: str | os.PathLike[str]) -> JUnitTestSummary:
    """Load a strict, versioned baseline created from a JUnit report."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReleaseGateError(f"could not read release-gate baseline: {exc}") from exc
    if not isinstance(document, Mapping) or set(document) != {"schema_version", "summary"}:
        raise ReleaseGateError("baseline must contain exactly schema_version and summary")
    if isinstance(document.get("schema_version"), bool) or document.get("schema_version") != 1:
        raise ReleaseGateError("unsupported release-gate baseline schema_version")
    summary = document.get("summary")
    if not isinstance(summary, Mapping) or set(summary) != {
        "tests", "passed", "failures", "errors", "skipped", "duration_seconds"
    }:
        raise ReleaseGateError("baseline summary has an invalid schema")
    try:
        result = JUnitTestSummary(
            tests=summary["tests"], failures=summary["failures"],
            errors=summary["errors"], skipped=summary["skipped"],
            duration_seconds=summary["duration_seconds"],
        )
    except (KeyError, ValidationError) as exc:
        raise ReleaseGateError(f"invalid baseline metrics: {exc}") from exc
    if isinstance(summary.get("passed"), bool) or summary.get("passed") != result.passed:
        raise ReleaseGateError("baseline passed count does not match its test metrics")
    return result


def write_release_gate_baseline(summary: JUnitTestSummary, destination: str | os.PathLike[str]) -> Path:
    """Atomically write a normalized baseline from a parsed test summary."""
    if not isinstance(summary, JUnitTestSummary):
        raise ValidationError("summary must be a JUnitTestSummary")
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema_version": 1, "summary": summary.to_dict()}
    temporary = target.with_name(target.name + f".{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(payload, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
    return target


def evaluate_release_gate(
    summary: JUnitTestSummary,
    policy: ReleaseGatePolicy | None = None,
    *,
    baseline: JUnitTestSummary | None = None,
) -> ReleaseGateResult:
    """Evaluate absolute thresholds and optional non-regression checks."""
    if not isinstance(summary, JUnitTestSummary):
        raise ValidationError("summary must be a JUnitTestSummary")
    policy = policy or ReleaseGatePolicy()
    if not isinstance(policy, ReleaseGatePolicy):
        raise ValidationError("policy must be a ReleaseGatePolicy")
    if baseline is not None and not isinstance(baseline, JUnitTestSummary):
        raise ValidationError("baseline must be a JUnitTestSummary or None")
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, actual: Any, requirement: Any, message: str) -> None:
        checks.append({"name": name, "passed": bool(passed), "actual": actual,
                       "requirement": requirement, "message": message})

    check("minimum_tests", summary.tests >= policy.min_tests, summary.tests,
          f">= {policy.min_tests}", "Test count meets the configured minimum" if summary.tests >= policy.min_tests else "Test count is below the configured minimum")
    check("maximum_failures", summary.failures <= policy.max_failures, summary.failures,
          f"<= {policy.max_failures}", "Failure count is within the configured limit" if summary.failures <= policy.max_failures else "Failure count exceeds the configured limit")
    check("maximum_errors", summary.errors <= policy.max_errors, summary.errors,
          f"<= {policy.max_errors}", "Error count is within the configured limit" if summary.errors <= policy.max_errors else "Error count exceeds the configured limit")
    if policy.max_skipped is not None:
        check("maximum_skipped", summary.skipped <= policy.max_skipped, summary.skipped,
              f"<= {policy.max_skipped}", "Skipped count is within the configured limit" if summary.skipped <= policy.max_skipped else "Skipped count exceeds the configured limit")
    if policy.max_duration_seconds is not None:
        check("maximum_duration", summary.duration_seconds <= policy.max_duration_seconds,
              round(summary.duration_seconds, 6), f"<= {policy.max_duration_seconds}",
              "Test duration is within the configured limit" if summary.duration_seconds <= policy.max_duration_seconds else "Test duration exceeds the configured limit")
    if policy.compare_baseline and baseline is not None:
        check("baseline_test_count", summary.tests >= baseline.tests, summary.tests,
              f">= baseline {baseline.tests}", "Test count has not decreased" if summary.tests >= baseline.tests else "Test count decreased from baseline")
        for metric in ("failures", "errors", "skipped"):
            current = getattr(summary, metric)
            previous = getattr(baseline, metric)
            check(f"baseline_{metric}", current <= previous, current,
                  f"<= baseline {previous}", f"{metric.title()} have not regressed" if current <= previous else f"{metric.title()} increased from baseline")
    return ReleaseGateResult(
        passed=all(item["passed"] for item in checks), summary=summary,
        policy=policy, checks=tuple(checks), baseline=baseline,
    )




# ============================================================================
# PHASE 10 — MULTI-TENANT SAAS CONTROL PLANE
# ============================================================================

@dataclass(frozen=True)
class SaaSSettings:
    """Configuration for the optional Agent Integrity SaaS API."""
    database_url: str = "sqlite:///./agent_integrity_saas.db"
    admin_token: str = ""
    key_pepper: str = ""
    default_monthly_run_limit: int = 1000
    maximum_request_bytes: int = 2_000_000
    evidence_maximum_bytes: int = 1_000_000
    service_name: str = "Agent Integrity SaaS"

    def __post_init__(self):
        if not isinstance(self.database_url, str) or not self.database_url.strip():
            raise ConfigurationError("database_url is required")
        if not isinstance(self.admin_token, str) or len(self.admin_token) < 24:
            raise ConfigurationError("admin_token must contain at least 24 characters")
        if not isinstance(self.key_pepper, str) or len(self.key_pepper) < 24:
            raise ConfigurationError("key_pepper must contain at least 24 characters")
        if (
            isinstance(self.default_monthly_run_limit, bool)
            or not isinstance(self.default_monthly_run_limit, int)
            or self.default_monthly_run_limit < 1
        ):
            raise ConfigurationError("default_monthly_run_limit must be positive")
        if self.maximum_request_bytes < 1024:
            raise ConfigurationError("maximum_request_bytes is too small")
        if self.evidence_maximum_bytes < 1024:
            raise ConfigurationError("evidence_maximum_bytes is too small")


class SaaSError(AgentIntegrityError):
    code = "SAAS_ERROR"


class SaaSAuthenticationError(SaaSError):
    code = "SAAS_AUTHENTICATION_ERROR"


class SaaSAuthorizationError(SaaSError):
    code = "SAAS_AUTHORIZATION_ERROR"


class SaaSQuotaExceeded(SaaSError):
    code = "SAAS_QUOTA_EXCEEDED"


class SaaSConflictError(SaaSError):
    code = "SAAS_CONFLICT"


class SaaSNotFoundError(SaaSError):
    code = "SAAS_NOT_FOUND"


def _saas_month_key():
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _saas_secret_digest(secret: str, pepper: str) -> str:
    return hmac.new(
        pepper.encode("utf-8"),
        secret.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _saas_safe_identifier(value, field_name="identifier", maximum=128):
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    value = value.strip()
    if not value or len(value) > maximum:
        raise ValidationError(f"{field_name} has an invalid length")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]*", value):
        raise ValidationError(f"{field_name} contains unsupported characters")
    return value


def create_saas_app(settings: SaaSSettings | None = None):
    """
    Create the optional FastAPI SaaS control plane.

    Install:
        pip install "agent-integrity[saas]"

    Run:
        AGENT_INTEGRITY_ADMIN_TOKEN=<long-secret>
        AGENT_INTEGRITY_KEY_PEPPER=<different-long-secret>
        AGENT_INTEGRITY_DATABASE_URL=postgresql+psycopg://...
        uvicorn agent_integrity:create_saas_app --factory

    The API manages tenants, API keys, run metadata, evidence and usage.
    It deliberately does not execute untrusted customer agents.
    """
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import JSONResponse
        from sqlalchemy import (
            Boolean,
            Column,
            DateTime,
            ForeignKey,
            Integer,
            String,
            Text,
            UniqueConstraint,
            create_engine,
            select,
        )
        from sqlalchemy.orm import declarative_base, sessionmaker
    except ImportError as exc:
        raise ConfigurationError(
            "SaaS dependencies are missing. Install agent-integrity[saas]."
        ) from exc

    if settings is None:
        settings = SaaSSettings(
            database_url=os.getenv(
                "AGENT_INTEGRITY_DATABASE_URL",
                "sqlite:///./agent_integrity_saas.db",
            ),
            admin_token=os.getenv("AGENT_INTEGRITY_ADMIN_TOKEN", ""),
            key_pepper=os.getenv("AGENT_INTEGRITY_KEY_PEPPER", ""),
            default_monthly_run_limit=int(
                os.getenv("AGENT_INTEGRITY_MONTHLY_RUN_LIMIT", "1000")
            ),
        )

    Base = declarative_base()

    class Organization(Base):
        __tablename__ = "ai_organizations"

        id = Column(String(36), primary_key=True)
        name = Column(String(160), nullable=False)
        slug = Column(String(100), nullable=False, unique=True, index=True)
        status = Column(String(20), nullable=False, default="active")
        monthly_run_limit = Column(Integer, nullable=False)
        created_at = Column(DateTime(timezone=True), nullable=False)
        updated_at = Column(DateTime(timezone=True), nullable=False)

    class APIKey(Base):
        __tablename__ = "ai_api_keys"

        id = Column(String(36), primary_key=True)
        organization_id = Column(
            String(36),
            ForeignKey("ai_organizations.id"),
            nullable=False,
            index=True,
        )
        name = Column(String(100), nullable=False)
        secret_digest = Column(String(64), nullable=False)
        prefix = Column(String(20), nullable=False)
        status = Column(String(20), nullable=False, default="active")
        created_at = Column(DateTime(timezone=True), nullable=False)
        revoked_at = Column(DateTime(timezone=True), nullable=True)
        last_used_at = Column(DateTime(timezone=True), nullable=True)

    class AgentRun(Base):
        __tablename__ = "ai_agent_runs"
        __table_args__ = (
            UniqueConstraint(
                "organization_id",
                "external_run_id",
                name="uq_ai_org_external_run",
            ),
        )

        id = Column(String(36), primary_key=True)
        organization_id = Column(
            String(36),
            ForeignKey("ai_organizations.id"),
            nullable=False,
            index=True,
        )
        external_run_id = Column(String(128), nullable=False)
        framework = Column(String(80), nullable=False)
        status = Column(String(24), nullable=False)
        input_fingerprint = Column(String(64), nullable=True)
        result_fingerprint = Column(String(64), nullable=True)
        error_code = Column(String(100), nullable=True)
        metadata_json = Column(Text, nullable=False, default="{}")
        created_at = Column(DateTime(timezone=True), nullable=False)
        completed_at = Column(DateTime(timezone=True), nullable=True)

    class UsageRecord(Base):
        __tablename__ = "ai_usage_records"
        __table_args__ = (
            UniqueConstraint(
                "organization_id",
                "period",
                name="uq_ai_usage_org_period",
            ),
        )

        id = Column(String(36), primary_key=True)
        organization_id = Column(
            String(36),
            ForeignKey("ai_organizations.id"),
            nullable=False,
            index=True,
        )
        period = Column(String(7), nullable=False)
        runs_started = Column(Integer, nullable=False, default=0)
        evidence_uploaded = Column(Integer, nullable=False, default=0)
        created_at = Column(DateTime(timezone=True), nullable=False)
        updated_at = Column(DateTime(timezone=True), nullable=False)

    class EvidenceRecord(Base):
        __tablename__ = "ai_evidence_records"

        id = Column(String(36), primary_key=True)
        organization_id = Column(
            String(36),
            ForeignKey("ai_organizations.id"),
            nullable=False,
            index=True,
        )
        run_id = Column(
            String(36),
            ForeignKey("ai_agent_runs.id"),
            nullable=False,
            index=True,
        )
        bundle_id = Column(String(128), nullable=False)
        bundle_fingerprint = Column(String(64), nullable=False)
        ledger_root_hash = Column(String(64), nullable=False)
        verification_status = Column(String(20), nullable=False)
        stored_document = Column(Text, nullable=False)
        created_at = Column(DateTime(timezone=True), nullable=False)

    class AuditEvent(Base):
        __tablename__ = "ai_audit_events"

        id = Column(String(36), primary_key=True)
        organization_id = Column(String(36), nullable=True, index=True)
        actor_type = Column(String(30), nullable=False)
        action = Column(String(100), nullable=False)
        resource_type = Column(String(60), nullable=False)
        resource_id = Column(String(128), nullable=True)
        details_json = Column(Text, nullable=False, default="{}")
        created_at = Column(DateTime(timezone=True), nullable=False)

    connect_args = {}
    if settings.database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    engine = create_engine(
        settings.database_url,
        future=True,
        pool_pre_ping=True,
        connect_args=connect_args,
    )
    SessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
        future=True,
    )
    Base.metadata.create_all(engine)

    app = FastAPI(
        title=settings.service_name,
        version=__version__,
        description="Multi-tenant AI agent reliability and evidence API.",
    )

    # FastAPI resolves postponed annotations against module globals.
    globals()["Request"] = Request

    app.state.saas_settings = settings
    app.state.saas_engine = engine
    app.state.saas_session_factory = SessionLocal
    app.state.saas_models = {
        "Organization": Organization,
        "APIKey": APIKey,
        "AgentRun": AgentRun,
        "UsageRecord": UsageRecord,
        "EvidenceRecord": EvidenceRecord,
        "AuditEvent": AuditEvent,
    }

    def now():
        return datetime.now(timezone.utc)

    def error(status_code, code, message):
        return JSONResponse(
            status_code=status_code,
            content={"error": {"code": code, "message": message}},
        )

    def audit(db, organization_id, actor, action, resource, resource_id=None, details=None):
        db.add(AuditEvent(
            id=str(uuid.uuid4()),
            organization_id=organization_id,
            actor_type=actor,
            action=action,
            resource_type=resource,
            resource_id=resource_id,
            details_json=canonical_json(details or {}),
            created_at=now(),
        ))

    def validate_payload(payload, required=()):
        if not isinstance(payload, dict):
            raise ValidationError("JSON body must be an object")
        for field_name in required:
            if field_name not in payload:
                raise ValidationError(f"Missing required field: {field_name}")
        return payload

    def require_admin(request):
        supplied = request.headers.get("x-ai-admin-token", "")
        if not supplied or not hmac.compare_digest(
            supplied.encode("utf-8"),
            settings.admin_token.encode("utf-8"),
        ):
            raise SaaSAuthenticationError("Invalid administrator credentials")

    def require_api_key(request, db):
        authorization = request.headers.get("authorization", "")
        if not authorization.startswith("Bearer "):
            raise SaaSAuthenticationError("Bearer API key required")

        raw = authorization[7:].strip()
        if not raw.startswith("aik_") or "." not in raw:
            raise SaaSAuthenticationError("Malformed API key")

        key_id, secret = raw[4:].split(".", 1)
        key_id = _saas_safe_identifier(key_id, "key_id", 64)

        key = db.get(APIKey, key_id)
        if key is None or key.status != "active":
            raise SaaSAuthenticationError("API key is inactive or unknown")

        candidate = _saas_secret_digest(secret, settings.key_pepper)
        if not hmac.compare_digest(candidate, key.secret_digest):
            raise SaaSAuthenticationError("Invalid API key")

        organization = db.get(Organization, key.organization_id)
        if organization is None or organization.status != "active":
            raise SaaSAuthorizationError("Organization is inactive")

        key.last_used_at = now()
        return key, organization

    def get_usage(db, organization_id, lock=False):
        period = _saas_month_key()
        statement = select(UsageRecord).where(
            UsageRecord.organization_id == organization_id,
            UsageRecord.period == period,
        )
        if lock:
            statement = statement.with_for_update()
        usage = db.execute(statement).scalar_one_or_none()

        if usage is None:
            usage = UsageRecord(
                id=str(uuid.uuid4()),
                organization_id=organization_id,
                period=period,
                runs_started=0,
                evidence_uploaded=0,
                created_at=now(),
                updated_at=now(),
            )
            db.add(usage)
            db.flush()
        return usage

    @app.middleware("http")
    async def enforce_request_size(request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.maximum_request_bytes:
                    return error(413, "REQUEST_TOO_LARGE", "Request body exceeds configured limit")
            except ValueError:
                return error(400, "INVALID_CONTENT_LENGTH", "Invalid Content-Length header")
        return await call_next(request)

    @app.exception_handler(SaaSAuthenticationError)
    async def authentication_error_handler(request, exc):
        return error(401, exc.code, exc.message)

    @app.exception_handler(SaaSAuthorizationError)
    async def authorization_error_handler(request, exc):
        return error(403, exc.code, exc.message)

    @app.exception_handler(SaaSQuotaExceeded)
    async def quota_error_handler(request, exc):
        return error(429, exc.code, exc.message)

    @app.exception_handler(SaaSNotFoundError)
    async def not_found_error_handler(request, exc):
        return error(404, exc.code, exc.message)

    @app.exception_handler(SaaSConflictError)
    async def conflict_error_handler(request, exc):
        return error(409, exc.code, exc.message)

    @app.exception_handler(ValidationError)
    async def validation_error_handler(request, exc):
        return error(422, exc.code, exc.message)

    @app.get("/health")
    def health():
        return {
            "status": "ok",
            "service": settings.service_name,
            "version": __version__,
        }

    @app.post("/v1/admin/organizations")
    def create_organization(payload: dict, request: Request):
        require_admin(request)
        validate_payload(payload, ("name", "slug"))

        name = payload["name"]
        slug = payload["slug"]
        if not isinstance(name, str) or not 2 <= len(name.strip()) <= 160:
            raise ValidationError("Organization name must be 2–160 characters")
        if not isinstance(slug, str) or not re.fullmatch(
            r"[a-z0-9][a-z0-9-]{1,98}[a-z0-9]", slug
        ):
            raise ValidationError("Slug must be lowercase alphanumeric with hyphens")

        limit = payload.get(
            "monthly_run_limit",
            settings.default_monthly_run_limit,
        )
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValidationError("monthly_run_limit must be a positive integer")

        with SessionLocal() as db:
            existing = db.execute(
                select(Organization).where(Organization.slug == slug)
            ).scalar_one_or_none()
            if existing:
                raise SaaSConflictError("Organization slug already exists")

            timestamp = now()
            organization = Organization(
                id=str(uuid.uuid4()),
                name=name.strip(),
                slug=slug,
                status="active",
                monthly_run_limit=limit,
                created_at=timestamp,
                updated_at=timestamp,
            )
            db.add(organization)
            audit(
                db, organization.id, "admin", "organization.created",
                "organization", organization.id, {"slug": slug},
            )
            db.commit()
            return {
                "id": organization.id,
                "name": organization.name,
                "slug": organization.slug,
                "status": organization.status,
                "monthly_run_limit": organization.monthly_run_limit,
                "created_at": organization.created_at.isoformat(),
            }

    @app.post("/v1/admin/organizations/{organization_id}/keys")
    def create_api_key(organization_id: str, payload: dict, request: Request):
        require_admin(request)
        validate_payload(payload, ("name",))
        name = payload["name"]
        if not isinstance(name, str) or not 2 <= len(name.strip()) <= 100:
            raise ValidationError("Key name must be 2–100 characters")

        with SessionLocal() as db:
            organization = db.get(Organization, organization_id)
            if organization is None:
                raise SaaSNotFoundError("Organization not found")
            if organization.status != "active":
                raise SaaSAuthorizationError("Organization is inactive")

            key_id = uuid.uuid4().hex
            secret = secrets.token_urlsafe(36)
            raw_key = f"aik_{key_id}.{secret}"
            key = APIKey(
                id=key_id,
                organization_id=organization.id,
                name=name.strip(),
                secret_digest=_saas_secret_digest(secret, settings.key_pepper),
                prefix=f"aik_{key_id[:8]}",
                status="active",
                created_at=now(),
            )
            db.add(key)
            audit(
                db, organization.id, "admin", "api_key.created",
                "api_key", key.id, {"name": key.name, "prefix": key.prefix},
            )
            db.commit()
            return {
                "id": key.id,
                "name": key.name,
                "prefix": key.prefix,
                "api_key": raw_key,
                "warning": "This secret is shown once. Store it securely.",
            }

    @app.post("/v1/admin/keys/{key_id}/revoke")
    def revoke_api_key(key_id: str, request: Request):
        require_admin(request)
        with SessionLocal() as db:
            key = db.get(APIKey, key_id)
            if key is None:
                raise SaaSNotFoundError("API key not found")
            if key.status == "revoked":
                return {"id": key.id, "status": "revoked"}
            key.status = "revoked"
            key.revoked_at = now()
            audit(
                db, key.organization_id, "admin", "api_key.revoked",
                "api_key", key.id,
            )
            db.commit()
            return {"id": key.id, "status": key.status}

    @app.get("/v1/organization")
    def organization_info(request: Request):
        with SessionLocal() as db:
            key, organization = require_api_key(request, db)
            db.commit()
            return {
                "id": organization.id,
                "name": organization.name,
                "slug": organization.slug,
                "status": organization.status,
                "monthly_run_limit": organization.monthly_run_limit,
            }

    @app.post("/v1/runs")
    def start_run(payload: dict, request: Request):
        validate_payload(payload, ("run_id", "framework"))
        external_run_id = _saas_safe_identifier(
            payload["run_id"], "run_id", 128
        )
        framework = _saas_safe_identifier(
            payload["framework"], "framework", 80
        )
        metadata = payload.get("metadata", {})
        if not isinstance(metadata, dict):
            raise ValidationError("metadata must be an object")
        metadata_json = canonical_json(metadata)
        if len(metadata_json.encode("utf-8")) > 32_000:
            raise ValidationError("metadata exceeds 32 KB")

        input_value = payload.get("input")
        input_fingerprint = (
            json_fingerprint(input_value) if "input" in payload else None
        )

        with SessionLocal() as db:
            key, organization = require_api_key(request, db)

            existing = db.execute(
                select(AgentRun).where(
                    AgentRun.organization_id == organization.id,
                    AgentRun.external_run_id == external_run_id,
                )
            ).scalar_one_or_none()

            if existing is not None:
                if existing.framework != framework:
                    raise SaaSConflictError(
                        "run_id already exists with a different framework"
                    )
                if existing.input_fingerprint != input_fingerprint:
                    raise SaaSConflictError(
                        "run_id already exists with a different input payload"
                    )
                db.commit()
                return {
                    "id": existing.id,
                    "run_id": existing.external_run_id,
                    "status": existing.status,
                    "idempotent_replay": True,
                }

            usage = get_usage(db, organization.id, lock=True)
            if usage.runs_started >= organization.monthly_run_limit:
                raise SaaSQuotaExceeded("Monthly run quota exceeded")

            timestamp = now()
            run = AgentRun(
                id=str(uuid.uuid4()),
                organization_id=organization.id,
                external_run_id=external_run_id,
                framework=framework,
                status="running",
                input_fingerprint=input_fingerprint,
                metadata_json=metadata_json,
                created_at=timestamp,
            )
            usage.runs_started += 1
            usage.updated_at = timestamp
            db.add(run)
            audit(
                db, organization.id, "api_key", "run.started",
                "run", run.id, {"framework": framework},
            )
            db.commit()
            return {
                "id": run.id,
                "run_id": run.external_run_id,
                "status": run.status,
                "idempotent_replay": False,
            }

    @app.post("/v1/runs/{run_id}/complete")
    def complete_run(run_id: str, payload: dict, request: Request):
        validate_payload(payload, ("status",))
        status = payload["status"]
        if status not in ("completed", "failed", "cancelled"):
            raise ValidationError(
                "status must be completed, failed or cancelled"
            )

        result = payload.get("result")
        error_code = payload.get("error_code")
        if error_code is not None:
            error_code = _saas_safe_identifier(
                error_code, "error_code", 100
            )

        with SessionLocal() as db:
            key, organization = require_api_key(request, db)
            run = db.execute(
                select(AgentRun).where(
                    AgentRun.id == run_id,
                    AgentRun.organization_id == organization.id,
                )
            ).scalar_one_or_none()
            if run is None:
                raise SaaSNotFoundError("Run not found")
            if run.status != "running":
                raise SaaSConflictError("Run is already terminal")

            run.status = status
            run.error_code = error_code
            if "result" in payload:
                run.result_fingerprint = json_fingerprint(result)
            run.completed_at = now()
            audit(
                db, organization.id, "api_key", "run.completed",
                "run", run.id, {"status": status, "error_code": error_code},
            )
            db.commit()
            return {
                "id": run.id,
                "run_id": run.external_run_id,
                "status": run.status,
                "result_fingerprint": run.result_fingerprint,
            }

    @app.get("/v1/runs")
    def list_runs(request: Request, limit: int = 50, offset: int = 0):
        if not 1 <= limit <= 100:
            raise ValidationError("limit must be between 1 and 100")
        if offset < 0:
            raise ValidationError("offset cannot be negative")

        with SessionLocal() as db:
            key, organization = require_api_key(request, db)
            rows = db.execute(
                select(AgentRun)
                .where(AgentRun.organization_id == organization.id)
                .order_by(AgentRun.created_at.desc())
                .limit(limit)
                .offset(offset)
            ).scalars().all()
            db.commit()
            return {
                "items": [
                    {
                        "id": row.id,
                        "run_id": row.external_run_id,
                        "framework": row.framework,
                        "status": row.status,
                        "created_at": row.created_at.isoformat(),
                        "completed_at": (
                            row.completed_at.isoformat()
                            if row.completed_at else None
                        ),
                    }
                    for row in rows
                ],
                "limit": limit,
                "offset": offset,
            }

    @app.post("/v1/runs/{run_id}/evidence")
    def upload_evidence(run_id: str, payload: dict, request: Request):
        validate_payload(payload, ("bundle",))
        bundle = payload["bundle"]
        if not isinstance(bundle, dict):
            raise ValidationError("bundle must be a JSON object")

        serialized = canonical_json(bundle)
        encoded = serialized.encode("utf-8")
        if len(encoded) > settings.evidence_maximum_bytes:
            raise ValidationError("Evidence bundle exceeds configured size")

        if not verify_evidence_bundle(bundle):
            raise ValidationError(
                "Evidence bundle failed fingerprint or ledger verification"
            )

        bundle_id = _saas_safe_identifier(
            bundle["bundle_id"], "bundle_id", 128
        )
        root_hash = bundle["ledger_root_hash"]
        if not isinstance(root_hash, str) or not re.fullmatch(
            r"[a-f0-9]{64}", root_hash
        ):
            raise ValidationError("Invalid evidence ledger root hash")

        fingerprint = sha256(encoded)

        with SessionLocal() as db:
            key, organization = require_api_key(request, db)
            run = db.execute(
                select(AgentRun).where(
                    AgentRun.id == run_id,
                    AgentRun.organization_id == organization.id,
                )
            ).scalar_one_or_none()
            if run is None:
                raise SaaSNotFoundError("Run not found")

            existing = db.execute(
                select(EvidenceRecord).where(
                    EvidenceRecord.organization_id == organization.id,
                    EvidenceRecord.bundle_fingerprint == fingerprint,
                )
            ).scalar_one_or_none()
            if existing:
                if existing.run_id != run.id:
                    raise SaaSConflictError(
                        "Evidence bundle is already associated with another run"
                    )
                db.commit()
                return {
                    "id": existing.id,
                    "bundle_id": existing.bundle_id,
                    "verification_status": "verified",
                    "idempotent_replay": True,
                }

            usage = get_usage(db, organization.id, lock=True)
            record = EvidenceRecord(
                id=str(uuid.uuid4()),
                organization_id=organization.id,
                run_id=run.id,
                bundle_id=bundle_id,
                bundle_fingerprint=fingerprint,
                ledger_root_hash=root_hash,
                verification_status="verified",
                stored_document=serialized,
                created_at=now(),
            )
            usage.evidence_uploaded += 1
            usage.updated_at = now()
            db.add(record)
            audit(
                db, organization.id, "api_key", "evidence.verified",
                "evidence", record.id,
                {
                    "bundle_id": bundle_id,
                    "fingerprint": fingerprint,
                    "ledger_root_hash": root_hash,
                },
            )
            db.commit()
            return {
                "id": record.id,
                "bundle_id": record.bundle_id,
                "bundle_fingerprint": record.bundle_fingerprint,
                "ledger_root_hash": record.ledger_root_hash,
                "verification_status": record.verification_status,
                "idempotent_replay": False,
            }

    @app.get("/v1/usage")
    def usage_summary(request: Request):
        with SessionLocal() as db:
            key, organization = require_api_key(request, db)
            usage = get_usage(db, organization.id)
            result = {
                "period": usage.period,
                "runs_started": usage.runs_started,
                "evidence_uploaded": usage.evidence_uploaded,
                "monthly_run_limit": organization.monthly_run_limit,
                "runs_remaining": max(
                    0,
                    organization.monthly_run_limit - usage.runs_started,
                ),
            }
            db.commit()
            return result

    @app.get("/v1/evidence/{evidence_id}")
    def get_evidence(evidence_id: str, request: Request):
        with SessionLocal() as db:
            key, organization = require_api_key(request, db)
            record = db.execute(
                select(EvidenceRecord).where(
                    EvidenceRecord.id == evidence_id,
                    EvidenceRecord.organization_id == organization.id,
                )
            ).scalar_one_or_none()
            if record is None:
                raise SaaSNotFoundError("Evidence record not found")
            document = json.loads(record.stored_document)
            db.commit()
            return {
                "id": record.id,
                "bundle_id": record.bundle_id,
                "bundle_fingerprint": record.bundle_fingerprint,
                "ledger_root_hash": record.ledger_root_hash,
                "verification_status": record.verification_status,
                "bundle": document,
            }

    @app.get("/v1/audit")
    def list_audit_events(request: Request, limit: int = 50):
        if not 1 <= limit <= 100:
            raise ValidationError("limit must be between 1 and 100")
        with SessionLocal() as db:
            key, organization = require_api_key(request, db)
            rows = db.execute(
                select(AuditEvent)
                .where(AuditEvent.organization_id == organization.id)
                .order_by(AuditEvent.created_at.desc())
                .limit(limit)
            ).scalars().all()
            db.commit()
            return {
                "items": [
                    {
                        "id": row.id,
                        "action": row.action,
                        "resource_type": row.resource_type,
                        "resource_id": row.resource_id,
                        "details": json.loads(row.details_json),
                        "created_at": row.created_at.isoformat(),
                    }
                    for row in rows
                ]
            }

    return app




if __name__ == "__main__":
    raise SystemExit(main())
