from __future__ import annotations

import copy
import hashlib
import json
import math
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping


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
class AssertionResult:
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
class AssertionReport:
    results: tuple[AssertionResult, ...]

    @property
    def passed(self) -> bool:
        return all(result.passed for result in self.results)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def failures(self) -> tuple[AssertionResult, ...]:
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

    def verify(self, assertions: Iterable[Mapping[str, Any]]) -> AssertionReport:
        with self._lock:
            state = _json_copy(self._state)
        results: list[AssertionResult] = []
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
            results.append(AssertionResult(assertion_id, passed, path, operator,
                                           expected, actual if exists else None, message))
        return AssertionReport(tuple(results))

    def export_evidence(self) -> dict[str, Any]:
        with self._lock:
            return {
                "version": self._version,
                "state": _json_copy(self._state),
                "state_fingerprint": _fingerprint(self._state),
                "events": [event.to_dict() for event in self._events],
            }
