from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Callable, Iterable, Mapping


class ActionIntegrityError(Exception):
    """Base exception for action-integrity enforcement."""


class PolicyConfigurationError(ActionIntegrityError):
    pass


class PolicyEvaluationError(ActionIntegrityError):
    pass


class PolicyDenied(ActionIntegrityError):
    def __init__(self, message: str, decision: "PolicyDecision | None" = None):
        super().__init__(message)
        self.decision = decision


class ApprovalRequired(ActionIntegrityError):
    def __init__(self, decision: "PolicyDecision"):
        super().__init__("Action requires an approval token")
        self.decision = decision


class ApprovalError(ActionIntegrityError):
    pass


def _json_value(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (TypeError, ValueError, OverflowError) as exc:
        raise PolicyEvaluationError(f"Value is not JSON-compatible: {exc}") from exc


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
class PolicyRule:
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
class PolicyDecision:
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


class PolicyEngine:
    """Thread-safe, deny-precedence policy evaluator with fail-closed defaults."""

    OPERATORS = {"eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "contains", "exists"}

    def __init__(self, rules: Iterable[PolicyRule] = (), *, default_effect: str = "deny",
                 approval_threshold: int = 70):
        if default_effect not in {"allow", "deny"}:
            raise PolicyConfigurationError("default_effect must be allow or deny")
        if isinstance(approval_threshold, bool) or not isinstance(approval_threshold, int) or not 0 <= approval_threshold <= 100:
            raise PolicyConfigurationError("approval_threshold must be 0..100")
        self.default_effect = default_effect
        self.approval_threshold = approval_threshold
        self._lock = threading.RLock()
        self._rules: dict[str, PolicyRule] = {}
        for rule in rules:
            self.add_rule(rule)

    def add_rule(self, rule: PolicyRule) -> None:
        if not isinstance(rule, PolicyRule):
            raise PolicyConfigurationError("rule must be a PolicyRule")
        with self._lock:
            if rule.rule_id in self._rules:
                raise PolicyConfigurationError(f"Duplicate policy rule: {rule.rule_id}")
            self._rules[rule.rule_id] = rule

    def remove_rule(self, rule_id: str) -> None:
        with self._lock:
            if rule_id not in self._rules:
                raise PolicyConfigurationError(f"Unknown policy rule: {rule_id}")
            del self._rules[rule_id]

    def rules(self) -> tuple[PolicyRule, ...]:
        with self._lock:
            return tuple(sorted(self._rules.values(), key=lambda r: (-r.priority, r.rule_id)))

    @classmethod
    def _condition_matches(cls, condition: Mapping[str, Any], request: ActionRequest) -> bool:
        path = condition.get("path")
        op = condition.get("operator")
        if not isinstance(path, str) or op not in cls.OPERATORS:
            raise PolicyEvaluationError("Condition requires a valid path and supported operator")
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
            raise PolicyEvaluationError(f"Condition evaluation failed for {path}: {exc}") from exc
        raise PolicyEvaluationError(f"Unsupported operator: {op}")

    def _matches(self, rule: PolicyRule, request: ActionRequest) -> bool:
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

    def evaluate(self, request: ActionRequest) -> PolicyDecision:
        if not isinstance(request, ActionRequest):
            raise PolicyEvaluationError("request must be an ActionRequest")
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
                return PolicyDecision(False, "deny", "Explicit deny rule matched", ids, risk, request.fingerprint)
            if risk >= self.approval_threshold and risk > 0:
                return PolicyDecision(False, "require_approval", "Risk threshold requires approval", ids,
                                      risk, request.fingerprint, True)
            if approvals:
                return PolicyDecision(False, "require_approval", "Approval rule matched", ids, risk,
                                      request.fingerprint, True)
            if allows:
                return PolicyDecision(True, "allow", "Explicit allow rule matched", ids, risk, request.fingerprint)
            if self.default_effect == "allow":
                return PolicyDecision(True, "allow", "Default allow policy", ids, risk, request.fingerprint)
            return PolicyDecision(False, "deny", "No matching allow rule; default deny", ids, risk, request.fingerprint)
        except PolicyEvaluationError:
            raise
        except Exception as exc:
            raise PolicyEvaluationError(f"Policy evaluation failed: {exc}") from exc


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

    def __init__(self, engine: PolicyEngine, *, approvals: ApprovalManager | None = None,
                 audit_log: PolicyAuditLog | None = None, fail_closed: bool = True):
        if not isinstance(engine, PolicyEngine):
            raise PolicyConfigurationError("engine must be a PolicyEngine")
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
                raise PolicyEvaluationError(f"Action blocked because policy evaluation failed: {exc}") from exc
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
        except PolicyEvaluationError:
            result_fingerprint = _digest({"type": type(result).__name__, "repr": repr(result)})
        self.audit_log.append(request, "action_succeeded", {"result_fingerprint": result_fingerprint})
        return result
