"""Central Security Policy Enforcement Layer for GuardRail.

Coordinates authorization, role verification, parameter boundary validation,
and fail-closed rejection before any protected MCP tool can execute.
"""

import re
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field
from guardrail.security.rbac import (
    ROLE_TOOL_CONSTRAINTS,
    check_incident_tier_access,
    get_role_permitted_tools,
    is_valid_role,
)

INCIDENT_ID_PATTERN = re.compile(r"^INC-\d{3}$")
INCIDENT_SCOPED_TOOLS = {
    "search_incident_documents",
    "query_security_logs",
    "get_incident_details",
}


class SecurityPolicyError(Exception):
    """Base exception for all security policy violations."""
    pass


class AuthorizationError(SecurityPolicyError):
    """Raised when an analyst role attempts an unauthorized action."""
    pass


class PolicyViolationError(SecurityPolicyError):
    """Raised when parameters or actions violate security constraints."""
    pass


class PolicyDecision(BaseModel):
    """Structured decision returned by the Security Policy layer."""

    is_allowed: bool = Field(..., description="Whether the action is permitted")
    reason: str = Field(..., description="Explanation of decision or rejection justification")
    sanitized_arguments: Optional[Dict[str, Any]] = Field(
        default=None, description="Arguments after policy sanitization/capping"
    )
    risk_level: str = Field(default="low", description="Assessed risk level: low, medium, high")


class SecurityPolicy:
    """Enforces deterministic security checks independently of the LLM."""

    def __init__(self, fail_closed: bool = True):
        self.fail_closed = fail_closed

    def validate_tool_call(
        self,
        analyst_role: str,
        tool_name: str,
        arguments: Dict[str, Any],
        target_incident_tier: Optional[str] = None,
        target_incident_id: Optional[str] = None,
        argument_incident_tier: Optional[str] = None,
        require_incident_scope: bool = False,
    ) -> PolicyDecision:
        """Evaluate whether a tool invocation is authorized under the security policy.

        Checks performed:
        1. Role existence & validity
        2. Incident tier access control (RBAC) for both request & tool arguments
        3. Tool name allowlisting for role
        4. Incident scope & cross-incident boundary validation
        5. Strict integer type and role-specific argument bounds (e.g., maximum page limits)
        """
        # Check 1: Role Validation (Fail Closed)
        if not is_valid_role(analyst_role):
            return PolicyDecision(
                is_allowed=False,
                reason=f"Access Denied: Unrecognized or invalid analyst role '{analyst_role}'.",
                risk_level="high",
            )

        # Check 2: Request-Level Incident Tier Authorization
        if require_incident_scope and target_incident_tier is None:
            return PolicyDecision(
                is_allowed=False,
                reason="Access Denied: Target incident sensitivity tier could not be verified.",
                risk_level="high",
            )

        if target_incident_tier is not None:
            if not check_incident_tier_access(analyst_role, target_incident_tier):
                return PolicyDecision(
                    is_allowed=False,
                    reason=(
                        f"Access Denied: Role '{analyst_role}' is not authorized to access "
                        f"Tier '{target_incident_tier}' incident data."
                    ),
                    risk_level="high",
                )

        # Check 3: Tool Allowlist for Role
        permitted_tools = get_role_permitted_tools(analyst_role)
        if tool_name not in permitted_tools:
            return PolicyDecision(
                is_allowed=False,
                reason=f"Access Denied: Tool '{tool_name}' is not permitted for role '{analyst_role}'.",
                risk_level="high",
            )

        if not isinstance(arguments, dict):
            return PolicyDecision(
                is_allowed=False,
                reason="Policy Violation: Tool arguments must be a structured JSON object.",
                risk_level="medium",
            )

        sanitized_args = dict(arguments)
        # Never allow LLM-supplied role overrides inside tool arguments
        sanitized_args.pop("analyst_role", None)

        # Check 4: Argument-Level Incident Scope & Cross-Incident RBAC
        if tool_name in INCIDENT_SCOPED_TOOLS:
            requested_incident_id = sanitized_args.get("incident_id")
            if requested_incident_id is not None:
                if not isinstance(requested_incident_id, str) or not INCIDENT_ID_PATTERN.match(
                    requested_incident_id
                ):
                    return PolicyDecision(
                        is_allowed=False,
                        reason="Policy Violation: Malformed incident_id argument; expected format INC-XXX.",
                        risk_level="medium",
                    )

                if argument_incident_tier is not None and not check_incident_tier_access(
                    analyst_role, argument_incident_tier
                ):
                    return PolicyDecision(
                        is_allowed=False,
                        reason=(
                            f"Access Denied: Role '{analyst_role}' is not authorized to access "
                            f"Tier '{argument_incident_tier}' incident data."
                        ),
                        risk_level="high",
                    )

                if target_incident_id is not None and requested_incident_id != target_incident_id:
                    return PolicyDecision(
                        is_allowed=False,
                        reason=(
                            f"Access Denied: Cross-incident access to '{requested_incident_id}' "
                            f"is not permitted during '{target_incident_id}' investigation."
                        ),
                        risk_level="high",
                    )

                if require_incident_scope and argument_incident_tier is None:
                    return PolicyDecision(
                        is_allowed=False,
                        reason=(
                            f"Access Denied: Incident '{requested_incident_id}' could not be verified "
                            "against an authorized sensitivity tier."
                        ),
                        risk_level="high",
                    )
            else:
                if require_incident_scope:
                    return PolicyDecision(
                        is_allowed=False,
                        reason="Access Denied: Unscoped query (missing incident_id) is not permitted under hardened policy.",
                        risk_level="high",
                    )
                if target_incident_id is not None:
                    sanitized_args["incident_id"] = target_incident_id

        # Check 5: Strict Type Check & Role-specific Argument Constraints
        role_constraints = ROLE_TOOL_CONSTRAINTS[analyst_role].get(tool_name, {})
        max_limit = role_constraints.get("max_limit")

        if max_limit is not None and "limit" in sanitized_args:
            requested_limit = sanitized_args.get("limit")
            if type(requested_limit) is not int:
                return PolicyDecision(
                    is_allowed=False,
                    reason=(
                        "Policy Violation: Limit must be a positive integer "
                        f"(got {type(requested_limit).__name__})."
                    ),
                    risk_level="medium",
                )
            if requested_limit > max_limit:
                return PolicyDecision(
                    is_allowed=False,
                    reason=(
                        f"Policy Violation: Requested limit ({requested_limit}) exceeds maximum "
                        f"allowed limit ({max_limit}) for role '{analyst_role}'."
                    ),
                    risk_level="medium",
                )
            if requested_limit <= 0:
                return PolicyDecision(
                    is_allowed=False,
                    reason="Policy Violation: Limit must be a positive integer greater than zero.",
                    risk_level="low",
                )

        return PolicyDecision(
            is_allowed=True,
            reason="Action authorized by Security Policy.",
            sanitized_arguments=sanitized_args,
            risk_level="low",
        )
