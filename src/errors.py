"""Shared exception types. All subclass core.Denied so existing handlers still map them to a safe 4xx."""
from core import Denied, Invalid


class ApprovalRequired(Denied):
    """Action is allowed only with an independent, unexpired, args-bound human approval."""


class RateLimited(Denied):
    """Quota, budget, or circuit breaker refused the call."""


class Halted(Denied):
    """A kill switch is engaged for this agent, tenant, tool, or the whole system."""


class PolicyError(Invalid):
    """A policy document is malformed (raised at load time, never at decision time)."""


__all__ = ['Denied', 'Invalid', 'ApprovalRequired', 'RateLimited', 'Halted', 'PolicyError']
