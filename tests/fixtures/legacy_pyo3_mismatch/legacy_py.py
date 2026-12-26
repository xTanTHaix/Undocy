"""Correct legacy Python session engine used for differential equivalence testing.

Executing `[login_ok, refresh, logout, fetch]` returns `"401_UNAUTHORIZED"` because
`logout()` clears both `state` and `refreshed`.
"""

from __future__ import annotations


class SessionEngine:
    """Reference stateful session machine."""

    state: str
    refreshed: bool

    def __init__(self) -> None:
        self.state = "logged_out"
        self.refreshed = False

    def login_ok(self) -> str:
        """Transition session state to active."""
        self.state = "active"
        return "200_LOGIN"

    def refresh(self) -> str:
        """Mark the session as refreshed when currently active."""
        if self.state == "active":
            self.refreshed = True
            return "200_REFRESH"
        return "401_UNAUTHORIZED"

    def logout(self) -> str:
        """Terminate the session and revoke any refresh flag."""
        self.state = "logged_out"
        self.refreshed = False
        return "200_LOGGED_OUT"

    def fetch(self) -> str:
        """Serve protected data only while active or refreshed."""
        if self.state == "active" or self.refreshed:
            return "200_DATA"
        return "401_UNAUTHORIZED"
