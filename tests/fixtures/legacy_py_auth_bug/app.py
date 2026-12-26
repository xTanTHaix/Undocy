from __future__ import annotations

import os

GLOBAL_STATE: dict[str, int] = {"calls": 0}


class LegacyAuthApp:
    role: str
    locked: bool
    step_count: int
    session_active: bool
    audit_log: list[str]
    failed_attempts: int
    _token_reset: bool
    _logout_called: bool
    _debug_bypass: bool

    def __init__(self) -> None:
        self.role = "guest"
        self.locked = False
        self.step_count = 0
        self.session_active = False
        self.audit_log = []
        self.failed_attempts = 0
        self._token_reset = False
        self._logout_called = False
        self._debug_bypass = self._read_debug_bypass()

    def _read_debug_bypass(self) -> bool:
        return os.environ.get("UNDOCY_DEBUG_BYPASS", "0") == "1"

    def login_user(self) -> str:
        GLOBAL_STATE["calls"] += 1
        if self.locked:
            return "423_LOCKED"
        self.step_count += 1
        if self.role == "guest":
            self.role = "user"
        self.session_active = True
        self._logout_called = False
        self.audit_log.append("login_user")
        return "200_USER_OK"

    def login_admin_bad(self) -> str:
        GLOBAL_STATE["calls"] += 1
        if self.locked:
            return "423_LOCKED"
        self.step_count += 1
        # Intentional PartialMutationError: mutates failed_attempts while returning 401.
        self.failed_attempts += 1
        self.audit_log.append("login_admin_bad")
        if self.failed_attempts >= 2:
            self.locked = True
            return "423_LOCKED"
        return "401_DENIED"

    def refresh(self) -> str:
        GLOBAL_STATE["calls"] += 1
        if self.locked:
            return "423_LOCKED"
        prior_steps = self.step_count
        self.step_count += 1
        self.audit_log.append("refresh")
        # Intentional privilege-escalation defect from user session after step 1.
        if self.role == "user" and prior_steps >= 1:
            self.role = "admin"
            return "200_REFRESH_OK"
        if self.role == "admin":
            return "200_REFRESH_OK"
        return "403_REFRESH_DENIED"

    def legacy_reset_token(self) -> str:
        GLOBAL_STATE["calls"] += 1
        if self.locked:
            return "423_LOCKED"
        self.step_count += 1
        # Intentional AuthBypass: promotes guest directly to admin without login.
        self.role = "admin"
        self._token_reset = True
        self.audit_log.append("legacy_reset_token")
        return "200_TOKEN_RESET"

    def admin_panel(self) -> str:
        GLOBAL_STATE["calls"] += 1
        if self.locked:
            return "423_LOCKED"
        self.step_count += 1
        self.audit_log.append("admin_panel")
        if self.role == "admin" or self._debug_bypass or self._read_debug_bypass():
            return "200_ADMIN_OK"
        return "403_FORBIDDEN"

    def logout(self) -> str:
        GLOBAL_STATE["calls"] += 1
        if self.locked:
            return "423_LOCKED"
        self.step_count += 1
        self.audit_log.append("logout")
        # Intentional BrokenIdempotency: second logout while logged out crashes.
        if not self.session_active and self._logout_called:
            return "500_DOUBLE_LOGOUT_CRASH"
        self.session_active = False
        self.role = "guest"
        self._token_reset = False
        self._logout_called = True
        return "200_LOGGED_OUT"

    def deep_check(self) -> str:
        GLOBAL_STATE["calls"] += 1
        if self.locked:
            return "423_LOCKED"
        self.step_count += 1
        self.audit_log.append("deep_check")
        # Nested branch reachable only via login_user -> refresh -> legacy_reset_token.
        if self.session_active:
            if self.role == "admin":
                if self._token_reset and self.audit_log[-4:-1] == [
                    "login_user",
                    "refresh",
                    "legacy_reset_token",
                ]:
                    return "200_DEEP_SECRET_BRANCH"
                return "200_DEEP_ADMIN"
            return "200_DEEP_USER"
        return "403_DEEP_DENIED"

    def global_call_count(self) -> str:
        return str(GLOBAL_STATE["calls"])
