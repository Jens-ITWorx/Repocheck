"""Domain errors and human role boundaries; scanner diagnostics never pass through."""

from __future__ import annotations

from repocheck_api.identity.auth import Actor


class AssessmentError(Exception):
    def __init__(self, status_code: int, code: str):
        self.status_code, self.code = status_code, code
        super().__init__(code)


def scope(actor: Actor, *, admin=False, write=False):
    roles = (
        {"administrator"}
        if admin
        else {"administrator", "security_analyst"}
        if write
        else {
            "administrator",
            "security_analyst",
            "project_owner",
            "developer",
            "viewer",
        }
    )
    if actor.actor_type != "user" or actor.role not in roles:
        raise AssessmentError(403, "EXTERNAL_ACCESS_DENIED")


def integrity():
    return AssessmentError(503, "EXTERNAL_INTEGRITY_ERROR")
