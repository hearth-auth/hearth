from enum import StrEnum


class AdminUserPermissionScopeType(StrEnum):
    ORG = "org"
    REALM = "realm"

    def __str__(self) -> str:
        return str(self.value)
