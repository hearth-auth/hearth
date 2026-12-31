from enum import StrEnum


class IdentityAdminServiceListUsersStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"
    PENDING_VERIFICATION = "pending_verification"

    def __str__(self) -> str:
        return str(self.value)
