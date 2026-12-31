from enum import StrEnum


class AdminBulkUsersRequestOperation(StrEnum):
    CREATE = "create"
    DISABLE = "disable"

    def __str__(self) -> str:
        return str(self.value)
