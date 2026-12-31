from enum import StrEnum


class AdminRoleMemberPageItemsItemSubjectType(StrEnum):
    GROUP = "group"
    USER = "user"

    def __str__(self) -> str:
        return str(self.value)
