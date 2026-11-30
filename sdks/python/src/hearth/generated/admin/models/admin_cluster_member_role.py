from enum import StrEnum


class AdminClusterMemberRole(StrEnum):
    LEARNER = "learner"
    VOTER = "voter"

    def __str__(self) -> str:
        return str(self.value)
