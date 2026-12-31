from enum import StrEnum


class AdminBackupRestoreMode(StrEnum):
    MERGE = "merge"
    OVERWRITE = "overwrite"
    SKIP = "skip"

    def __str__(self) -> str:
        return str(self.value)
