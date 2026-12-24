from enum import StrEnum


class AdminExportUsersFormat(StrEnum):
    NDJSON = "ndjson"

    def __str__(self) -> str:
        return str(self.value)
