from enum import StrEnum


class V1RegisterClientRequestResponseTypesItem(StrEnum):
    CODE = "code"

    def __str__(self) -> str:
        return str(self.value)
