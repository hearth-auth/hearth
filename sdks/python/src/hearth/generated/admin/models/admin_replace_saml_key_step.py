from enum import StrEnum


class AdminReplaceSamlKeyStep(StrEnum):
    NOW = "now"
    PUBLISH = "publish"
    SWITCH = "switch"

    def __str__(self) -> str:
        return str(self.value)
