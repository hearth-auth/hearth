from enum import StrEnum


class AdminWebhookDeliveryStatus(StrEnum):
    FAILED = "Failed"
    SUCCESS = "Success"

    def __str__(self) -> str:
        return str(self.value)
