from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_webhook_delivery_status import AdminWebhookDeliveryStatus
from ..types import UNSET, Unset
from uuid import UUID


T = TypeVar("T", bound="AdminWebhookDelivery")


@_attrs_define
class AdminWebhookDelivery:
    """
    Attributes:
        id (str):
        webhook_id (UUID):
        realm_id (UUID):
        event_id (str):
        attempt (int):
        status (AdminWebhookDeliveryStatus):
        attempted_at (int): Microseconds since the Unix epoch.
        response_status (int | Unset): The HTTP status of the receiver
        error_message (str | Unset):
    """

    id: str
    webhook_id: UUID
    realm_id: UUID
    event_id: str
    attempt: int
    status: AdminWebhookDeliveryStatus
    attempted_at: int
    response_status: int | Unset = UNSET
    error_message: str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        id = self.id

        webhook_id = str(self.webhook_id)

        realm_id = str(self.realm_id)

        event_id = self.event_id

        attempt = self.attempt

        status = self.status.value

        attempted_at = self.attempted_at

        response_status = self.response_status

        error_message = self.error_message

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "id": id,
                "webhook_id": webhook_id,
                "realm_id": realm_id,
                "event_id": event_id,
                "attempt": attempt,
                "status": status,
                "attempted_at": attempted_at,
            }
        )
        if response_status is not UNSET:
            field_dict["response_status"] = response_status
        if error_message is not UNSET:
            field_dict["error_message"] = error_message

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        id = d.pop("id")

        webhook_id = UUID(d.pop("webhook_id"))

        realm_id = UUID(d.pop("realm_id"))

        event_id = d.pop("event_id")

        attempt = d.pop("attempt")

        status = AdminWebhookDeliveryStatus(d.pop("status"))

        attempted_at = d.pop("attempted_at")

        response_status = d.pop("response_status", UNSET)

        error_message = d.pop("error_message", UNSET)

        admin_webhook_delivery = cls(
            id=id,
            webhook_id=webhook_id,
            realm_id=realm_id,
            event_id=event_id,
            attempt=attempt,
            status=status,
            attempted_at=attempted_at,
            response_status=response_status,
            error_message=error_message,
        )

        admin_webhook_delivery.additional_properties = d
        return admin_webhook_delivery

    @property
    def additional_keys(self) -> list[str]:
        return list(self.additional_properties.keys())

    def __getitem__(self, key: str) -> Any:
        return self.additional_properties[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.additional_properties[key] = value

    def __delitem__(self, key: str) -> None:
        del self.additional_properties[key]

    def __contains__(self, key: str) -> bool:
        return key in self.additional_properties
