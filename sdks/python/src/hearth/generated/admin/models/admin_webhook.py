from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast
from uuid import UUID


T = TypeVar("T", bound="AdminWebhook")


@_attrs_define
class AdminWebhook:
    """
    Attributes:
        id (UUID):
        realm_id (UUID):
        url (str):
        secret (str):
        enabled (bool):
        event_filters (list[str]): The audit actions that are sent, such as `UserCreated`; a request writes the same
            action as `user_created`. An empty list sends all, except those of single tokens.
        created_at (int): Microseconds since the Unix epoch.
        updated_at (int): Microseconds since the Unix epoch.
    """

    id: UUID
    realm_id: UUID
    url: str
    secret: str
    enabled: bool
    event_filters: list[str]
    created_at: int
    updated_at: int
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        id = str(self.id)

        realm_id = str(self.realm_id)

        url = self.url

        secret = self.secret

        enabled = self.enabled

        event_filters = self.event_filters

        created_at = self.created_at

        updated_at = self.updated_at

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "id": id,
                "realm_id": realm_id,
                "url": url,
                "secret": secret,
                "enabled": enabled,
                "event_filters": event_filters,
                "created_at": created_at,
                "updated_at": updated_at,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        id = UUID(d.pop("id"))

        realm_id = UUID(d.pop("realm_id"))

        url = d.pop("url")

        secret = d.pop("secret")

        enabled = d.pop("enabled")

        event_filters = cast(list[str], d.pop("event_filters"))

        created_at = d.pop("created_at")

        updated_at = d.pop("updated_at")

        admin_webhook = cls(
            id=id,
            realm_id=realm_id,
            url=url,
            secret=secret,
            enabled=enabled,
            event_filters=event_filters,
            created_at=created_at,
            updated_at=updated_at,
        )

        admin_webhook.additional_properties = d
        return admin_webhook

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
