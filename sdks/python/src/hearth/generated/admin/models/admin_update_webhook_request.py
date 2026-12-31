from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast


T = TypeVar("T", bound="AdminUpdateWebhookRequest")


@_attrs_define
class AdminUpdateWebhookRequest:
    """Absent fields are unchanged.

    Attributes:
        url (str | Unset): An address inside a private network is refused
        secret (str | Unset): The key of the signature on each delivery
        enabled (bool | Unset):
        event_filters (list[str] | Unset): The audit actions to send, such as `user_created`. An empty list sends all,
            except those of single tokens.
    """

    url: str | Unset = UNSET
    secret: str | Unset = UNSET
    enabled: bool | Unset = UNSET
    event_filters: list[str] | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        url = self.url

        secret = self.secret

        enabled = self.enabled

        event_filters: list[str] | Unset = UNSET
        if not isinstance(self.event_filters, Unset):
            event_filters = self.event_filters

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if url is not UNSET:
            field_dict["url"] = url
        if secret is not UNSET:
            field_dict["secret"] = secret
        if enabled is not UNSET:
            field_dict["enabled"] = enabled
        if event_filters is not UNSET:
            field_dict["event_filters"] = event_filters

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        url = d.pop("url", UNSET)

        secret = d.pop("secret", UNSET)

        enabled = d.pop("enabled", UNSET)

        event_filters = cast(list[str], d.pop("event_filters", UNSET))

        admin_update_webhook_request = cls(
            url=url,
            secret=secret,
            enabled=enabled,
            event_filters=event_filters,
        )

        admin_update_webhook_request.additional_properties = d
        return admin_update_webhook_request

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
