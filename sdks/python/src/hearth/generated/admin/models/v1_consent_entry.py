from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast


T = TypeVar("T", bound="V1ConsentEntry")


@_attrs_define
class V1ConsentEntry:
    """
    Attributes:
        client_id (str):
        scopes (list[str]):
        granted_at (int): Microseconds since the Unix epoch.
        updated_at (int): Microseconds since the Unix epoch.
        client_name (None | str | Unset):
        client_logo_url (None | str | Unset):
    """

    client_id: str
    scopes: list[str]
    granted_at: int
    updated_at: int
    client_name: None | str | Unset = UNSET
    client_logo_url: None | str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        client_id = self.client_id

        scopes = self.scopes

        granted_at = self.granted_at

        updated_at = self.updated_at

        client_name: None | str | Unset
        if isinstance(self.client_name, Unset):
            client_name = UNSET
        else:
            client_name = self.client_name

        client_logo_url: None | str | Unset
        if isinstance(self.client_logo_url, Unset):
            client_logo_url = UNSET
        else:
            client_logo_url = self.client_logo_url

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "client_id": client_id,
                "scopes": scopes,
                "granted_at": granted_at,
                "updated_at": updated_at,
            }
        )
        if client_name is not UNSET:
            field_dict["client_name"] = client_name
        if client_logo_url is not UNSET:
            field_dict["client_logo_url"] = client_logo_url

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        client_id = d.pop("client_id")

        scopes = cast(list[str], d.pop("scopes"))

        granted_at = d.pop("granted_at")

        updated_at = d.pop("updated_at")

        def _parse_client_name(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        client_name = _parse_client_name(d.pop("client_name", UNSET))

        def _parse_client_logo_url(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        client_logo_url = _parse_client_logo_url(d.pop("client_logo_url", UNSET))

        v1_consent_entry = cls(
            client_id=client_id,
            scopes=scopes,
            granted_at=granted_at,
            updated_at=updated_at,
            client_name=client_name,
            client_logo_url=client_logo_url,
        )

        v1_consent_entry.additional_properties = d
        return v1_consent_entry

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
