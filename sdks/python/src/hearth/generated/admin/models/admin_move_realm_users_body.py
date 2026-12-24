from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from uuid import UUID


T = TypeVar("T", bound="AdminMoveRealmUsersBody")


@_attrs_define
class AdminMoveRealmUsersBody:
    """
    Attributes:
        destination (str): The realm that gets the users
        copy (bool | Unset): Leave the users in the source realm Default: False.
        without_organizations (bool | Unset):  Default: False.
        skip_existing (bool | Unset): Go on without users whose address or ID exists in the destination realm, instead
            of refusing Default: False.
        after (UUID | Unset): `next` of the previous answer
        limit (int | Unset):  Default: 100.
    """

    destination: str
    copy: bool | Unset = False
    without_organizations: bool | Unset = False
    skip_existing: bool | Unset = False
    after: UUID | Unset = UNSET
    limit: int | Unset = 100
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        destination = self.destination

        copy = self.copy

        without_organizations = self.without_organizations

        skip_existing = self.skip_existing

        after: str | Unset = UNSET
        if not isinstance(self.after, Unset):
            after = str(self.after)

        limit = self.limit

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "destination": destination,
            }
        )
        if copy is not UNSET:
            field_dict["copy"] = copy
        if without_organizations is not UNSET:
            field_dict["without_organizations"] = without_organizations
        if skip_existing is not UNSET:
            field_dict["skip_existing"] = skip_existing
        if after is not UNSET:
            field_dict["after"] = after
        if limit is not UNSET:
            field_dict["limit"] = limit

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        destination = d.pop("destination")

        copy = d.pop("copy", UNSET)

        without_organizations = d.pop("without_organizations", UNSET)

        skip_existing = d.pop("skip_existing", UNSET)

        _after = d.pop("after", UNSET)
        after: UUID | Unset
        if isinstance(_after, Unset):
            after = UNSET
        else:
            after = UUID(_after)

        limit = d.pop("limit", UNSET)

        admin_move_realm_users_body = cls(
            destination=destination,
            copy=copy,
            without_organizations=without_organizations,
            skip_existing=skip_existing,
            after=after,
            limit=limit,
        )

        admin_move_realm_users_body.additional_properties = d
        return admin_move_realm_users_body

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
