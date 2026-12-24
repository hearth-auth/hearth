from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.v1_user_status import V1UserStatus
from ..types import UNSET, Unset
from typing import cast

if TYPE_CHECKING:
    from ..models.v1_user_attributes import V1UserAttributes


T = TypeVar("T", bound="V1User")


@_attrs_define
class V1User:
    """A user record within a realm.

    Attributes:
        id (str | Unset):
        email (str | Unset):
        display_name (str | Unset):
        status (V1UserStatus | Unset): The lifecycle status of a user account.
        created_at (int | Unset):
        updated_at (int | Unset):
        first_name (str | Unset):
        last_name (str | Unset):
        required_actions (list[str] | Unset): Actions the user must complete before full access is granted.
            Values: "VERIFY_EMAIL", "UPDATE_PASSWORD".
        attributes (V1UserAttributes | Unset): Custom attributes. Left out of the JSON when the user has none.
    """

    id: str | Unset = UNSET
    email: str | Unset = UNSET
    display_name: str | Unset = UNSET
    status: V1UserStatus | Unset = UNSET
    created_at: int | Unset = UNSET
    updated_at: int | Unset = UNSET
    first_name: str | Unset = UNSET
    last_name: str | Unset = UNSET
    required_actions: list[str] | Unset = UNSET
    attributes: V1UserAttributes | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.v1_user_attributes import V1UserAttributes  # noqa: PLC0415

        id = self.id

        email = self.email

        display_name = self.display_name

        status: str | Unset = UNSET
        if not isinstance(self.status, Unset):
            status = self.status.value

        created_at = self.created_at

        updated_at = self.updated_at

        first_name = self.first_name

        last_name = self.last_name

        required_actions: list[str] | Unset = UNSET
        if not isinstance(self.required_actions, Unset):
            required_actions = self.required_actions

        attributes: dict[str, Any] | Unset = UNSET
        if not isinstance(self.attributes, Unset):
            attributes = self.attributes.to_dict()

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if id is not UNSET:
            field_dict["id"] = id
        if email is not UNSET:
            field_dict["email"] = email
        if display_name is not UNSET:
            field_dict["display_name"] = display_name
        if status is not UNSET:
            field_dict["status"] = status
        if created_at is not UNSET:
            field_dict["created_at"] = created_at
        if updated_at is not UNSET:
            field_dict["updated_at"] = updated_at
        if first_name is not UNSET:
            field_dict["first_name"] = first_name
        if last_name is not UNSET:
            field_dict["last_name"] = last_name
        if required_actions is not UNSET:
            field_dict["required_actions"] = required_actions
        if attributes is not UNSET:
            field_dict["attributes"] = attributes

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.v1_user_attributes import V1UserAttributes  # noqa: PLC0415

        d = dict(src_dict)
        id = d.pop("id", UNSET)

        email = d.pop("email", UNSET)

        display_name = d.pop("display_name", UNSET)

        _status = d.pop("status", UNSET)
        status: V1UserStatus | Unset
        if isinstance(_status, Unset):
            status = UNSET
        else:
            status = V1UserStatus(_status)

        created_at = d.pop("created_at", UNSET)

        updated_at = d.pop("updated_at", UNSET)

        first_name = d.pop("first_name", UNSET)

        last_name = d.pop("last_name", UNSET)

        required_actions = cast(list[str], d.pop("required_actions", UNSET))

        _attributes = d.pop("attributes", UNSET)
        attributes: V1UserAttributes | Unset
        if isinstance(_attributes, Unset):
            attributes = UNSET
        else:
            attributes = V1UserAttributes.from_dict(_attributes)

        v1_user = cls(
            id=id,
            email=email,
            display_name=display_name,
            status=status,
            created_at=created_at,
            updated_at=updated_at,
            first_name=first_name,
            last_name=last_name,
            required_actions=required_actions,
            attributes=attributes,
        )

        v1_user.additional_properties = d
        return v1_user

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
