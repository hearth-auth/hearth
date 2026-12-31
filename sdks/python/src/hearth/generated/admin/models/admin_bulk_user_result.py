from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast

if TYPE_CHECKING:
    from ..models.v1_user import V1User


T = TypeVar("T", bound="AdminBulkUserResult")


@_attrs_define
class AdminBulkUserResult:
    """
    Attributes:
        index (int | Unset): The place of the entry in the request; left out when it is 0
        success (bool | Unset): Left out when the entry failed
        user (V1User | Unset): A user record within a realm.
        error (str | Unset):
    """

    index: int | Unset = UNSET
    success: bool | Unset = UNSET
    user: V1User | Unset = UNSET
    error: str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.v1_user import V1User  # noqa: PLC0415

        index = self.index

        success = self.success

        user: dict[str, Any] | Unset = UNSET
        if not isinstance(self.user, Unset):
            user = self.user.to_dict()

        error = self.error

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if index is not UNSET:
            field_dict["index"] = index
        if success is not UNSET:
            field_dict["success"] = success
        if user is not UNSET:
            field_dict["user"] = user
        if error is not UNSET:
            field_dict["error"] = error

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.v1_user import V1User  # noqa: PLC0415

        d = dict(src_dict)
        index = d.pop("index", UNSET)

        success = d.pop("success", UNSET)

        _user = d.pop("user", UNSET)
        user: V1User | Unset
        if isinstance(_user, Unset):
            user = UNSET
        else:
            user = V1User.from_dict(_user)

        error = d.pop("error", UNSET)

        admin_bulk_user_result = cls(
            index=index,
            success=success,
            user=user,
            error=error,
        )

        admin_bulk_user_result.additional_properties = d
        return admin_bulk_user_result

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
