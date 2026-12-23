from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast
from uuid import UUID


T = TypeVar("T", bound="AdminMoveRealmUsersResponse200")


@_attrs_define
class AdminMoveRealmUsersResponse200:
    """
    Attributes:
        done (int):
        left (list[str]): Users who stay in the source realm, each with the reason
        not_copied (list[str]):
        organizations (list[str]):
        next_ (None | UUID):
    """

    done: int
    left: list[str]
    not_copied: list[str]
    organizations: list[str]
    next_: None | UUID
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        done = self.done

        left = self.left

        not_copied = self.not_copied

        organizations = self.organizations

        next_: None | str
        if isinstance(self.next_, UUID):
            next_ = str(self.next_)
        else:
            next_ = self.next_

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "done": done,
                "left": left,
                "not_copied": not_copied,
                "organizations": organizations,
                "next": next_,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        done = d.pop("done")

        left = cast(list[str], d.pop("left"))

        not_copied = cast(list[str], d.pop("not_copied"))

        organizations = cast(list[str], d.pop("organizations"))

        def _parse_next_(data: object) -> None | UUID:
            if data is None:
                return data
            try:
                if not isinstance(data, str):
                    raise TypeError()
                next_type_0 = UUID(data)

                return next_type_0
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(None | UUID, data)

        next_ = _parse_next_(d.pop("next"))

        admin_move_realm_users_response_200 = cls(
            done=done,
            left=left,
            not_copied=not_copied,
            organizations=organizations,
            next_=next_,
        )

        admin_move_realm_users_response_200.additional_properties = d
        return admin_move_realm_users_response_200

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
