from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast


T = TypeVar("T", bound="RpcStatus")


@_attrs_define
class RpcStatus:
    """
    Attributes:
        error (str): An OAuth error code, or a sentence, by route
        error_description (str | Unset):
        error_code (str | Unset): A stable code for a program (docs/guides/error-codes.md)
        message (str | Unset):
        limiter (str | Unset): With 429, the limit that was reached
        actions (list[str] | Unset): With `required_action`, what the user must do first
    """

    error: str
    error_description: str | Unset = UNSET
    error_code: str | Unset = UNSET
    message: str | Unset = UNSET
    limiter: str | Unset = UNSET
    actions: list[str] | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        error = self.error

        error_description = self.error_description

        error_code = self.error_code

        message = self.message

        limiter = self.limiter

        actions: list[str] | Unset = UNSET
        if not isinstance(self.actions, Unset):
            actions = self.actions

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "error": error,
            }
        )
        if error_description is not UNSET:
            field_dict["error_description"] = error_description
        if error_code is not UNSET:
            field_dict["error_code"] = error_code
        if message is not UNSET:
            field_dict["message"] = message
        if limiter is not UNSET:
            field_dict["limiter"] = limiter
        if actions is not UNSET:
            field_dict["actions"] = actions

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        error = d.pop("error")

        error_description = d.pop("error_description", UNSET)

        error_code = d.pop("error_code", UNSET)

        message = d.pop("message", UNSET)

        limiter = d.pop("limiter", UNSET)

        actions = cast(list[str], d.pop("actions", UNSET))

        rpc_status = cls(
            error=error,
            error_description=error_description,
            error_code=error_code,
            message=message,
            limiter=limiter,
            actions=actions,
        )

        rpc_status.additional_properties = d
        return rpc_status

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
