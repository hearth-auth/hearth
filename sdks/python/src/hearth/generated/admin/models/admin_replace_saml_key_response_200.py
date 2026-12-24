from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminReplaceSamlKeyResponse200")


@_attrs_define
class AdminReplaceSamlKeyResponse200:
    """
    Attributes:
        action (str | Unset):
        step (str | Unset):
        new_certificate_sha256 (str | Unset): SHA-256 fingerprint of the new certificate, in hex
    """

    action: str | Unset = UNSET
    step: str | Unset = UNSET
    new_certificate_sha256: str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        action = self.action

        step = self.step

        new_certificate_sha256 = self.new_certificate_sha256

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if action is not UNSET:
            field_dict["action"] = action
        if step is not UNSET:
            field_dict["step"] = step
        if new_certificate_sha256 is not UNSET:
            field_dict["new_certificate_sha256"] = new_certificate_sha256

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        action = d.pop("action", UNSET)

        step = d.pop("step", UNSET)

        new_certificate_sha256 = d.pop("new_certificate_sha256", UNSET)

        admin_replace_saml_key_response_200 = cls(
            action=action,
            step=step,
            new_certificate_sha256=new_certificate_sha256,
        )

        admin_replace_saml_key_response_200.additional_properties = d
        return admin_replace_saml_key_response_200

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
