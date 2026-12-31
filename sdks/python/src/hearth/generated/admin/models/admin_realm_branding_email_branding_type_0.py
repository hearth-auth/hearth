from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast


T = TypeVar("T", bound="AdminRealmBrandingEmailBrandingType0")


@_attrs_define
class AdminRealmBrandingEmailBrandingType0:
    """
    Attributes:
        accent_color (None | str | Unset):
        support_email (None | str | Unset):
        custom_footer_text (None | str | Unset):
    """

    accent_color: None | str | Unset = UNSET
    support_email: None | str | Unset = UNSET
    custom_footer_text: None | str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        accent_color: None | str | Unset
        if isinstance(self.accent_color, Unset):
            accent_color = UNSET
        else:
            accent_color = self.accent_color

        support_email: None | str | Unset
        if isinstance(self.support_email, Unset):
            support_email = UNSET
        else:
            support_email = self.support_email

        custom_footer_text: None | str | Unset
        if isinstance(self.custom_footer_text, Unset):
            custom_footer_text = UNSET
        else:
            custom_footer_text = self.custom_footer_text

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if accent_color is not UNSET:
            field_dict["accent_color"] = accent_color
        if support_email is not UNSET:
            field_dict["support_email"] = support_email
        if custom_footer_text is not UNSET:
            field_dict["custom_footer_text"] = custom_footer_text

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)

        def _parse_accent_color(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        accent_color = _parse_accent_color(d.pop("accent_color", UNSET))

        def _parse_support_email(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        support_email = _parse_support_email(d.pop("support_email", UNSET))

        def _parse_custom_footer_text(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        custom_footer_text = _parse_custom_footer_text(
            d.pop("custom_footer_text", UNSET)
        )

        admin_realm_branding_email_branding_type_0 = cls(
            accent_color=accent_color,
            support_email=support_email,
            custom_footer_text=custom_footer_text,
        )

        admin_realm_branding_email_branding_type_0.additional_properties = d
        return admin_realm_branding_email_branding_type_0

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
