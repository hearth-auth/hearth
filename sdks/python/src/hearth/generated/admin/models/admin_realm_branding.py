from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast

if TYPE_CHECKING:
    from ..models.admin_realm_branding_email_branding_type_0 import (
        AdminRealmBrandingEmailBrandingType0,
    )


T = TypeVar("T", bound="AdminRealmBranding")


@_attrs_define
class AdminRealmBranding:
    """
    Attributes:
        logo_url (None | str):
        primary_color (None | str):
        email_branding (AdminRealmBrandingEmailBrandingType0 | None):
    """

    logo_url: None | str
    primary_color: None | str
    email_branding: AdminRealmBrandingEmailBrandingType0 | None
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.admin_realm_branding_email_branding_type_0 import (
            AdminRealmBrandingEmailBrandingType0,
        )  # noqa: PLC0415

        logo_url: None | str
        logo_url = self.logo_url

        primary_color: None | str
        primary_color = self.primary_color

        email_branding: dict[str, Any] | None
        if isinstance(self.email_branding, AdminRealmBrandingEmailBrandingType0):
            email_branding = self.email_branding.to_dict()
        else:
            email_branding = self.email_branding

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "logo_url": logo_url,
                "primary_color": primary_color,
                "email_branding": email_branding,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.admin_realm_branding_email_branding_type_0 import (
            AdminRealmBrandingEmailBrandingType0,
        )  # noqa: PLC0415

        d = dict(src_dict)

        def _parse_logo_url(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        logo_url = _parse_logo_url(d.pop("logo_url"))

        def _parse_primary_color(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        primary_color = _parse_primary_color(d.pop("primary_color"))

        def _parse_email_branding(
            data: object,
        ) -> AdminRealmBrandingEmailBrandingType0 | None:
            if data is None:
                return data
            try:
                if not isinstance(data, dict):
                    raise TypeError()
                email_branding_type_0 = AdminRealmBrandingEmailBrandingType0.from_dict(
                    data
                )

                return email_branding_type_0
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(AdminRealmBrandingEmailBrandingType0 | None, data)

        email_branding = _parse_email_branding(d.pop("email_branding"))

        admin_realm_branding = cls(
            logo_url=logo_url,
            primary_color=primary_color,
            email_branding=email_branding,
        )

        admin_realm_branding.additional_properties = d
        return admin_realm_branding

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
