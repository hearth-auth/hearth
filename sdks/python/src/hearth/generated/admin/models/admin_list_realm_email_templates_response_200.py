from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast

if TYPE_CHECKING:
    from ..models.admin_email_template import AdminEmailTemplate


T = TypeVar("T", bound="AdminListRealmEmailTemplatesResponse200")


@_attrs_define
class AdminListRealmEmailTemplatesResponse200:
    """The changed templates by kind; empty when the realm uses the built-in ones"""

    additional_properties: dict[str, AdminEmailTemplate] = _attrs_field(
        init=False, factory=dict
    )

    def to_dict(self) -> dict[str, Any]:
        from ..models.admin_email_template import AdminEmailTemplate  # noqa: PLC0415

        field_dict: dict[str, Any] = {}
        for prop_name, prop in self.additional_properties.items():
            field_dict[prop_name] = prop.to_dict()

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.admin_email_template import AdminEmailTemplate  # noqa: PLC0415

        d = dict(src_dict)
        admin_list_realm_email_templates_response_200 = cls()

        from ..models.admin_email_template_default import AdminEmailTemplateDefault  # noqa: PLC0415

        additional_properties = {}
        for prop_name, prop_dict in d.items():
            additional_property = AdminEmailTemplate.from_dict(prop_dict)

            additional_properties[prop_name] = additional_property

        admin_list_realm_email_templates_response_200.additional_properties = (
            additional_properties
        )
        return admin_list_realm_email_templates_response_200

    @property
    def additional_keys(self) -> list[str]:
        return list(self.additional_properties.keys())

    def __getitem__(self, key: str) -> AdminEmailTemplate:
        return self.additional_properties[key]

    def __setitem__(self, key: str, value: AdminEmailTemplate) -> None:
        self.additional_properties[key] = value

    def __delitem__(self, key: str) -> None:
        del self.additional_properties[key]

    def __contains__(self, key: str) -> bool:
        return key in self.additional_properties
