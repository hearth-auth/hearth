from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminClusterTransferLeadershipResponse200")


@_attrs_define
class AdminClusterTransferLeadershipResponse200:
    """
    Attributes:
        new_leader_id (int):
        exact_target (bool):
    """

    new_leader_id: int
    exact_target: bool
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        new_leader_id = self.new_leader_id

        exact_target = self.exact_target

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "new_leader_id": new_leader_id,
                "exact_target": exact_target,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        new_leader_id = d.pop("new_leader_id")

        exact_target = d.pop("exact_target")

        admin_cluster_transfer_leadership_response_200 = cls(
            new_leader_id=new_leader_id,
            exact_target=exact_target,
        )

        admin_cluster_transfer_leadership_response_200.additional_properties = d
        return admin_cluster_transfer_leadership_response_200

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
