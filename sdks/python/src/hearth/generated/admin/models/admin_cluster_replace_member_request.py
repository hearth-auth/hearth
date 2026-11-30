from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminClusterReplaceMemberRequest")


@_attrs_define
class AdminClusterReplaceMemberRequest:
    """
    Attributes:
        new_node_id (int): The caught-up learner that takes the voter's place.
    """

    new_node_id: int

    def to_dict(self) -> dict[str, Any]:
        new_node_id = self.new_node_id

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "new_node_id": new_node_id,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        new_node_id = d.pop("new_node_id")

        admin_cluster_replace_member_request = cls(
            new_node_id=new_node_id,
        )

        return admin_cluster_replace_member_request
