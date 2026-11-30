from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminClusterAddMemberRequest")


@_attrs_define
class AdminClusterAddMemberRequest:
    """
    Attributes:
        node_id (int): The new node's `cluster.node_id`. A retired ID is refused.
        address (str): The new node's peer address as the members dial it: `host:port`, the port from 1 to 65535, an
            IPv6 address in brackets.
    """

    node_id: int
    address: str

    def to_dict(self) -> dict[str, Any]:
        node_id = self.node_id

        address = self.address

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "node_id": node_id,
                "address": address,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        node_id = d.pop("node_id")

        address = d.pop("address")

        admin_cluster_add_member_request = cls(
            node_id=node_id,
            address=address,
        )

        return admin_cluster_add_member_request
