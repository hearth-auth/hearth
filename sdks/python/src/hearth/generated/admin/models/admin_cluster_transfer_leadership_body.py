from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast


T = TypeVar("T", bound="AdminClusterTransferLeadershipBody")


@_attrs_define
class AdminClusterTransferLeadershipBody:
    """
    Attributes:
        target_node_id (int | None | Unset): Refused with 422
    """

    target_node_id: int | None | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        target_node_id: int | None | Unset
        if isinstance(self.target_node_id, Unset):
            target_node_id = UNSET
        else:
            target_node_id = self.target_node_id

        field_dict: dict[str, Any] = {}

        field_dict.update({})
        if target_node_id is not UNSET:
            field_dict["target_node_id"] = target_node_id

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)

        def _parse_target_node_id(data: object) -> int | None | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(int | None | Unset, data)

        target_node_id = _parse_target_node_id(d.pop("target_node_id", UNSET))

        admin_cluster_transfer_leadership_body = cls(
            target_node_id=target_node_id,
        )

        return admin_cluster_transfer_leadership_body
