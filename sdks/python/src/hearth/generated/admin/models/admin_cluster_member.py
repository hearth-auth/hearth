from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_cluster_member_role import AdminClusterMemberRole
from typing import cast


T = TypeVar("T", bound="AdminClusterMember")


@_attrs_define
class AdminClusterMember:
    """
    Attributes:
        node_id (int):
        address (str): The peer address the members dial, `host:port`.
        role (AdminClusterMemberRole):
        matched_index (int | None): The last log index the leader knows the member holds; null until it has matched one.
        lag (int | None): How many entries the member trails the leader's last log index; null when `matched_index` is.
        last_contact_ms (int | None): Milliseconds since the member last acknowledged the leader in its current term; 0
            for the leader; null for a member that has not answered in this term.
    """

    node_id: int
    address: str
    role: AdminClusterMemberRole
    matched_index: int | None
    lag: int | None
    last_contact_ms: int | None

    def to_dict(self) -> dict[str, Any]:
        node_id = self.node_id

        address = self.address

        role = self.role.value

        matched_index: int | None
        matched_index = self.matched_index

        lag: int | None
        lag = self.lag

        last_contact_ms: int | None
        last_contact_ms = self.last_contact_ms

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "node_id": node_id,
                "address": address,
                "role": role,
                "matched_index": matched_index,
                "lag": lag,
                "last_contact_ms": last_contact_ms,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        node_id = d.pop("node_id")

        address = d.pop("address")

        role = AdminClusterMemberRole(d.pop("role"))

        def _parse_matched_index(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        matched_index = _parse_matched_index(d.pop("matched_index"))

        def _parse_lag(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        lag = _parse_lag(d.pop("lag"))

        def _parse_last_contact_ms(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        last_contact_ms = _parse_last_contact_ms(d.pop("last_contact_ms"))

        admin_cluster_member = cls(
            node_id=node_id,
            address=address,
            role=role,
            matched_index=matched_index,
            lag=lag,
            last_contact_ms=last_contact_ms,
        )

        return admin_cluster_member
