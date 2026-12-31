from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast

if TYPE_CHECKING:
    from ..models.admin_cluster_status_peers_item import AdminClusterStatusPeersItem


T = TypeVar("T", bound="AdminClusterStatus")


@_attrs_define
class AdminClusterStatus:
    """
    Attributes:
        role (str): `leader`, `follower`, `candidate`, `learner` or `unknown`
        term (int):
        last_applied_index (int | None):
        peers (list[AdminClusterStatusPeersItem]):
        peers_drift (bool):
        config_not_applied (list[str]):
        config_differs (None | str):
        settings_not_ready (list[str]):
        settings_differ (list[str]):
    """

    role: str
    term: int
    last_applied_index: int | None
    peers: list[AdminClusterStatusPeersItem]
    peers_drift: bool
    config_not_applied: list[str]
    config_differs: None | str
    settings_not_ready: list[str]
    settings_differ: list[str]
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.admin_cluster_status_peers_item import AdminClusterStatusPeersItem  # noqa: PLC0415

        role = self.role

        term = self.term

        last_applied_index: int | None
        last_applied_index = self.last_applied_index

        peers = []
        for peers_item_data in self.peers:
            peers_item = peers_item_data.to_dict()
            peers.append(peers_item)

        peers_drift = self.peers_drift

        config_not_applied = self.config_not_applied

        config_differs: None | str
        config_differs = self.config_differs

        settings_not_ready = self.settings_not_ready

        settings_differ = self.settings_differ

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "role": role,
                "term": term,
                "last_applied_index": last_applied_index,
                "peers": peers,
                "peers_drift": peers_drift,
                "config_not_applied": config_not_applied,
                "config_differs": config_differs,
                "settings_not_ready": settings_not_ready,
                "settings_differ": settings_differ,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.admin_cluster_status_peers_item import AdminClusterStatusPeersItem  # noqa: PLC0415

        d = dict(src_dict)
        role = d.pop("role")

        term = d.pop("term")

        def _parse_last_applied_index(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        last_applied_index = _parse_last_applied_index(d.pop("last_applied_index"))

        peers = []
        _peers = d.pop("peers")
        for peers_item_data in _peers:
            peers_item = AdminClusterStatusPeersItem.from_dict(peers_item_data)

            peers.append(peers_item)

        peers_drift = d.pop("peers_drift")

        config_not_applied = cast(list[str], d.pop("config_not_applied"))

        def _parse_config_differs(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        config_differs = _parse_config_differs(d.pop("config_differs"))

        settings_not_ready = cast(list[str], d.pop("settings_not_ready"))

        settings_differ = cast(list[str], d.pop("settings_differ"))

        admin_cluster_status = cls(
            role=role,
            term=term,
            last_applied_index=last_applied_index,
            peers=peers,
            peers_drift=peers_drift,
            config_not_applied=config_not_applied,
            config_differs=config_differs,
            settings_not_ready=settings_not_ready,
            settings_differ=settings_differ,
        )

        admin_cluster_status.additional_properties = d
        return admin_cluster_status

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
