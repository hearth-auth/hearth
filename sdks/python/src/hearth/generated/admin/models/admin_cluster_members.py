from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast

if TYPE_CHECKING:
    from ..models.admin_cluster_member import AdminClusterMember


T = TypeVar("T", bound="AdminClusterMembers")


@_attrs_define
class AdminClusterMembers:
    """
    Attributes:
        leader_id (int | None):
        voters (list[AdminClusterMember]): By ascending node ID; while `joint`, the voters of both sets.
        learners (list[AdminClusterMember]): By ascending node ID.
        joint (bool): A voter change is in its joint phase.
        voter_sets (list[list[int]]): One voter set, or two while `joint` (the old set first); each by ascending node
            ID.
        retired (list[int]): Every retired node ID, ascending. A retired ID is never reused.
        peers_drift (bool): The answering node's `cluster.peers` differs from the membership. `peers` seeds the first
            membership only; edit it to match.
    """

    leader_id: int | None
    voters: list[AdminClusterMember]
    learners: list[AdminClusterMember]
    joint: bool
    voter_sets: list[list[int]]
    retired: list[int]
    peers_drift: bool

    def to_dict(self) -> dict[str, Any]:
        from ..models.admin_cluster_member import AdminClusterMember  # noqa: PLC0415

        leader_id: int | None
        leader_id = self.leader_id

        voters = []
        for voters_item_data in self.voters:
            voters_item = voters_item_data.to_dict()
            voters.append(voters_item)

        learners = []
        for learners_item_data in self.learners:
            learners_item = learners_item_data.to_dict()
            learners.append(learners_item)

        joint = self.joint

        voter_sets = []
        for voter_sets_item_data in self.voter_sets:
            voter_sets_item = voter_sets_item_data

            voter_sets.append(voter_sets_item)

        retired = self.retired

        peers_drift = self.peers_drift

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "leader_id": leader_id,
                "voters": voters,
                "learners": learners,
                "joint": joint,
                "voter_sets": voter_sets,
                "retired": retired,
                "peers_drift": peers_drift,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.admin_cluster_member import AdminClusterMember  # noqa: PLC0415

        d = dict(src_dict)

        def _parse_leader_id(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        leader_id = _parse_leader_id(d.pop("leader_id"))

        voters = []
        _voters = d.pop("voters")
        for voters_item_data in _voters:
            voters_item = AdminClusterMember.from_dict(voters_item_data)

            voters.append(voters_item)

        learners = []
        _learners = d.pop("learners")
        for learners_item_data in _learners:
            learners_item = AdminClusterMember.from_dict(learners_item_data)

            learners.append(learners_item)

        joint = d.pop("joint")

        voter_sets = []
        _voter_sets = d.pop("voter_sets")
        for voter_sets_item_data in _voter_sets:
            voter_sets_item = cast(list[int], voter_sets_item_data)

            voter_sets.append(voter_sets_item)

        retired = cast(list[int], d.pop("retired"))

        peers_drift = d.pop("peers_drift")

        admin_cluster_members = cls(
            leader_id=leader_id,
            voters=voters,
            learners=learners,
            joint=joint,
            voter_sets=voter_sets,
            retired=retired,
            peers_drift=peers_drift,
        )

        return admin_cluster_members
