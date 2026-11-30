from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_cluster_error_reason import AdminClusterErrorReason
from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminClusterError")


@_attrs_define
class AdminClusterError:
    """
    Attributes:
        error (str): What went wrong, for a person.
        error_code (str | Unset): A stable code (docs/guides/error-codes.md): `HEARTH_INVALID_INPUT`, or a
            `HEARTH_CLUSTER_*` code. Absent on a single node and on a 403.
        error_description (str | Unset):
        reason (AdminClusterErrorReason | Unset): With `HEARTH_CLUSTER_LEARNER_NOT_READY`: why the learner may not
            become a voter. `not_caught_up` clears as it catches up; the others need the learner restarted with the right
            node ID, cluster, build or key-encryption key.
        node_id (int | Unset): With `HEARTH_CLUSTER_WRONG_ROLE`, the node that does not have the role.
    """

    error: str
    error_code: str | Unset = UNSET
    error_description: str | Unset = UNSET
    reason: AdminClusterErrorReason | Unset = UNSET
    node_id: int | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        error = self.error

        error_code = self.error_code

        error_description = self.error_description

        reason: str | Unset = UNSET
        if not isinstance(self.reason, Unset):
            reason = self.reason.value

        node_id = self.node_id

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "error": error,
            }
        )
        if error_code is not UNSET:
            field_dict["error_code"] = error_code
        if error_description is not UNSET:
            field_dict["error_description"] = error_description
        if reason is not UNSET:
            field_dict["reason"] = reason
        if node_id is not UNSET:
            field_dict["node_id"] = node_id

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        error = d.pop("error")

        error_code = d.pop("error_code", UNSET)

        error_description = d.pop("error_description", UNSET)

        _reason = d.pop("reason", UNSET)
        reason: AdminClusterErrorReason | Unset
        if isinstance(_reason, Unset):
            reason = UNSET
        else:
            reason = AdminClusterErrorReason(_reason)

        node_id = d.pop("node_id", UNSET)

        admin_cluster_error = cls(
            error=error,
            error_code=error_code,
            error_description=error_description,
            reason=reason,
            node_id=node_id,
        )

        return admin_cluster_error
