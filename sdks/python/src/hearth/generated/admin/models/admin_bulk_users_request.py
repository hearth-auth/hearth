from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_bulk_users_request_operation import AdminBulkUsersRequestOperation
from ..types import UNSET, Unset
from typing import cast
from uuid import UUID

if TYPE_CHECKING:
    from ..models.v1_create_user_request import V1CreateUserRequest


T = TypeVar("T", bound="AdminBulkUsersRequest")


@_attrs_define
class AdminBulkUsersRequest:
    """
    Attributes:
        operation (AdminBulkUsersRequestOperation):
        users (list[V1CreateUserRequest] | Unset):
        user_ids (list[UUID] | Unset):
    """

    operation: AdminBulkUsersRequestOperation
    users: list[V1CreateUserRequest] | Unset = UNSET
    user_ids: list[UUID] | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        from ..models.v1_create_user_request import V1CreateUserRequest  # noqa: PLC0415

        operation = self.operation.value

        users: list[dict[str, Any]] | Unset = UNSET
        if not isinstance(self.users, Unset):
            users = []
            for users_item_data in self.users:
                users_item = users_item_data.to_dict()
                users.append(users_item)

        user_ids: list[str] | Unset = UNSET
        if not isinstance(self.user_ids, Unset):
            user_ids = []
            for user_ids_item_data in self.user_ids:
                user_ids_item = str(user_ids_item_data)
                user_ids.append(user_ids_item)

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "operation": operation,
            }
        )
        if users is not UNSET:
            field_dict["users"] = users
        if user_ids is not UNSET:
            field_dict["user_ids"] = user_ids

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.v1_create_user_request import V1CreateUserRequest  # noqa: PLC0415

        d = dict(src_dict)
        operation = AdminBulkUsersRequestOperation(d.pop("operation"))

        _users = d.pop("users", UNSET)
        users: list[V1CreateUserRequest] | Unset = UNSET
        if _users is not UNSET:
            users = []
            for users_item_data in _users:
                users_item = V1CreateUserRequest.from_dict(users_item_data)

                users.append(users_item)

        _user_ids = d.pop("user_ids", UNSET)
        user_ids: list[UUID] | Unset = UNSET
        if _user_ids is not UNSET:
            user_ids = []
            for user_ids_item_data in _user_ids:
                user_ids_item = UUID(user_ids_item_data)

                user_ids.append(user_ids_item)

        admin_bulk_users_request = cls(
            operation=operation,
            users=users,
            user_ids=user_ids,
        )

        return admin_bulk_users_request
