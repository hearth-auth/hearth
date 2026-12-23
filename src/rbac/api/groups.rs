use crate::core::{PageRequest, PagedResult, RealmId};
use crate::rbac::{
    CreateGroupRequest, Group, GroupId, GroupMember, GroupMembership, Page, RbacError,
    UpdateGroupRequest,
};

pub trait GroupEngine: Send + Sync {
    fn create_group(
        &self,
        realm_id: &RealmId,
        req: &CreateGroupRequest,
    ) -> Result<Group, RbacError>;

    fn get_group_by_slug(&self, realm_id: &RealmId, slug: &str)
        -> Result<Option<Group>, RbacError>;

    fn get_group(&self, realm_id: &RealmId, group_id: &GroupId)
        -> Result<Option<Group>, RbacError>;

    fn update_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        req: &UpdateGroupRequest,
    ) -> Result<Group, RbacError>;

    fn delete_group(&self, realm_id: &RealmId, group_id: &GroupId) -> Result<(), RbacError>;

    fn list_groups(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Group>, RbacError>;

    fn add_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<GroupMembership, RbacError>;

    fn remove_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError>;

    fn list_group_members(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<GroupMember>, RbacError>;
}
