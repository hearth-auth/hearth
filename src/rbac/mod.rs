//! Claims-based role-based access control (RBAC) engine.
//!
//! Resolves a user's effective permissions at token-issue time from
//! role assignments (direct or via transitive group membership), role
//! composition, and optional OAuth-scope narrowing. The resolution is
//! embedded into the JWT as flat claims (`roles`, `groups`,
//! `permissions`); client- and server-side authorization then reads
//! synchronously from the verified token without contacting the engine.
//!
//! See `openspec/specs/rbac-model/spec.md` for the normative specification.
//!
//! # Module layout
//!
//! Per docs/dev/ARCHITECTURE.md § 13, this module file contains ONLY the trait,
//! re-exports, and module declarations. No implementation lives here.

mod engine;
pub mod error;
pub(crate) mod keys;
pub mod registry;
mod resolution_cache;
mod resolve;
mod seed;
mod store;
mod types;

pub use engine::EmbeddedRbacEngine;
pub use error::RbacError;
pub use registry::RegistryError;
pub(crate) use resolve::enforce_token_caps;
pub use seed::seed_permission_description;
/// The built-in permission catalogue, for drift tests in other modules (the
/// protocol layer's admin-permission list is checked against it).
#[cfg(test)]
pub(crate) use seed::SEED_PERMISSIONS;
pub use types::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest, CycleKind, Group,
    GroupId, GroupMember, GroupMembership, GroupMembershipEdge, OrphanKind, OrphanRef, Page,
    Permission, PermissionDefinition, PermissionRecord, PermissionStatus, ProtectedResource,
    RbacImportRecords, ResolvedPermissions, Role, RoleAssignment, RoleId, RoleScopeKind, RoleSpec,
    RoleStatus, RoleSubject, Scope, ScopeBundle, ScopeExport, ScopeMode, ScopeRequest, ScopeSpec,
    Subject, TraversalKind, UpdateGroupRequest, UpdateRoleRequest, UserPermissionGrant,
};

use crate::core::{ImportOutcome, OrganizationId, PageRequest, PagedResult, RealmId, UserId};

/// Callback trait used by [`RbacEngine`] to bump session versions when
/// role or group membership changes make standing tokens stale.
///
/// Defined here (in the `rbac` crate) and implemented by the identity
/// engine to avoid a circular import: `identity` already imports `rbac`,
/// so the implementation direction is safe. The RBAC engine holds an
/// `OnceLock<Weak<dyn SvBumper>>` injected at startup: weak, because the
/// identity engine holds the RBAC engine.
///
/// All implementations are best-effort: bump failures are logged but
/// must not abort the RBAC write.
pub trait SvBumper: Send + Sync {
    /// Bumps the session-version counter for every active session owned
    /// by `user_id` within the given realm. No-op when sv is disabled for
    /// the realm.
    fn bump_user_sessions(&self, realm_id: &RealmId, user_id: &UserId);
}

/// Trait defining the claims-based RBAC engine interface.
///
/// All methods are realm-scoped: every operation takes a `&RealmId`
/// first parameter and MUST NOT read or write state in another realm.
/// See openspec/specs/rbac-model/spec.md for the multi-tenancy invariants.
pub trait RbacEngine: Send + Sync {
    /// A read-only copy of this engine that reads `storage`, a storage
    /// snapshot, or `None` if this engine cannot make one (#643). A backup
    /// export reads through it while writes continue on the live engine.
    ///
    /// The default returns `None`: correct for test doubles.
    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
    ) -> Option<std::sync::Arc<dyn RbacEngine>> {
        None
    }
    // ------- Permission resolution -------

    /// Resolves the effective permission set for a user at token-issue time.
    ///
    /// Honors realm and optional organization scope. If `requested_scope` is
    /// `Some`, intersects the resolved set with the scope's declared
    /// permission mapping. See openspec/specs/rbac-model/spec.md.
    fn resolve_permissions(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        requested_scope: Option<&str>,
    ) -> Result<ResolvedPermissions, RbacError>;

    /// Resolves the effective permission set using the full scope-resolution
    /// pipeline described in `openspec/specs/custom-permissions/spec.md` §"Resolution rule".
    ///
    /// Performs separator-based scope dispatch, full-satisfiability checking,
    /// and trust-level-aware partial-grant or fail-closed semantics:
    ///
    /// - `ThirdParty` clients: fail-closed — any non-OIDC scope that is either
    ///   undeclared or unsatisfiable causes `RbacError::InvalidScope`.
    /// - `FirstParty` clients: silent partial grant — only satisfiable scopes
    ///   are returned in `granted_scopes`; the rest are silently dropped.
    /// - Empty `requested_scopes` + `FirstParty`: full effective permissions,
    ///   `granted_scopes` is empty.
    /// - Empty `requested_scopes` + `ThirdParty`: returns `RbacError::InvalidScope`.
    ///
    /// The returned `ResolvedPermissions::granted_scopes` is the space-delimited
    /// RFC 6749 `scope` value to embed in the token.
    ///
    /// When `resource` is `Some(uri)`, scope resolution is audience-scoped per
    /// RFC 8707: permission scopes are resolved against the resource's scope
    /// bundles, bundle scopes are looked up in the resource's scope registry.
    fn resolve_with_scopes(
        &self,
        realm_id: &RealmId,
        request: &ScopeRequest<'_>,
    ) -> Result<ResolvedPermissions, RbacError>;

    /// The permissions `scopes` stand for in the registry the audience
    /// selects (`resource`, else the realm's): a bundle's definition, a raw
    /// permission itself. OIDC and unknown names contribute nothing. Sorted
    /// and de-duplicated. Independent of any user: the consent disclosure is
    /// built from it (`scope-consent-integrity` design §5).
    fn scope_definitions(
        &self,
        realm_id: &RealmId,
        scopes: &[String],
        resource: Option<&crate::core::Uri>,
    ) -> Result<Vec<String>, RbacError>;

    // ------- Replicated-write invalidation (cluster mode) -------

    /// Notifies the engine that `key` was written or deleted for `realm_id` by
    /// the replication layer rather than by this node's own mutation path.
    ///
    /// Implementations MUST drop any cached decision the row could change.
    /// Without this a follower keeps serving a pre-revocation permission set:
    /// the decision cache is invalidated by a per-realm generation counter
    /// that only the node serving the mutation bumps, while the revocation
    /// itself reaches other nodes as a plain replicated storage write. The
    /// `/ui/admin` authorization gate resolves through that cache on an
    /// ordinary GET, which a follower is free to serve, so the stale hit is a
    /// privilege-escalation window bounded only by cache eviction.
    ///
    /// Called on the Raft state-machine apply path: it MUST be fast,
    /// non-blocking and infallible. Keys that are not this engine's concern
    /// MUST be ignored cheaply.
    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]);

    /// Notifies the engine that the entire key space was replaced beneath it
    /// (a Raft snapshot install). Implementations MUST drop every cached
    /// decision, for every realm.
    fn on_replicated_snapshot(&self);

    /// Grants a direct permission to a user outside any role.
    ///
    /// A permission in the reserved `hearth.*` namespace is refused with
    /// [`RbacError::ReservedNamespace`]: reserved authority comes only from
    /// Hearth itself and the roles seeded at realm bootstrap.
    fn grant_user_permission(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError>;

    /// Stores a direct permission grant WITHOUT the reserved-namespace check.
    ///
    /// Not an operator path: no admin surface calls it, and a test pins that
    /// (`tests/admin_rest_parity.rs`). It exists so tests can reproduce a
    /// reserved grant stored before direct reserved grants were refused — the
    /// admin ceiling must still count such a grant.
    #[doc(hidden)]
    fn seed_user_permission_unchecked(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError>;

    /// Revokes a direct permission from a user.
    fn revoke_user_permission(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        permission: &Permission,
        scope: &Scope,
    ) -> Result<(), RbacError>;

    /// Lists direct permission grants for a user.
    fn list_user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError>;

    /// Adds an extra org-scoped role by name to a user's membership in the given organization.
    ///
    /// The role must exist in the realm. Emits `OrgMemberAdditionalRoleAdded` audit event.
    fn add_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
        granted_by: Option<&UserId>,
    ) -> Result<(), RbacError>;

    /// Removes an extra org-scoped role from a user's membership.
    fn remove_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
    ) -> Result<(), RbacError>;

    /// Lists extra org-scoped role names for a user in the given organization.
    fn list_additional_roles(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacError>;

    /// Lists the users who hold any of the roles named in `role_names` as an
    /// extra org-scoped role, in any organization of the realm, without
    /// duplicates.
    ///
    /// Returns at most `limit` users: a caller that must see every holder
    /// passes one more than its bound and treats a full result as "over the
    /// bound". Extra roles are stored by name, so renaming or deleting the
    /// role strips it from these users; the admin privilege ceiling reads
    /// this list (GA sweep 4).
    fn list_additional_role_holders(
        &self,
        realm_id: &RealmId,
        role_names: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError>;

    /// Lists the users holding a direct grant of any of `permissions`, at
    /// any scope (realm or organization), without duplicates; at most
    /// `limit` of them, as [`Self::list_additional_role_holders`]. One scan
    /// of the realm's grant keys. The admin privilege ceiling uses it to find
    /// every user who could hold an admin-grade permission.
    fn list_permission_grantees(
        &self,
        realm_id: &RealmId,
        permissions: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError>;

    /// Deletes every extra org-scoped role row for one user in one
    /// organization, returning how many rows were removed.
    ///
    /// Called by the identity layer from `remove_member`. Without it an
    /// offboarded member's extra roles survive removal and are silently
    /// restored the moment the same `UserId` is re-added, because
    /// `resolve_permissions` expands the rows without consulting membership
    /// (subsystem audit 2026-09-21, finding O-1). Idempotent.
    fn purge_org_roles_for_user(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<usize, RbacError>;

    /// Deletes every extra org-scoped role row in an organization, for every
    /// user, returning how many rows were removed.
    ///
    /// Called by the identity layer from `delete_organization`. Sweeps the
    /// whole org rather than iterating the membership index, so rows left
    /// behind for users who are no longer members are removed too.
    /// Idempotent.
    fn purge_org_roles_for_org(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<usize, RbacError>;

    // ------- Roles -------

    /// Creates a new role in the given realm.
    fn create_role(&self, realm_id: &RealmId, req: &CreateRoleRequest) -> Result<Role, RbacError>;

    /// Fetches a role by ID.
    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError>;

    /// Fetches a role by its (realm-unique) name.
    fn get_role_by_name(&self, realm_id: &RealmId, name: &str) -> Result<Option<Role>, RbacError>;

    /// Updates an existing role.
    fn update_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
    ) -> Result<Role, RbacError>;

    /// Deletes a role and its indexes.
    ///
    /// A role is *referenced* while it has role assignments (user or group,
    /// realm- or org-scoped), is a parent of another role, or is held as an
    /// extra org-scoped role (stored by name). Without `cascade` a referenced
    /// role is refused with [`RbacError::RoleInUse`]; with `cascade` every
    /// reference is removed in the same atomic batch as the role, so no
    /// assignment, parent link or extra-role row is left dangling
    /// (openspec/specs/rbac-admin-api/spec.md).
    fn delete_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
    ) -> Result<(), RbacError>;

    /// Lists roles in a realm with paging.
    fn list_roles(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Role>, RbacError>;

    // ------- Groups -------

    /// Creates a new group in the given realm.
    fn create_group(
        &self,
        realm_id: &RealmId,
        req: &CreateGroupRequest,
    ) -> Result<Group, RbacError>;

    /// Fetches a group by ID.
    fn get_group(&self, realm_id: &RealmId, group_id: &GroupId)
        -> Result<Option<Group>, RbacError>;

    /// Updates an existing group.
    fn update_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        req: &UpdateGroupRequest,
    ) -> Result<Group, RbacError>;

    /// Deletes a group and its memberships.
    fn delete_group(&self, realm_id: &RealmId, group_id: &GroupId) -> Result<(), RbacError>;

    /// Lists groups in a realm with offset-based pagination.
    fn list_groups(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Group>, RbacError>;

    /// Adds a user or child group as a member of the target group.
    fn add_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<GroupMembership, RbacError>;

    /// Removes a member from the target group.
    fn remove_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError>;

    /// Lists a group's direct members (users and nested groups) with paging.
    fn list_group_members(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<GroupMember>, RbacError>;

    // ------- Assignments -------

    /// Resolves the transitive (direct + inherited) permission set of a role.
    ///
    /// Expands `parent_roles` transitively using the same DFS as token-issuance
    /// permission resolution. Protocol handlers use this to enforce the
    /// privilege-ceiling rule: an assigning principal may not grant a role whose
    /// effective permissions exceed their own.
    fn resolve_role_permissions(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
    ) -> Result<Vec<Permission>, RbacError>;

    /// The transitive permission set that membership in `group_id` confers.
    ///
    /// Adding a principal to a group grants it every role the group carries,
    /// and every role carried by a group that `group_id` is itself a member of
    /// (transitively). This resolves that full set, with role inheritance
    /// expanded, so a protocol handler can apply the privilege-ceiling rule to
    /// a group-member add: the adding principal may not place a member into a
    /// group that confers a permission the principal does not already hold.
    ///
    /// Scope is not considered, which matches [`Self::resolve_role_permissions`]
    /// and the role-assignment ceiling: an org-scoped role still names the
    /// permission the ceiling must compare.
    fn group_conferred_permissions(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<Permission>, RbacError>;

    /// Assigns a role to a user or group, optionally scoped to an organization.
    fn assign_role(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
    ) -> Result<RoleAssignment, RbacError>;

    /// Removes a role assignment by ID.
    fn unassign_role(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<(), RbacError>;

    /// Loads a role assignment by ID; `None` when it does not exist in
    /// `realm_id`. Protocol handlers use it to find whom an unassignment
    /// would demote before they perform it (the admin privilege ceiling).
    fn get_assignment(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<Option<RoleAssignment>, RbacError>;

    /// The organizations named by an org-scoped source of the user's
    /// permissions: its org-scoped role assignments (direct and through its
    /// groups, transitively) and its org-scoped direct grants.
    ///
    /// Permission resolution honours these for any requested organization
    /// without consulting organization membership, so the admin privilege
    /// ceiling resolves each of them in addition to the user's memberships.
    fn list_user_org_contexts(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<OrganizationId>, RbacError>;

    /// Lists all role assignments directly bound to a user.
    fn list_user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError>;

    /// Lists all role assignments directly bound to a group.
    fn list_group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError>;

    /// Lists subjects (users and groups) assigned a specific role, with paging.
    fn list_role_members(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<RoleSubject>, RbacError>;

    /// Removes all role assignments where this user is the subject, removes
    /// the user from all groups within the realm, and deletes every extra
    /// org-scoped role row the user holds in any organization of the realm.
    ///
    /// Called by the identity layer during `delete_user` to keep RBAC state
    /// consistent. Idempotent: calling on a user with no assignments is a no-op.
    fn purge_user_from_realm(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), RbacError>;

    // ------- Bootstrap -------

    /// Installs the default role, permission, and scope seed for a new realm.
    ///
    /// Idempotent: re-running on a realm that already has seed state is a
    /// no-op. See openspec/specs/rbac-admin-api/spec.md.
    fn seed_realm(&self, realm_id: &RealmId) -> Result<(), RbacError>;

    // ------- Declarative reconciliation (YAML-driven) -------

    /// Persists each declared permission name into per-realm storage if it
    /// is not already registered. Idempotent. Description and category
    /// metadata is *not* stored here — those continue to be read from the
    /// YAML config at request time.
    fn reconcile_permissions(
        &self,
        realm_id: &RealmId,
        permission_names: &[String],
    ) -> Result<(), RbacError>;

    /// Persists each declared role into per-realm storage by name, resolving
    /// `parent_names` against existing roles (including seed roles). Roles
    /// that already exist are updated in place if their permissions, parents,
    /// scope, or description disagree with the spec. Idempotent.
    ///
    /// Caller MUST call `reconcile_permissions` first so role-permission
    /// references resolve.
    fn reconcile_roles(&self, realm_id: &RealmId, specs: &[RoleSpec]) -> Result<(), RbacError>;

    /// Persists each declared scope bundle into per-realm storage by name.
    /// Existing seed scopes not present in `specs` are left intact. Bundles
    /// that already exist are overwritten with the spec's permission list.
    /// Idempotent.
    fn reconcile_scopes(&self, realm_id: &RealmId, specs: &[ScopeSpec]) -> Result<(), RbacError>;

    /// Makes the realm's resource scope bundles equal the declared protected
    /// resources' bundles, keyed by the canonical resource URI's hash: declared
    /// bundles are written (overwriting), and every stored bundle not declared —
    /// a dropped bundle, a dropped resource, or all of them when `resources` is
    /// empty — is deleted. Idempotent.
    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        resources: &[ProtectedResource],
    ) -> Result<(), RbacError>;

    /// Persists each declared group into per-realm storage by slug. Groups
    /// that already exist are updated if drifted. Idempotent.
    fn reconcile_groups(&self, realm_id: &RealmId, groups: &[Group]) -> Result<(), RbacError>;

    /// Archives any YAML-managed permissions in this realm whose names are
    /// absent from `yaml_names`. Seed permissions (`hearth.*` namespace) are
    /// never archived. Idempotent: already-archived permissions are skipped.
    ///
    /// Call AFTER `reconcile_permissions` so newly-added permissions are
    /// already present before the sweep runs.
    fn archive_removed_permissions(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError>;

    /// Archives any YAML-managed roles in this realm whose names are absent
    /// from `yaml_names`. Only roles with `yaml_managed = true` are eligible;
    /// admin-UI-created roles are left untouched. Idempotent.
    ///
    /// Call AFTER `reconcile_roles` so newly-added roles are already present
    /// before the sweep runs.
    fn archive_removed_roles(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError>;

    // ------- Backup export helpers -------

    /// Returns all registered permissions in a realm for backup export.
    fn export_all_permissions(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<PermissionRecord>, RbacError>;

    /// Returns all scope definitions in a realm for backup export.
    fn export_all_scopes(&self, realm_id: &RealmId) -> Result<Vec<ScopeExport>, RbacError>;

    /// Passes every role-assignment record in a realm to `visit`, one at a
    /// time, for backup export (#866).
    fn visit_all_assignments(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RoleAssignment>,
    ) -> Result<(), RbacError>;

    /// Returns all role-assignment records in a realm.
    ///
    /// Collects [`visit_all_assignments`](Self::visit_all_assignments), so the
    /// result grows with the realm. A backup uses the visitor.
    fn export_all_assignments(&self, realm_id: &RealmId) -> Result<Vec<RoleAssignment>, RbacError> {
        let mut out = Vec::new();
        self.visit_all_assignments(realm_id, &mut |assignment| {
            out.push(assignment);
            std::ops::ControlFlow::Continue(())
        })?;
        Ok(out)
    }

    /// Every stored reference in the realm to a registry entry that resolution
    /// skips: a role or permission `hearth.yaml` removed (archived), a deleted
    /// role, or an additional organization role name that names no role. Read
    /// at startup for the orphan summary; not on any request path.
    fn orphaned_references(&self, realm_id: &RealmId) -> Result<Vec<OrphanRef>, RbacError>;

    /// Passes every group-membership edge in a realm to `visit`, one at a
    /// time, for backup export (#866).
    ///
    /// Groups and the role assignments bound to them already round-trip; the
    /// edges between a group and its members did not, so a restored realm
    /// presented a correct-looking RBAC graph that resolved to nothing
    /// (OpenSpec 26.40).
    fn export_all_group_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, GroupMembershipEdge>,
    ) -> Result<(), RbacError>;

    // ------- Backup import helpers -------
    //
    // These restore records **verbatim**, preserving the record's own ID and
    // every field (including timestamps and lifecycle status) so referential
    // integrity survives a backup round-trip (assignments reference role and
    // subject IDs; scopes reference permissions). They are the inverse of the
    // `export_all_*` / `list_*` helpers above and MUST write every secondary
    // index the corresponding `create_*` path writes. See HEA-2160.
    //
    // `overwrite` controls conflict handling when a record with the same ID
    // already exists: `false` leaves it untouched (returns
    // [`ImportOutcome::Skipped`]); `true` replaces it (returns
    // [`ImportOutcome::Overwritten`]). A record that does not yet exist is
    // always written (returns [`ImportOutcome::Created`]).

    /// Restores a role verbatim, preserving its ID, name index, and all fields.
    fn import_role(
        &self,
        realm_id: &RealmId,
        role: &Role,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    /// Restores a registered permission record verbatim.
    fn import_permission(
        &self,
        realm_id: &RealmId,
        record: &PermissionRecord,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    /// Restores a group verbatim, preserving its ID and slug index.
    fn import_group(
        &self,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    /// Restores a role assignment verbatim, preserving its ID and every
    /// secondary index (subject and role).
    fn import_assignment(
        &self,
        realm_id: &RealmId,
        assignment: &RoleAssignment,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    /// Restores a scope definition verbatim.
    fn import_scope(
        &self,
        realm_id: &RealmId,
        scope: &ScopeExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    /// Restores a group-membership edge, writing **both** index entries.
    ///
    /// The reverse (`member → group`) entry is the one permission resolution
    /// scans; an implementation that wrote only the forward entry would
    /// restore memberships that are visible in a member listing and invisible
    /// to authorization.
    fn import_group_membership(
        &self,
        realm_id: &RealmId,
        edge: &GroupMembershipEdge,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    /// Restores many records of one backup member, and returns one result per
    /// record, in order (#896).
    ///
    /// Each record is validated and written exactly as the one-record import
    /// of its member does it ([`import_group`](Self::import_group),
    /// [`import_assignment`](Self::import_assignment),
    /// [`import_group_membership`](Self::import_group_membership)), each as
    /// one atomic write, but many records share each durable write: one by
    /// one, a restore wrote 175–300 records/s on a cloud disk. A record's
    /// result is `Ok` only once its write is durable.
    fn import_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>>;
}
