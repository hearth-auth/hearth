//! Storage-backed implementation of [`RbacEngine`].
//!
//! Thread-safe via the underlying [`StorageEngine`]. All write paths that
//! touch two or more keys use [`StorageEngine::put_batch`] so that index
//! entries can never lag behind their primary records on crash recovery.
//!
//! Cycle detection for role parents and group membership runs at write
//! time (write-time rejection is cheaper than paying for it on every
//! token issuance; `resolve.rs` still tolerates a late-appearing cycle
//! in case storage was corrupted out-of-band).

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, OnceLock, Weak};

use crate::core::{Clock, ImportOutcome, OrganizationId, RealmId, Uri, UserId};
use crate::storage::write_pipeline::WritePipeline;
use crate::storage::{StorageEngine, StorageError};

use super::error::RbacError;
use super::keys;
use super::registry::{classify_scope_string, ScopeKind};
use super::resolution_cache::ShardedResolutionCache;
use super::resolve::{self, Resolver, ScopeLookup};
use super::seed::{self, StoredScope};
use super::types::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest, CycleKind, Group,
    GroupId, GroupMember, GroupMembership, GroupMembershipEdge, OrphanKind, OrphanRef, Page,
    Permission, PermissionRecord, PermissionStatus, ProtectedResource, RbacImportRecords,
    ResolvedPermissions, Role, RoleAssignment, RoleId, RoleSpec, RoleStatus, RoleSubject, Scope,
    ScopeExport, ScopeRequest, ScopeSpec, Subject, TraversalKind, UpdateGroupRequest,
    UpdateRoleRequest, UserPermissionGrant,
};
use super::{RbacEngine, SvBumper};

/// The pipeline a restore writes RBAC records through (#896).
type RbacPipeline<'s> = WritePipeline<'s, ImportOutcome, RbacError>;

/// The rows of one restored record and its outcome once they are durable.
type StagedRows = (Vec<(Vec<u8>, Vec<u8>)>, ImportOutcome);

/// Embedded RBAC engine backed by [`StorageEngine`].
pub struct EmbeddedRbacEngine {
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
    /// Injected at startup via [`Self::init_sv_bumper`]. Absent until the
    /// identity engine is fully constructed (avoids construction-order coupling).
    /// Weak: the bumper (the identity engine) holds this engine, and a strong
    /// reference back made a cycle that kept both engines alive forever.
    sv_bumper: OnceLock<Weak<dyn SvBumper>>,
    /// Serializes concurrent role-assignment writes to prevent duplicate assignments
    /// (A-28: same user+role+scope pair from two concurrent requests).
    assign_write_lock: std::sync::Mutex<()>,
    /// Memoizes full permission resolutions to collapse the per-issuance N+1
    /// storage fan-out (HEA-1770). Invalidated per-realm on every mutation.
    ///
    /// Sharded (HEA-1906): a read is two `SwapCell` loads rather than one
    /// global mutex, fixing the −0.549 `permission_check` scaling the single
    /// `Mutex<ResolutionCache>` caused under saturation (HEA-1875 C7).
    resolution_cache: ShardedResolutionCache,
}

impl EmbeddedRbacEngine {
    /// Creates a new embedded RBAC engine.
    pub fn new(storage: Arc<dyn StorageEngine>, clock: Arc<dyn Clock>) -> Self {
        Self {
            storage,
            clock,
            sv_bumper: OnceLock::new(),
            assign_write_lock: std::sync::Mutex::new(()),
            resolution_cache: ShardedResolutionCache::new(),
        }
    }

    // -------------------- resolution decision cache (HEA-1770) --------------------

    /// Bumps the realm's RBAC graph version, invalidating every cached
    /// resolution for that realm.
    ///
    /// INVARIANT: callers MUST invoke this strictly *after* the storage write
    /// that mutated the RBAC graph is durable. Because readers capture the
    /// pre-read version and only cache when it is unchanged, bumping after the
    /// write guarantees a concurrent reader either (a) observes the new version
    /// and refuses to cache its pre-mutation snapshot, or (b) already cached a
    /// snapshot under the old version which this bump renders unreachable.
    fn invalidate_realm(&self, realm_id: &RealmId) {
        self.resolution_cache.bump(realm_id);
    }

    // GUARDRAIL: these three helpers are the ONLY place `self.storage.put`,
    // `put_batch`, or `delete` may be called in this file. Every RBAC-graph
    // mutation MUST route through them so `invalidate_realm` bumps the graph
    // version and no stale (pre-mutation) resolution is served — a stale hit is
    // privilege escalation (see HEA-1770 § febfe092, HEA-1777). The
    // `// rbac-storage-write-ok` markers exempt these lines from the CI guard in
    // scripts/check-rbac-storage-writes.sh (HEA-1781); any NEW raw call fails CI.

    /// [`StorageEngine::put`] followed by cache invalidation for the realm.
    fn write_put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.storage.put(realm_id, key, value)?; // rbac-storage-write-ok
        self.invalidate_realm(realm_id);
        Ok(())
    }

    /// [`StorageEngine::put_batch`] followed by cache invalidation for the realm.
    fn write_put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.storage.put_batch(realm_id, entries)?; // rbac-storage-write-ok
        self.invalidate_realm(realm_id);
        Ok(())
    }

    /// [`StorageEngine::write_batch`] (atomic puts + deletes) followed by
    /// cache invalidation for the realm.
    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.storage.write_batch(realm_id, puts, deletes)?; // rbac-storage-write-ok
        self.invalidate_realm(realm_id);
        Ok(())
    }

    /// [`StorageEngine::delete`] followed by cache invalidation for the realm.
    fn write_delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.storage.delete(realm_id, key)?; // rbac-storage-write-ok
        self.invalidate_realm(realm_id);
        Ok(())
    }

    /// [`WritePipeline::push_rows`] followed by cache invalidation for the
    /// realm (#896). The rows are in the memtable once enqueued, as a
    /// [`Self::write_put_batch`]'s are before its fsync.
    fn write_pipelined(
        &self,
        pipeline: &mut RbacPipeline<'_>,
        realm_id: &RealmId,
        rows: &[(Vec<u8>, Vec<u8>)],
        outcome: ImportOutcome,
    ) {
        pipeline.push_rows(rows, outcome); // rbac-storage-write-ok
        self.invalidate_realm(realm_id);
    }

    /// Stages each of `records` with `stage` and writes them through one
    /// [`WritePipeline`], so that many records share each fsync (#896).
    /// `stage` returns the rows of a record and its outcome, or `None` for a
    /// record that is skipped. Returns one result per record, in order.
    fn import_staged<T>(
        &self,
        realm_id: &RealmId,
        records: &[T],
        stage: impl Fn(&T) -> Result<Option<StagedRows>, RbacError>,
    ) -> Vec<Result<ImportOutcome, RbacError>> {
        let mut pipeline = WritePipeline::new(&*self.storage, realm_id, RbacError::from);
        for record in records {
            match stage(record) {
                Ok(None) => pipeline.push_result(Ok(ImportOutcome::Skipped)),
                Ok(Some((rows, outcome))) => {
                    self.write_pipelined(&mut pipeline, realm_id, &rows, outcome);
                }
                Err(e) => pipeline.push_result(Err(e)),
            }
            if pipeline.is_full() {
                pipeline.settle();
            }
        }
        pipeline.finish()
    }

    /// The error of a one-record import that returned no result.
    fn no_result() -> RbacError {
        RbacError::Storage(Box::new(std::io::Error::other(
            "a one-record import returned no result",
        )))
    }

    /// The outcome of writing a record that exists already (`exists`) or not.
    fn outcome(exists: bool) -> ImportOutcome {
        if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        }
    }

    /// A group with its slug index.
    fn stage_group(
        storage: &dyn StorageEngine,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let group_key = keys::encode_group(&group.id);
        let exists = storage.get(realm_id, &group_key)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        let slug_key = keys::encode_group_slug(realm_id, &group.slug);
        Ok(Some((
            vec![
                (group_key, Self::ser(group)?),
                (slug_key, Self::ser(&group.id)?),
            ],
            Self::outcome(exists),
        )))
    }

    /// A role assignment with every secondary index (subject and role).
    fn stage_assignment(
        storage: &dyn StorageEngine,
        realm_id: &RealmId,
        assignment: &RoleAssignment,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let pri = keys::encode_assignment(&assignment.id);
        let exists = storage.get(realm_id, &pri)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        let subject_idx = match &assignment.subject {
            Subject::User(u) => keys::encode_assign_user(u, &assignment.id),
            Subject::Group(g) => keys::encode_assign_group(g, &assignment.id),
        };
        let role_idx = keys::encode_assign_role(&assignment.role_id, &assignment.id);
        Ok(Some((
            vec![
                (pri, Self::ser(assignment)?),
                (subject_idx, Self::ser(&assignment.id)?),
                (role_idx, Self::ser(&assignment.id)?),
            ],
            Self::outcome(exists),
        )))
    }

    /// Both entries of a group-membership edge, exactly as
    /// `add_group_member` writes them: the reverse index is what permission
    /// resolution scans. No session-version bump: import writes verbatim into
    /// a target that has no sessions of its own, matching the other
    /// `import_*` helpers.
    fn stage_group_membership(
        storage: &dyn StorageEngine,
        realm_id: &RealmId,
        edge: &GroupMembershipEdge,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let forward = keys::encode_gm_forward(&edge.group_id, &edge.member);
        let exists = storage.get(realm_id, &forward)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        let reverse = keys::encode_gm_reverse(&edge.member, &edge.group_id);
        Ok(Some((
            vec![
                (forward, Self::ser(&edge.member)?),
                (reverse, Self::ser(&edge.group_id)?),
            ],
            Self::outcome(exists),
        )))
    }

    /// Deletes every `rba:org_role:` row under `prefix`, optionally keeping
    /// only those whose key names `only_user`, and returns the row count.
    ///
    /// The key layout is `rba:org_role:{realm}:{org}:{user}:{role}`, so a scan
    /// over one org (or one org + user) is a plain prefix, while a realm-wide
    /// purge for a single user has to filter the user segment out of each key.
    /// Shared by the three cascade entry points
    /// (subsystem audit 2026-09-21, finding O-1).
    fn purge_org_role_rows(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        only_user: Option<&UserId>,
    ) -> Result<usize, RbacError> {
        let end = keys::prefix_end(prefix);
        let entries = self.storage.scan(realm_id, prefix, &end)?;
        let mut removed = 0usize;
        for entry in &entries {
            if let Some(user_id) = only_user {
                if !Self::org_role_key_names_user(&entry.key, user_id) {
                    continue;
                }
            }
            self.write_delete(realm_id, &entry.key)?;
            removed += 1;
        }
        Ok(removed)
    }

    /// True when `key` is an `rba:org_role:{realm}:{org}:{user}:{role}` row
    /// whose `{user}` segment is `user_id`. Anything that does not parse is
    /// reported as "not this user" so a malformed row is never deleted by a
    /// user-scoped purge.
    fn org_role_key_names_user(key: &[u8], user_id: &UserId) -> bool {
        let Ok(text) = std::str::from_utf8(key) else {
            return false;
        };
        let Some(rest) = text.strip_prefix(keys::ORG_ROLE_PREFIX) else {
            return false;
        };
        // `{realm}:{org}:{user}:{role}` — role names may themselves contain
        // `:`, so bound the split at four parts and read the third.
        let mut parts = rest.splitn(4, ':');
        let (_realm, _org, user) = (parts.next(), parts.next(), parts.next());
        user.is_some_and(|u| u == user_id.as_uuid().to_string())
    }

    /// Every reference to `role`: its assignments (by-role index key, the
    /// assignment if it still loads, and its id), the roles naming it as a
    /// parent, and the extra org-role row keys naming it (stored by name).
    fn role_references(
        &self,
        realm_id: &RealmId,
        role: &Role,
    ) -> Result<RoleReferences, RbacError> {
        let asgn_prefix = keys::assign_role_scan_prefix(&role.id);
        let asgn_end = keys::prefix_end(&asgn_prefix);
        let mut assignments = Vec::new();
        for e in self.storage.scan(realm_id, &asgn_prefix, &asgn_end)? {
            let aid: AssignmentId = Self::de(&e.value)?;
            assignments.push((e.key, self.load_assignment(realm_id, &aid)?, aid));
        }
        let name_prefix = keys::role_name_scan_prefix(realm_id);
        let name_end = keys::prefix_end(&name_prefix);
        let mut children = Vec::new();
        for e in self.storage.scan(realm_id, &name_prefix, &name_end)? {
            let id: RoleId = Self::de(&e.value)?;
            if let Some(r) = self.load_role(realm_id, &id)? {
                if r.parent_roles.contains(&role.id) {
                    children.push(r);
                }
            }
        }
        let org_prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let org_end = keys::prefix_end(&org_prefix);
        let org_rows = self
            .storage
            .scan_keys(realm_id, &org_prefix, &org_end)?
            .into_iter()
            .filter(|k| Self::org_role_key_holder(k, &role.name).is_some())
            .collect();
        Ok(RoleReferences {
            assignments,
            children,
            org_rows,
        })
    }

    /// The `{user}` of an `rba:org_role:{realm}:{org}:{user}:{role}` row when
    /// its `{role}` is `role_name`; `None` for another role or a row that
    /// does not parse.
    fn org_role_key_holder(key: &[u8], role_name: &str) -> Option<UserId> {
        let text = std::str::from_utf8(key).ok()?;
        let rest = text.strip_prefix(keys::ORG_ROLE_PREFIX)?;
        let mut parts = rest.splitn(4, ':');
        let (_realm, _org, user, role) = (parts.next(), parts.next(), parts.next()?, parts.next()?);
        if role != role_name {
            return None;
        }
        uuid::Uuid::parse_str(user).ok().map(UserId::new)
    }

    /// Injects the [`SvBumper`] implementation. Called once at startup after
    /// the identity engine is fully constructed. Subsequent calls are silently
    /// ignored (OnceLock semantics). The engine keeps only a weak reference:
    /// the caller keeps `bumper` alive.
    pub fn init_sv_bumper(&self, bumper: Arc<dyn SvBumper>) {
        let _ = self.sv_bumper.set(Arc::downgrade(&bumper));
    }

    /// Best-effort sv bump for a single user. Logs on failure.
    fn bump_sv_for_user(&self, realm_id: &RealmId, user_id: &UserId) {
        if let Some(b) = self.sv_bumper.get().and_then(Weak::upgrade) {
            b.bump_user_sessions(realm_id, user_id);
        }
    }

    /// Best-effort sv bump for all users that are direct members of `group_id`.
    ///
    /// Scans the forward membership index and bumps each user member found.
    /// Non-recursive: group-within-group nesting is not followed; tokens for
    /// transitively-affected users will become stale at natural expiry.
    fn bump_sv_for_group_members(&self, realm_id: &RealmId, group_id: &GroupId) {
        let prefix = keys::gm_forward_scan_prefix(group_id);
        let end = keys::prefix_end(&prefix);
        let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) else {
            return;
        };
        for entry in &entries {
            if let Ok(GroupMember::User(uid)) = Self::de::<GroupMember>(&entry.value) {
                self.bump_sv_for_user(realm_id, &uid);
            }
        }
    }

    // -------------------- helpers (serde wrapping) --------------------

    fn ser<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, RbacError> {
        serde_json::to_vec(v).map_err(|e| RbacError::Serialization {
            reason: e.to_string(),
        })
    }

    fn de<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, RbacError> {
        serde_json::from_slice(bytes).map_err(|e| RbacError::Serialization {
            reason: e.to_string(),
        })
    }

    // -------------------- role helpers --------------------

    fn load_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        let k = keys::encode_role(role_id);
        match self.storage.get(realm_id, &k)? {
            Some(bytes) => {
                let role: Role = Self::de(&bytes)?;
                if &role.realm_id != realm_id {
                    // Belongs to another realm — treat as not found here.
                    return Ok(None);
                }
                Ok(Some(role))
            }
            None => Ok(None),
        }
    }

    fn load_role_id_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<RoleId>, RbacError> {
        let k = keys::encode_role_name(realm_id, name);
        match self.storage.get(realm_id, &k)? {
            Some(bytes) => Ok(Some(Self::de::<RoleId>(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Refuses a runtime change to a role `hearth.yaml` declares. An archived
    /// role is no longer declared (reconciliation archived it when the YAML
    /// dropped it), so it may be edited or deleted. Reconciliation writes
    /// roles directly and never comes through here.
    fn refuse_yaml_managed_role(role: &Role) -> Result<(), RbacError> {
        if role.yaml_managed && role.status != RoleStatus::Archived {
            return Err(RbacError::YamlManaged { kind: "role" });
        }
        Ok(())
    }

    fn validate_role_name(name: &str) -> Result<(), RbacError> {
        if name.is_empty() {
            return Err(RbacError::InvalidRoleName {
                reason: "role name must not be empty".to_string(),
            });
        }
        if name.len() > 128 {
            return Err(RbacError::InvalidRoleName {
                reason: "role name exceeds 128 chars".to_string(),
            });
        }
        for c in name.chars() {
            if !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
                return Err(RbacError::InvalidRoleName {
                    reason: format!("role name contains invalid char '{c}'"),
                });
            }
        }
        Ok(())
    }

    fn validate_group_slug(slug: &str) -> Result<(), RbacError> {
        if slug.is_empty() {
            return Err(RbacError::InvalidGroupSlug {
                reason: "slug must not be empty".to_string(),
            });
        }
        if slug.len() > 128 {
            return Err(RbacError::InvalidGroupSlug {
                reason: "slug exceeds 128 chars".to_string(),
            });
        }
        for c in slug.chars() {
            if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
                return Err(RbacError::InvalidGroupSlug {
                    reason: format!("slug contains invalid char '{c}' (a-z, 0-9, -, _)"),
                });
            }
        }
        Ok(())
    }

    /// Maps a stored scope row to its lookup result.
    fn scope_lookup(stored: &StoredScope) -> ScopeLookup {
        match &stored.permissions {
            None => ScopeLookup::NoNarrowing,
            Some(list) => ScopeLookup::Bundle(list.clone()),
        }
    }

    fn validate_permissions_for_operator(perms: &[Permission]) -> Result<(), RbacError> {
        for p in perms {
            if p.is_reserved() {
                return Err(RbacError::ReservedNamespace {
                    permission: p.as_str().to_string(),
                });
            }
        }
        Ok(())
    }

    /// Walk role parents (DFS) to ensure no cycle involves `start` via
    /// `parents`. Also ensures depth bound.
    fn check_role_parents_no_cycle(
        &self,
        realm_id: &RealmId,
        start: &RoleId,
        parents: &[RoleId],
    ) -> Result<(), RbacError> {
        let mut visited: HashSet<RoleId> = HashSet::new();
        for p in parents {
            if p == start {
                return Err(RbacError::CycleDetected {
                    kind: CycleKind::RoleComposition,
                    entity: start.to_string(),
                });
            }
            self.walk_role_parents(realm_id, start, p, &mut visited, 1)?;
        }
        Ok(())
    }

    fn walk_role_parents(
        &self,
        realm_id: &RealmId,
        start: &RoleId,
        current: &RoleId,
        visited: &mut HashSet<RoleId>,
        depth: usize,
    ) -> Result<(), RbacError> {
        if depth > resolve::MAX_ROLE_DEPTH {
            return Err(RbacError::DepthExceeded {
                kind: TraversalKind::RoleComposition,
                limit: resolve::MAX_ROLE_DEPTH,
            });
        }
        if !visited.insert(current.clone()) {
            return Ok(());
        }
        let Some(role) = self.load_role(realm_id, current)? else {
            return Ok(());
        };
        for parent in &role.parent_roles {
            if parent == start {
                return Err(RbacError::CycleDetected {
                    kind: CycleKind::RoleComposition,
                    entity: start.to_string(),
                });
            }
            self.walk_role_parents(realm_id, start, parent, visited, depth + 1)?;
        }
        Ok(())
    }

    // -------------------- group helpers --------------------

    fn load_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<Group>, RbacError> {
        let k = keys::encode_group(group_id);
        match self.storage.get(realm_id, &k)? {
            Some(bytes) => {
                let g: Group = Self::de(&bytes)?;
                if &g.realm_id != realm_id {
                    return Ok(None);
                }
                Ok(Some(g))
            }
            None => Ok(None),
        }
    }

    fn load_group_id_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<GroupId>, RbacError> {
        let k = keys::encode_group_slug(realm_id, slug);
        match self.storage.get(realm_id, &k)? {
            Some(bytes) => Ok(Some(Self::de::<GroupId>(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Check that adding `member` to `group` would not create a cycle.
    ///
    /// Only relevant when `member` is itself a group: walk from `member`
    /// through forward edges (group → members) and confirm the target
    /// `group` is not reachable.
    fn check_group_no_cycle(
        &self,
        realm_id: &RealmId,
        target_group: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError> {
        let GroupMember::Group(member_group) = member else {
            return Ok(());
        };
        if member_group == target_group {
            return Err(RbacError::CycleDetected {
                kind: CycleKind::GroupMembership,
                entity: target_group.to_string(),
            });
        }

        // BFS forward edges from member_group; if we can reach target_group,
        // adding member→target would create a cycle (target would contain a
        // group that transitively contains target).
        let mut visited: HashSet<GroupId> = HashSet::new();
        let mut stack: Vec<(GroupId, usize)> = vec![(member_group.clone(), 0)];

        while let Some((cur, depth)) = stack.pop() {
            if depth > resolve::MAX_GROUP_DEPTH {
                return Err(RbacError::DepthExceeded {
                    kind: TraversalKind::GroupMembership,
                    limit: resolve::MAX_GROUP_DEPTH,
                });
            }
            if !visited.insert(cur.clone()) {
                continue;
            }
            // Walk forward members of `cur` that are themselves groups.
            let prefix = keys::gm_forward_scan_prefix(&cur);
            let end = keys::prefix_end(&prefix);
            for entry in self.storage.scan(realm_id, &prefix, &end)? {
                // Decode the stored GroupMember to see if it's a group we must traverse.
                let decoded: GroupMember = Self::de(&entry.value)?;
                if let GroupMember::Group(child) = decoded {
                    if &child == target_group {
                        return Err(RbacError::CycleDetected {
                            kind: CycleKind::GroupMembership,
                            entity: target_group.to_string(),
                        });
                    }
                    stack.push((child, depth + 1));
                }
            }
        }

        Ok(())
    }

    // -------------------- assignment helpers --------------------

    fn load_assignment(
        &self,
        realm_id: &RealmId,
        id: &AssignmentId,
    ) -> Result<Option<RoleAssignment>, RbacError> {
        let k = keys::encode_assignment(id);
        match self.storage.get(realm_id, &k)? {
            Some(bytes) => {
                let a: RoleAssignment = Self::de(&bytes)?;
                if &a.realm_id != realm_id {
                    return Ok(None);
                }
                Ok(Some(a))
            }
            None => Ok(None),
        }
    }

    fn scan_assignments_by_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let end = keys::prefix_end(prefix);
        let entries = self.storage.scan(realm_id, prefix, &end)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let aid: AssignmentId = Self::de(&entry.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                out.push(a);
            }
        }
        Ok(out)
    }

    /// Returns all [`RoleAssignment`]s for `subject`, regardless of whether it
    /// is a user or a group. Used by [`Self::assign_role`] for the A-28
    /// idempotency check under the write lock.
    fn subject_assignments(
        &self,
        realm_id: &RealmId,
        subject: &Subject,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        match subject {
            Subject::User(u) => self.user_assignments(realm_id, u),
            Subject::Group(g) => self.group_assignments(realm_id, g),
        }
    }

    fn load_user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        let prefix = keys::user_permission_scan_prefix(realm_id, user_id);
        let end = keys::prefix_end(&prefix);
        let mut out = Vec::new();
        for entry in self.storage.scan(realm_id, &prefix, &end)? {
            out.push(Self::de::<UserPermissionGrant>(&entry.value)?);
        }
        Ok(out)
    }

    // Resource-scope methods are implemented in the Resolver trait impl below.
}

// ---------------------------------------------------------------------------
// Resolver impl — allows resolve.rs to drive the DB.
// ---------------------------------------------------------------------------

impl Resolver for EmbeddedRbacEngine {
    /// Memoized full (unnarrowed) resolution — the decision cache that
    /// collapses the per-issuance N+1 storage fan-out (HEA-1770).
    ///
    /// Reads outside the lock (only the hit-check and version capture hold it),
    /// and only fills the cache when the realm's graph version is unchanged
    /// across the read — a concurrent mutation between the version capture and
    /// the fill skips caching, so a snapshot taken before a mutation can never
    /// be stored as current.
    fn resolve_full_cached(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
    ) -> Result<ResolvedPermissions, RbacError> {
        let key = (realm_id.clone(), user_id.clone(), org_id.cloned());

        // Fast path: wait-free version-matched hit (two atomic loads, no lock).
        if let Some(hit) = self.resolution_cache.get(&key) {
            return Ok(hit);
        }

        // Capture the graph version *before* the storage reads so a mutation that
        // races those reads is detected by the post-read recheck below.
        let version_at_read = self.resolution_cache.generation(realm_id);

        let resolved = resolve::resolve_full(self, user_id, realm_id, org_id)?;

        // Only cache if no mutation raced our storage reads. If the version
        // moved, the snapshot may already be stale — drop it rather than risk
        // serving stale permissions.
        if self.resolution_cache.generation(realm_id) == version_at_read {
            self.resolution_cache
                .insert(key, version_at_read, resolved.clone());
        }
        Ok(resolved)
    }

    fn parent_groups_of(
        &self,
        realm_id: &RealmId,
        member: &GroupMember,
    ) -> Result<Vec<GroupId>, RbacError> {
        let prefix = keys::gm_reverse_scan_prefix(member);
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let gid: GroupId = Self::de(&entry.value)?;
            out.push(gid);
        }
        Ok(out)
    }

    fn user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_user_scan_prefix(user_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_group_scan_prefix(group_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        self.load_role(realm_id, role_id)
    }

    fn get_group_slug(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<String>, RbacError> {
        Ok(self.load_group(realm_id, group_id)?.map(|g| g.slug))
    }

    fn scope_permissions(
        &self,
        realm_id: &RealmId,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError> {
        let key = keys::encode_scope(realm_id, scope_name);
        match self.storage.get(realm_id, &key)? {
            None => Ok(ScopeLookup::Missing),
            Some(bytes) => Ok(Self::scope_lookup(&Self::de(&bytes)?)),
        }
    }

    fn user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        self.load_user_permissions(realm_id, user_id)
    }

    fn get_role_id_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<RoleId>, RbacError> {
        self.load_role_id_by_name(realm_id, name)
    }

    fn permission_archived(
        &self,
        realm_id: &RealmId,
        permission: &Permission,
    ) -> Result<bool, RbacError> {
        let key = keys::encode_permission(realm_id, permission.as_str());
        match self.storage.get(realm_id, &key)? {
            None => Ok(false),
            Some(raw) => {
                let record: PermissionRecord = Self::de(&raw)?;
                Ok(record.status == PermissionStatus::Archived)
            }
        }
    }

    fn additional_roles(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacError> {
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        let end = keys::prefix_end(&prefix);
        let mut out = Vec::new();
        for entry in self.storage.scan(realm_id, &prefix, &end)? {
            let name: String = Self::de(&entry.value)?;
            out.push(name);
        }
        Ok(out)
    }

    fn resource_scope_permissions(
        &self,
        realm_id: &RealmId,
        resource_uri: &Uri,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError> {
        let hash = resource_uri.storage_hash();
        let key = keys::encode_resource_scope(realm_id, &hash, scope_name);
        match self.storage.get(realm_id, &key)? {
            None => Ok(ScopeLookup::Missing),
            Some(bytes) => Ok(Self::scope_lookup(&Self::de(&bytes)?)),
        }
    }
}

// ---------------------------------------------------------------------------
// RbacEngine trait impl
// ---------------------------------------------------------------------------

/// What refers to a role, as found by `EmbeddedRbacEngine::role_references`.
struct RoleReferences {
    /// `(by-role index key, assignment if it loads, assignment id)`.
    assignments: Vec<(Vec<u8>, Option<RoleAssignment>, AssignmentId)>,
    /// Roles that list the role as a parent.
    children: Vec<Role>,
    /// Extra org-role row keys naming the role.
    org_rows: Vec<Vec<u8>>,
}

impl RbacEngine for EmbeddedRbacEngine {
    fn read_view(&self, storage: Arc<dyn StorageEngine>) -> Option<Arc<dyn RbacEngine>> {
        Some(Arc::new(Self::new(storage, Arc::clone(&self.clock))))
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        // One prefix compare on the apply path; every non-RBAC row costs
        // nothing beyond it.
        if key.starts_with(keys::RBAC_KEY_PREFIX) {
            self.resolution_cache.bump(realm_id);
        }
    }

    fn on_replicated_snapshot(&self) {
        self.resolution_cache.invalidate_all();
    }

    fn resolve_permissions(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        requested_scope: Option<&str>,
    ) -> Result<ResolvedPermissions, RbacError> {
        resolve::resolve_permissions(self, user_id, realm_id, org_id, requested_scope)
    }

    fn resolve_with_scopes(
        &self,
        realm_id: &RealmId,
        request: &ScopeRequest<'_>,
    ) -> Result<ResolvedPermissions, RbacError> {
        resolve::resolve_with_scopes(self, realm_id, request)
    }

    fn scope_definitions(
        &self,
        realm_id: &RealmId,
        scopes: &[String],
        resource: Option<&crate::core::Uri>,
    ) -> Result<Vec<String>, RbacError> {
        resolve::scope_definitions(self, realm_id, scopes, resource)
    }

    fn grant_user_permission(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        // `hearth.*` authority comes only from Hearth itself and the roles
        // seeded at realm bootstrap, never from a direct grant. The check sits
        // here so the REST route and both console grant paths share it.
        if grant.permission.is_reserved() {
            return Err(RbacError::ReservedNamespace {
                permission: grant.permission.as_str().to_string(),
            });
        }
        self.seed_user_permission_unchecked(realm_id, grant)
    }

    fn seed_user_permission_unchecked(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        let primary = keys::encode_user_permission(
            realm_id,
            &grant.user_id,
            &grant.scope,
            grant.permission.as_str(),
        );
        let reverse = keys::encode_user_permission_by_perm(
            realm_id,
            grant.permission.as_str(),
            &grant.scope,
            &grant.user_id,
        );
        let bytes = Self::ser(grant)?;
        self.write_put_batch(realm_id, &[(primary, bytes), (reverse, Vec::new())])?;
        tracing::info!(
            realm_id = %realm_id,
            user_id = %grant.user_id,
            permission = grant.permission.as_str(),
            scope_type = match &grant.scope {
                Scope::Realm => "realm",
                Scope::Org { .. } => "org",
            },
            action = "user_permission_granted",
            "user permission granted"
        );
        Ok(grant.clone())
    }

    fn revoke_user_permission(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        permission: &Permission,
        scope: &Scope,
    ) -> Result<(), RbacError> {
        let primary = keys::encode_user_permission(realm_id, user_id, scope, permission.as_str());
        let reverse =
            keys::encode_user_permission_by_perm(realm_id, permission.as_str(), scope, user_id);
        self.write_delete(realm_id, &primary)?;
        self.write_delete(realm_id, &reverse)?;
        tracing::info!(
            realm_id = %realm_id,
            user_id = %user_id,
            permission = permission.as_str(),
            scope_type = match scope {
                Scope::Realm => "realm",
                Scope::Org { .. } => "org",
            },
            action = "user_permission_revoked",
            "user permission revoked"
        );
        Ok(())
    }

    fn list_user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        self.load_user_permissions(realm_id, user_id)
    }

    fn add_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
        _granted_by: Option<&UserId>,
    ) -> Result<(), RbacError> {
        if role_name.is_empty() {
            return Err(RbacError::InvalidRoleName {
                reason: "role name must not be empty".to_string(),
            });
        }
        if self.get_role_by_name(realm_id, role_name)?.is_none() {
            return Err(RbacError::RoleNotFound);
        }
        let key = keys::encode_org_extra_role(realm_id, org_id, user_id, role_name);
        let value = Self::ser(&role_name)?;
        self.write_put(realm_id, &key, &value)?;
        tracing::info!(
            realm_id = %realm_id,
            org_id = %org_id,
            user_id = %user_id,
            role = %role_name,
            "org member additional role added"
        );
        Ok(())
    }

    fn remove_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
    ) -> Result<(), RbacError> {
        let key = keys::encode_org_extra_role(realm_id, org_id, user_id, role_name);
        self.write_delete(realm_id, &key)?;
        tracing::info!(
            realm_id = %realm_id,
            org_id = %org_id,
            user_id = %user_id,
            role = %role_name,
            "org member additional role removed"
        );
        Ok(())
    }

    fn list_additional_roles(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacError> {
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        let end = keys::prefix_end(&prefix);
        let mut out = Vec::new();
        for entry in self.storage.scan(realm_id, &prefix, &end)? {
            let name: String = Self::de(&entry.value)?;
            out.push(name);
        }
        Ok(out)
    }

    fn list_additional_role_holders(
        &self,
        realm_id: &RealmId,
        role_names: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError> {
        // The key layout is org-major, so a role cannot be a prefix: scan the
        // realm's extra-role keys (no values) and filter on the last segment.
        let prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for key in self.storage.scan_keys(realm_id, &prefix, &end)? {
            if out.len() >= limit {
                break;
            }
            let holder = role_names
                .iter()
                .find_map(|name| Self::org_role_key_holder(&key, name));
            if let Some(user) = holder {
                if seen.insert(user.clone()) {
                    out.push(user);
                }
            }
        }
        Ok(out)
    }

    fn list_permission_grantees(
        &self,
        realm_id: &RealmId,
        permissions: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError> {
        // The primary rows (`rba:user_perm:{realm}:{user}:{scope}:{perm}`),
        // not the by-permission index: the primary row is what resolution
        // reads, so it is the authority on who holds a grant.
        let prefix = keys::user_permission_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for key in self.storage.scan_keys(realm_id, &prefix, &end)? {
            if out.len() >= limit {
                break;
            }
            let Some(rest) = key
                .strip_prefix(prefix.as_slice())
                .and_then(|r| std::str::from_utf8(r).ok())
            else {
                continue;
            };
            let mut parts = rest.splitn(3, ':');
            let (Some(user), Some(_scope), Some(perm)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if !permissions.contains(&perm) {
                continue;
            }
            if let Ok(uuid) = uuid::Uuid::parse_str(user) {
                let user = UserId::new(uuid);
                if seen.insert(user.clone()) {
                    out.push(user);
                }
            }
        }
        Ok(out)
    }

    fn purge_org_roles_for_user(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<usize, RbacError> {
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        self.purge_org_role_rows(realm_id, &prefix, None)
    }

    fn purge_org_roles_for_org(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<usize, RbacError> {
        let prefix = keys::org_extra_role_org_scan_prefix(realm_id, org_id);
        self.purge_org_role_rows(realm_id, &prefix, None)
    }

    // ---------- Roles ----------

    fn create_role(&self, realm_id: &RealmId, req: &CreateRoleRequest) -> Result<Role, RbacError> {
        Self::validate_role_name(&req.name)?;
        Self::validate_permissions_for_operator(&req.permissions)?;

        if self.load_role_id_by_name(realm_id, &req.name)?.is_some() {
            return Err(RbacError::DuplicateRoleName);
        }

        // Verify parents exist + no immediate cycle.
        for p in &req.parent_roles {
            if self.load_role(realm_id, p)?.is_none() {
                return Err(RbacError::RoleNotFound);
            }
        }

        let now = self.clock.now();
        let role = Role {
            id: RoleId::generate(),
            realm_id: realm_id.clone(),
            name: req.name.clone(),
            description: req.description.clone(),
            permissions: req.permissions.clone(),
            parent_roles: req.parent_roles.clone(),
            scope_kind: req.scope_kind,
            status: RoleStatus::Active,
            yaml_managed: false,
            created_at: now,
            updated_at: now,
        };

        // Self-edge cycle check isn't strictly needed for create (id is
        // freshly generated and can't appear in parent_roles), but calling
        // through keeps behavior consistent and respects MAX_ROLE_DEPTH.
        self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;

        let role_key = keys::encode_role(&role.id);
        let name_key = keys::encode_role_name(realm_id, &role.name);
        self.write_put_batch(
            realm_id,
            &[
                (role_key, Self::ser(&role)?),
                (name_key, Self::ser(&role.id)?),
            ],
        )?;

        Ok(role)
    }

    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        self.load_role(realm_id, role_id)
    }

    fn get_role_by_name(&self, realm_id: &RealmId, name: &str) -> Result<Option<Role>, RbacError> {
        let Some(id) = self.load_role_id_by_name(realm_id, name)? else {
            return Ok(None);
        };
        self.load_role(realm_id, &id)
    }

    fn update_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
    ) -> Result<Role, RbacError> {
        let Some(mut role) = self.load_role(realm_id, role_id)? else {
            return Err(RbacError::RoleNotFound);
        };
        Self::refuse_yaml_managed_role(&role)?;

        let mut rename: Option<(Vec<u8>, Vec<u8>)> = None;
        if let Some(new_name) = &req.name {
            Self::validate_role_name(new_name)?;
            if new_name != &role.name {
                if self.load_role_id_by_name(realm_id, new_name)?.is_some() {
                    return Err(RbacError::DuplicateRoleName);
                }
                rename = Some((
                    keys::encode_role_name(realm_id, &role.name),
                    keys::encode_role_name(realm_id, new_name),
                ));
                role.name.clone_from(new_name);
            }
        }

        if let Some(desc) = &req.description {
            role.description.clone_from(desc);
        }

        if let Some(perms) = &req.permissions {
            Self::validate_permissions_for_operator(perms)?;
            role.permissions.clone_from(perms);
        }

        if let Some(parents) = &req.parent_roles {
            for p in parents {
                if self.load_role(realm_id, p)?.is_none() {
                    return Err(RbacError::RoleNotFound);
                }
            }
            self.check_role_parents_no_cycle(realm_id, role_id, parents)?;
            role.parent_roles.clone_from(parents);
        }

        if let Some(scope_kind) = req.scope_kind {
            role.scope_kind = scope_kind;
        }

        if let Some(status) = req.status {
            role.status = status;
        }

        role.updated_at = self.clock.now();

        let role_key = keys::encode_role(&role.id);
        let mut writes: Vec<(Vec<u8>, Vec<u8>)> = vec![(role_key, Self::ser(&role)?)];
        if let Some((_old, new)) = &rename {
            writes.push((new.clone(), Self::ser(&role.id)?));
        }
        self.write_put_batch(realm_id, &writes)?;

        if let Some((old, _)) = rename {
            self.write_delete(realm_id, &old)?;
        }

        Ok(role)
    }

    fn delete_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
    ) -> Result<(), RbacError> {
        let Some(role) = self.load_role(realm_id, role_id)? else {
            return Err(RbacError::RoleNotFound);
        };
        Self::refuse_yaml_managed_role(&role)?;

        let RoleReferences {
            assignments,
            children,
            org_rows,
        } = self.role_references(realm_id, &role)?;
        if !cascade && (!assignments.is_empty() || !children.is_empty() || !org_rows.is_empty()) {
            return Err(RbacError::RoleInUse {
                assignments: assignments.len(),
                child_roles: children.len(),
                org_roles: org_rows.len(),
            });
        }

        let now = self.clock.now();
        let mut puts = Vec::with_capacity(children.len());
        for mut child in children {
            child.parent_roles.retain(|p| p != role_id);
            child.updated_at = now;
            puts.push((keys::encode_role(&child.id), Self::ser(&child)?));
        }
        let mut deletes = org_rows;
        let mut subjects = Vec::new();
        for (role_idx, assignment, aid) in assignments {
            deletes.push(role_idx);
            deletes.push(keys::encode_assignment(&aid));
            if let Some(a) = assignment {
                deletes.push(match &a.subject {
                    Subject::User(u) => keys::encode_assign_user(u, &aid),
                    Subject::Group(g) => keys::encode_assign_group(g, &aid),
                });
                subjects.push(a.subject);
            }
        }
        deletes.push(keys::encode_role(role_id));
        deletes.push(keys::encode_role_name(realm_id, &role.name));
        self.write_batch(realm_id, &puts, &deletes)?;

        // As `unassign_role`: the subjects' live sessions re-read authority.
        for subject in &subjects {
            match subject {
                Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
                Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
            }
        }
        Ok(())
    }

    fn list_roles(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Role>, RbacError> {
        let prefix = keys::role_name_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let start = match cursor {
            Some(c) => {
                let mut v = prefix.clone();
                v.extend_from_slice(c.as_bytes());
                // Exclusive: bump one byte.
                v.push(0);
                v
            }
            None => prefix.clone(),
        };
        let entries = self.storage.scan(realm_id, &start, &end)?;

        let mut items = Vec::new();
        let mut next_cursor = None;
        for entry in entries {
            if items.len() >= limit {
                // Derive cursor from the boundary entry's key (role name),
                // not from items.last() — the boundary entry always exists
                // and its key carries the correct sort position.
                let name_bytes = &entry.key[prefix.len()..];
                next_cursor = Some(String::from_utf8_lossy(name_bytes).to_string());
                break;
            }
            let id: RoleId = Self::de(&entry.value)?;
            if let Some(role) = self.load_role(realm_id, &id)? {
                items.push(role);
            }
        }

        Ok(Page { items, next_cursor })
    }

    // ---------- Groups ----------

    fn create_group(
        &self,
        realm_id: &RealmId,
        req: &CreateGroupRequest,
    ) -> Result<Group, RbacError> {
        Self::validate_group_slug(&req.slug)?;
        if req.name.is_empty() {
            return Err(RbacError::InvalidGroupSlug {
                reason: "group name must not be empty".to_string(),
            });
        }
        if self.load_group_id_by_slug(realm_id, &req.slug)?.is_some() {
            return Err(RbacError::DuplicateGroupSlug);
        }

        let now = self.clock.now();
        let group = Group {
            id: GroupId::generate(),
            realm_id: realm_id.clone(),
            name: req.name.clone(),
            slug: req.slug.clone(),
            description: req.description.clone(),
            created_at: now,
            updated_at: now,
            yaml_managed: false,
        };

        self.write_put_batch(
            realm_id,
            &[
                (keys::encode_group(&group.id), Self::ser(&group)?),
                (
                    keys::encode_group_slug(realm_id, &group.slug),
                    Self::ser(&group.id)?,
                ),
            ],
        )?;

        Ok(group)
    }

    fn get_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<Group>, RbacError> {
        self.load_group(realm_id, group_id)
    }

    fn update_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        req: &UpdateGroupRequest,
    ) -> Result<Group, RbacError> {
        let Some(mut group) = self.load_group(realm_id, group_id)? else {
            return Err(RbacError::GroupNotFound);
        };
        if group.yaml_managed {
            return Err(RbacError::YamlManaged { kind: "group" });
        }

        let mut reslug: Option<(Vec<u8>, Vec<u8>)> = None;
        if let Some(new_slug) = &req.slug {
            Self::validate_group_slug(new_slug)?;
            if new_slug != &group.slug {
                if self.load_group_id_by_slug(realm_id, new_slug)?.is_some() {
                    return Err(RbacError::DuplicateGroupSlug);
                }
                reslug = Some((
                    keys::encode_group_slug(realm_id, &group.slug),
                    keys::encode_group_slug(realm_id, new_slug),
                ));
                group.slug.clone_from(new_slug);
            }
        }

        if let Some(name) = &req.name {
            group.name.clone_from(name);
        }
        if let Some(desc) = &req.description {
            group.description.clone_from(desc);
        }
        group.updated_at = self.clock.now();

        let mut writes: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(keys::encode_group(&group.id), Self::ser(&group)?)];
        if let Some((_, new)) = &reslug {
            writes.push((new.clone(), Self::ser(&group.id)?));
        }
        self.write_put_batch(realm_id, &writes)?;

        if let Some((old, _)) = reslug {
            self.write_delete(realm_id, &old)?;
        }

        Ok(group)
    }

    fn delete_group(&self, realm_id: &RealmId, group_id: &GroupId) -> Result<(), RbacError> {
        let Some(group) = self.load_group(realm_id, group_id)? else {
            return Err(RbacError::GroupNotFound);
        };
        if group.yaml_managed {
            return Err(RbacError::YamlManaged { kind: "group" });
        }

        // Cascade: remove forward + reverse memberships and group-scoped assignments.
        let fwd_prefix = keys::gm_forward_scan_prefix(group_id);
        let fwd_end = keys::prefix_end(&fwd_prefix);
        for e in self.storage.scan(realm_id, &fwd_prefix, &fwd_end)? {
            let member: GroupMember = Self::de(&e.value)?;
            self.write_delete(realm_id, &e.key)?;
            self.storage
                .delete(realm_id, &keys::encode_gm_reverse(&member, group_id))?;
        }

        // Also walk the reverse index keyed as this group-as-member, so we
        // remove its edges out of any parent group.
        let rev_prefix = keys::gm_reverse_scan_prefix(&GroupMember::Group(group_id.clone()));
        let rev_end = keys::prefix_end(&rev_prefix);
        for e in self.storage.scan(realm_id, &rev_prefix, &rev_end)? {
            let parent_group: GroupId = Self::de(&e.value)?;
            self.write_delete(realm_id, &e.key)?;
            self.write_delete(
                realm_id,
                &keys::encode_gm_forward(&parent_group, &GroupMember::Group(group_id.clone())),
            )?;
        }

        // Remove all role assignments bound to this group.
        let asgn_prefix = keys::assign_group_scan_prefix(group_id);
        let asgn_end = keys::prefix_end(&asgn_prefix);
        for e in self.storage.scan(realm_id, &asgn_prefix, &asgn_end)? {
            let aid: AssignmentId = Self::de(&e.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                self.storage
                    .delete(realm_id, &keys::encode_assignment(&aid))?;
                self.storage
                    .delete(realm_id, &keys::encode_assign_role(&a.role_id, &aid))?;
            }
            self.write_delete(realm_id, &e.key)?;
        }

        self.storage
            .delete(realm_id, &keys::encode_group(group_id))?;
        self.storage
            .delete(realm_id, &keys::encode_group_slug(realm_id, &group.slug))?;
        Ok(())
    }

    fn list_groups(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Group>, RbacError> {
        let prefix = keys::group_slug_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let all = self.storage.scan(realm_id, &prefix, &end)?;

        // Exact total: full result set is already materialised, so capping the
        // count only hides groups from the admin UI pager (HEA-1614).
        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let window = &all[start..end_idx];

        let mut items = Vec::with_capacity(window.len());
        for entry in window {
            let gid: GroupId = Self::de(&entry.value)?;
            if let Some(g) = self.load_group(realm_id, &gid)? {
                items.push(g);
            }
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn add_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<GroupMembership, RbacError> {
        if self.load_group(realm_id, group_id)?.is_none() {
            return Err(RbacError::GroupNotFound);
        }
        // If member is a group, verify it exists.
        if let GroupMember::Group(g) = member {
            if self.load_group(realm_id, g)?.is_none() {
                return Err(RbacError::GroupNotFound);
            }
        }

        self.check_group_no_cycle(realm_id, group_id, member)?;

        let now = self.clock.now();
        let membership = GroupMembership {
            group_id: group_id.clone(),
            member: member.clone(),
            added_at: now,
            added_by: None,
        };

        // Forward value holds the GroupMember (for cycle scans).
        // Reverse value holds the GroupId (so user → parent groups list is cheap).
        self.write_put_batch(
            realm_id,
            &[
                (
                    keys::encode_gm_forward(group_id, member),
                    Self::ser(member)?,
                ),
                (
                    keys::encode_gm_reverse(member, group_id),
                    Self::ser(group_id)?,
                ),
            ],
        )?;

        match member {
            GroupMember::User(uid) => self.bump_sv_for_user(realm_id, uid),
            GroupMember::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(membership)
    }

    fn remove_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError> {
        self.write_delete(realm_id, &keys::encode_gm_forward(group_id, member))?;
        self.write_delete(realm_id, &keys::encode_gm_reverse(member, group_id))?;

        match member {
            GroupMember::User(uid) => self.bump_sv_for_user(realm_id, uid),
            GroupMember::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(())
    }

    fn list_group_members(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        _cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<GroupMember>, RbacError> {
        let prefix = keys::gm_forward_scan_prefix(group_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(realm_id, &prefix, &end)?;

        let mut items = Vec::new();
        for entry in entries {
            if items.len() >= limit {
                break;
            }
            let m: GroupMember = Self::de(&entry.value)?;
            items.push(m);
        }
        Ok(Page {
            items,
            next_cursor: None,
        })
    }

    // ---------- Assignments ----------

    fn resolve_role_permissions(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
    ) -> Result<Vec<Permission>, RbacError> {
        Ok(resolve::expand_role_permissions(self, realm_id, role_id)?
            .into_iter()
            .collect())
    }

    fn group_conferred_permissions(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<Permission>, RbacError> {
        // The groups whose roles a new member of `group_id` inherits: the
        // group itself, and every group it is a member of, transitively. The
        // group membership graph is acyclic and depth/breadth bounded at write
        // time (`CycleDetected` / `DepthExceeded` / `BreadthExceeded`); the
        // `visited` set guards the traversal even if that ever regresses.
        let mut conferred: BTreeSet<Permission> = BTreeSet::new();
        let mut visited: HashSet<GroupId> = HashSet::new();
        let mut queue: Vec<GroupId> = vec![group_id.clone()];
        while let Some(gid) = queue.pop() {
            if !visited.insert(gid.clone()) {
                continue;
            }
            for assignment in self.group_assignments(realm_id, &gid)? {
                conferred.extend(resolve::expand_role_permissions(
                    self,
                    realm_id,
                    &assignment.role_id,
                )?);
            }
            for parent in self.parent_groups_of(realm_id, &GroupMember::Group(gid.clone()))? {
                queue.push(parent);
            }
        }
        Ok(conferred.into_iter().collect())
    }

    fn assign_role(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
    ) -> Result<RoleAssignment, RbacError> {
        match self.load_role(realm_id, &req.role_id)? {
            None => return Err(RbacError::RoleNotFound),
            Some(role) if role.status != RoleStatus::Active => {
                return Err(RbacError::RoleArchived);
            }
            Some(_) => {}
        }
        // Subject existence: user existence is the identity layer's concern;
        // here we just verify group subject exists if that's what was named.
        if let Subject::Group(g) = &req.subject {
            if self.load_group(realm_id, g)?.is_none() {
                return Err(RbacError::GroupNotFound);
            }
        }

        // A-28: acquire write lock to prevent concurrent duplicate assignments.
        let assignment = {
            let _guard = self
                .assign_write_lock
                .lock()
                .expect("assign write lock poisoned");

            // Idempotency: if this exact (subject, role, scope) already exists,
            // return it without creating a duplicate record.
            let existing = self
                .subject_assignments(realm_id, &req.subject)?
                .into_iter()
                .find(|a| a.role_id == req.role_id && a.scope == req.scope);
            if let Some(existing) = existing {
                return Ok(existing);
            }

            let now = self.clock.now();
            let id = AssignmentId::generate();
            let assignment = RoleAssignment {
                id: id.clone(),
                realm_id: realm_id.clone(),
                subject: req.subject.clone(),
                role_id: req.role_id.clone(),
                scope: req.scope.clone(),
                assigned_at: now,
                assigned_by: req.assigned_by.clone(),
            };

            let pri = keys::encode_assignment(&id);
            let subject_idx = match &assignment.subject {
                Subject::User(u) => keys::encode_assign_user(u, &id),
                Subject::Group(g) => keys::encode_assign_group(g, &id),
            };
            let role_idx = keys::encode_assign_role(&assignment.role_id, &id);

            self.write_put_batch(
                realm_id,
                &[
                    (pri, Self::ser(&assignment)?),
                    (subject_idx, Self::ser(&id)?),
                    (role_idx, Self::ser(&id)?),
                ],
            )?;

            assignment
            // _guard dropped here — lock released before sv_bump
        };

        match &assignment.subject {
            Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
            Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(assignment)
    }

    fn unassign_role(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<(), RbacError> {
        let Some(a) = self.load_assignment(realm_id, assignment_id)? else {
            return Err(RbacError::AssignmentNotFound);
        };

        self.storage
            .delete(realm_id, &keys::encode_assignment(assignment_id))?;
        let subject_idx = match &a.subject {
            Subject::User(u) => keys::encode_assign_user(u, assignment_id),
            Subject::Group(g) => keys::encode_assign_group(g, assignment_id),
        };
        self.write_delete(realm_id, &subject_idx)?;
        self.write_delete(
            realm_id,
            &keys::encode_assign_role(&a.role_id, assignment_id),
        )?;

        match &a.subject {
            Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
            Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(())
    }

    fn get_assignment(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<Option<RoleAssignment>, RbacError> {
        self.load_assignment(realm_id, assignment_id)
    }

    fn list_user_org_contexts(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<OrganizationId>, RbacError> {
        Ok(resolve::org_contexts(self, realm_id, user_id)?
            .into_iter()
            .collect())
    }

    fn list_user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_user_scan_prefix(user_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn list_group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_group_scan_prefix(group_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn purge_user_from_realm(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), RbacError> {
        // Remove all direct role assignments where this user is the subject.
        // Each user-index entry's value is the AssignmentId; mirrors delete_group cascade.
        let asgn_prefix = keys::assign_user_scan_prefix(user_id);
        let asgn_end = keys::prefix_end(&asgn_prefix);
        for e in self.storage.scan(realm_id, &asgn_prefix, &asgn_end)? {
            let aid: AssignmentId = Self::de(&e.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                self.storage
                    .delete(realm_id, &keys::encode_assignment(&aid))?;
                self.storage
                    .delete(realm_id, &keys::encode_assign_role(&a.role_id, &aid))?;
            }
            self.write_delete(realm_id, &e.key)?;
        }

        // Remove the user from all groups they belong to.
        let member = GroupMember::User(user_id.clone());
        let gm_prefix = keys::gm_reverse_scan_prefix(&member);
        let gm_end = keys::prefix_end(&gm_prefix);
        for e in self.storage.scan(realm_id, &gm_prefix, &gm_end)? {
            let group_id: GroupId = Self::de(&e.value)?;
            self.storage
                .delete(realm_id, &keys::encode_gm_forward(&group_id, &member))?;
            self.write_delete(realm_id, &e.key)?;
        }

        // Remove every extra org-scoped role the user holds anywhere in the
        // realm. Without this the rows outlive the user and are silently
        // reactivated when the same `UserId` is re-imported
        // (subsystem audit 2026-09-21, finding O-1).
        let org_role_prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        self.purge_org_role_rows(realm_id, &org_role_prefix, Some(user_id))?;

        Ok(())
    }

    fn list_role_members(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<RoleSubject>, RbacError> {
        let prefix = keys::assign_role_scan_prefix(role_id);
        let end = keys::prefix_end(&prefix);
        let start = match cursor {
            Some(c) => {
                let mut v = prefix.clone();
                v.extend_from_slice(c.as_bytes());
                v.push(0);
                v
            }
            None => prefix.clone(),
        };
        let entries = self.storage.scan(realm_id, &start, &end)?;
        let mut items = Vec::new();
        let mut next_cursor = None;
        for entry in entries {
            if items.len() >= limit {
                let suffix = &entry.key[prefix.len()..];
                next_cursor = Some(String::from_utf8_lossy(suffix).to_string());
                break;
            }
            let aid: AssignmentId = Self::de(&entry.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                let subject = match a.subject {
                    Subject::User(u) => RoleSubject::User(u),
                    Subject::Group(g) => RoleSubject::Group(g),
                };
                items.push(subject);
            }
        }
        Ok(Page { items, next_cursor })
    }

    // ---------- Bootstrap ----------

    fn seed_realm(&self, realm_id: &RealmId) -> Result<(), RbacError> {
        // `seed` writes through the raw storage handle (bypassing the
        // cache-invalidating `write_*` helpers), so invalidate explicitly after
        // it lands.
        seed::seed_realm(&self.storage, &self.clock, realm_id)?;
        self.invalidate_realm(realm_id);
        Ok(())
    }

    // ---------- Declarative reconciliation ----------

    fn reconcile_permissions(
        &self,
        realm_id: &RealmId,
        permission_names: &[String],
    ) -> Result<(), RbacError> {
        for name in permission_names {
            let perm = Permission::new(name.clone())
                .map_err(|reason| RbacError::InvalidPermission { reason })?;
            let key = keys::encode_permission(realm_id, perm.as_str());
            if let Some(raw) = self.storage.get(realm_id, &key)? {
                // If previously archived, restore to Active.
                if let Ok(mut record) = Self::de::<PermissionRecord>(&raw) {
                    if record.status == PermissionStatus::Archived {
                        record.status = PermissionStatus::Active;
                        self.write_put(realm_id, &key, &Self::ser(&record)?)?;
                    }
                }
                continue;
            }
            let record = PermissionRecord {
                name: perm,
                status: PermissionStatus::Active,
            };
            self.write_put(realm_id, &key, &Self::ser(&record)?)?;
        }
        Ok(())
    }

    fn archive_removed_permissions(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError> {
        let prefix = keys::permission_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(realm_id, &prefix, &end)?;
        for entry in entries {
            let Ok(mut record) = Self::de::<PermissionRecord>(&entry.value) else {
                continue;
            };
            if record.status != PermissionStatus::Active {
                continue;
            }
            let perm_name = record.name.as_str();
            // Never archive seed permissions (hearth.* namespace).
            if perm_name.starts_with("hearth.") {
                continue;
            }
            if !yaml_names.contains(perm_name) {
                record.status = PermissionStatus::Archived;
                let key = keys::encode_permission(realm_id, perm_name);
                self.write_put(realm_id, &key, &Self::ser(&record)?)?;
            }
        }
        Ok(())
    }

    fn archive_removed_roles(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError> {
        let now = self.clock.now();
        let prefix = keys::role_name_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(realm_id, &prefix, &end)?;
        for entry in entries {
            let Ok(id) = Self::de::<RoleId>(&entry.value) else {
                continue;
            };
            let Some(mut role) = self.load_role(realm_id, &id)? else {
                continue;
            };
            // Only archive roles that were YAML-managed and are now missing.
            if !role.yaml_managed || role.status == RoleStatus::Archived {
                continue;
            }
            if !yaml_names.contains(&role.name) {
                role.status = RoleStatus::Archived;
                role.updated_at = now;
                let role_key = keys::encode_role(&role.id);
                self.write_put(realm_id, &role_key, &Self::ser(&role)?)?;
            }
        }
        Ok(())
    }

    fn reconcile_roles(&self, realm_id: &RealmId, specs: &[RoleSpec]) -> Result<(), RbacError> {
        let now = self.clock.now();

        for spec in specs {
            Self::validate_role_name(&spec.name)?;

            let permissions: Vec<Permission> = spec
                .permissions
                .iter()
                .map(|p| {
                    Permission::new(p.clone())
                        .map_err(|reason| RbacError::InvalidPermission { reason })
                })
                .collect::<Result<_, _>>()?;
            Self::validate_permissions_for_operator(&permissions)?;

            // Resolve parent names against the realm's current state.
            // Unknown parents are a hard error — the YAML referenced something
            // that doesn't exist (and isn't being created in this batch).
            let mut parent_roles: Vec<RoleId> = Vec::with_capacity(spec.parent_names.len());
            for pname in &spec.parent_names {
                match self.load_role_id_by_name(realm_id, pname)? {
                    Some(pid) => parent_roles.push(pid),
                    None => {
                        return Err(RbacError::Serialization {
                            reason: format!(
                                "role '{}' references missing parent '{pname}'",
                                spec.name
                            ),
                        });
                    }
                }
            }

            if let Some(existing_id) = self.load_role_id_by_name(realm_id, &spec.name)? {
                let Some(mut role) = self.load_role(realm_id, &existing_id)? else {
                    continue;
                };
                // Re-activate if previously archived, and always mark yaml_managed.
                let was_archived = role.status == RoleStatus::Archived;
                let drift = role.description != spec.description
                    || role.permissions != permissions
                    || role.parent_roles != parent_roles
                    || role.scope_kind != spec.scope_kind
                    || was_archived
                    || !role.yaml_managed;
                if drift {
                    role.description.clone_from(&spec.description);
                    role.permissions = permissions;
                    role.parent_roles = parent_roles;
                    role.scope_kind = spec.scope_kind;
                    role.status = RoleStatus::Active;
                    role.yaml_managed = true;
                    role.updated_at = now;
                    self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;
                    let role_key = keys::encode_role(&role.id);
                    self.write_put(realm_id, &role_key, &Self::ser(&role)?)?;
                }
                continue;
            }

            // New role: create.
            let role = Role {
                id: RoleId::generate(),
                realm_id: realm_id.clone(),
                name: spec.name.clone(),
                description: spec.description.clone(),
                permissions,
                parent_roles,
                scope_kind: spec.scope_kind,
                status: RoleStatus::Active,
                yaml_managed: true,
                created_at: now,
                updated_at: now,
            };
            self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;
            let role_key = keys::encode_role(&role.id);
            let name_key = keys::encode_role_name(realm_id, &role.name);
            self.write_put_batch(
                realm_id,
                &[
                    (role_key, Self::ser(&role)?),
                    (name_key, Self::ser(&role.id)?),
                ],
            )?;
        }
        Ok(())
    }

    fn reconcile_scopes(&self, realm_id: &RealmId, specs: &[ScopeSpec]) -> Result<(), RbacError> {
        for spec in specs {
            let permissions: Option<Vec<Permission>> = match &spec.permissions {
                None => None,
                Some(list) => Some(
                    list.iter()
                        .map(|p| {
                            Permission::new(p.clone())
                                .map_err(|reason| RbacError::InvalidPermission { reason })
                        })
                        .collect::<Result<_, _>>()?,
                ),
            };
            let stored = seed::StoredScope {
                name: spec.name.clone(),
                permissions,
            };
            let key = keys::encode_scope(realm_id, &spec.name);
            self.write_put(realm_id, &key, &Self::ser(&stored)?)?;
        }

        // A bundle that the YAML no longer defines is deleted, so it can never
        // narrow or widen a token again. Only bundle names (`a:b`) come from
        // YAML; the seeded bare-word scopes (`openid`, `admin`, `org`, ...)
        // are not YAML bundles and stay.
        let declared: HashSet<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        let prefix = keys::scope_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.storage.scan(realm_id, &prefix, &end)? {
            let Ok(stored) = Self::de::<seed::StoredScope>(&entry.value) else {
                continue;
            };
            let is_bundle = classify_scope_string(&stored.name) == Some(ScopeKind::Bundle);
            if is_bundle && !declared.contains(stored.name.as_str()) {
                self.write_delete(realm_id, &entry.key)?;
            }
        }
        Ok(())
    }

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        resources: &[ProtectedResource],
    ) -> Result<(), RbacError> {
        // Build (and validate) the whole declared set first, so an invalid
        // URI changes nothing.
        let mut desired: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut desired_keys: HashSet<Vec<u8>> = HashSet::new();
        for resource in resources {
            // `Uri` is canonical, so every spelling of one URI hashes alike —
            // the same form the identity registry and exchange allowlist use.
            let uri = Uri::try_from(resource.resource_uri.clone()).map_err(|e| {
                RbacError::Serialization {
                    reason: format!("invalid resource URI '{}': {e}", resource.resource_uri),
                }
            })?;
            let hash = uri.storage_hash();
            for bundle in &resource.scopes {
                let permissions: Option<Vec<Permission>> = if bundle.permissions.is_empty() {
                    None
                } else {
                    Some(bundle.permissions.clone())
                };
                let stored = seed::StoredScope {
                    name: bundle.name.clone(),
                    permissions,
                };
                let key = keys::encode_resource_scope(realm_id, &hash, &bundle.name);
                desired_keys.insert(key.clone());
                desired.push((key, Self::ser(&stored)?));
            }
        }

        // Mirror YAML exactly: a bundle of a resource dropped from YAML, or
        // dropped from a still-listed resource, stops resolving. Removals
        // first, so a failed write leaves fewer bundles, never more.
        let prefix = keys::resource_scope_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.storage.scan(realm_id, &prefix, &end)? {
            if !desired_keys.contains(&entry.key) {
                self.write_delete(realm_id, &entry.key)?;
            }
        }
        for (key, value) in &desired {
            self.write_put(realm_id, key, value)?;
        }
        Ok(())
    }

    fn reconcile_groups(&self, realm_id: &RealmId, groups: &[Group]) -> Result<(), RbacError> {
        let now = self.clock.now();
        let mut declared = std::collections::HashSet::new();
        for group in groups {
            let slug = if group.slug.is_empty() {
                continue;
            } else {
                &group.slug
            };
            declared.insert(slug.clone());

            match self.load_group_id_by_slug(realm_id, slug)? {
                Some(gid) => {
                    if let Some(mut existing) = self.load_group(realm_id, &gid)? {
                        // A missing marker is drift too: a group created at
                        // runtime and then declared in YAML becomes YAML-managed.
                        let drift = existing.name != group.name
                            || existing.description != group.description
                            || !existing.yaml_managed;
                        if drift {
                            existing.name.clone_from(&group.name);
                            existing.description.clone_from(&group.description);
                            existing.yaml_managed = true;
                            existing.updated_at = now;
                            let group_key = keys::encode_group(&existing.id);
                            self.write_put(realm_id, &group_key, &Self::ser(&existing)?)?;
                        }
                    }
                }
                None => {
                    let new_group = Group {
                        id: GroupId::generate(),
                        realm_id: realm_id.clone(),
                        name: group.name.clone(),
                        slug: slug.clone(),
                        description: group.description.clone(),
                        created_at: now,
                        updated_at: now,
                        yaml_managed: true,
                    };
                    let group_key = keys::encode_group(&new_group.id);
                    let slug_key = keys::encode_group_slug(realm_id, slug);
                    self.write_put_batch(
                        realm_id,
                        &[
                            (group_key, Self::ser(&new_group)?),
                            (slug_key, Self::ser(&new_group.id)?),
                        ],
                    )?;
                }
            }
        }

        // A group the YAML no longer declares goes back to runtime
        // management, so an admin can edit or delete it.
        let prefix = keys::group_slug_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.storage.scan(realm_id, &prefix, &end)? {
            let Ok(gid) = Self::de::<GroupId>(&entry.value) else {
                continue;
            };
            let Some(mut existing) = self.load_group(realm_id, &gid)? else {
                continue;
            };
            if existing.yaml_managed && !declared.contains(&existing.slug) {
                existing.yaml_managed = false;
                existing.updated_at = now;
                let group_key = keys::encode_group(&existing.id);
                self.write_put(realm_id, &group_key, &Self::ser(&existing)?)?;
            }
        }
        Ok(())
    }

    fn export_all_permissions(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<PermissionRecord>, RbacError> {
        let prefix = keys::permission_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::new();
        for entry in entries {
            let Ok(record) = Self::de::<PermissionRecord>(&entry.value) else {
                continue;
            };
            out.push(record);
        }
        Ok(out)
    }

    fn export_all_scopes(&self, realm_id: &RealmId) -> Result<Vec<ScopeExport>, RbacError> {
        let prefix = keys::scope_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::new();
        for entry in entries {
            let Ok(stored) = Self::de::<StoredScope>(&entry.value) else {
                continue;
            };
            out.push(ScopeExport {
                name: stored.name,
                permissions: stored.permissions,
            });
        }
        Ok(out)
    }

    fn export_all_group_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, GroupMembershipEdge>,
    ) -> Result<(), RbacError> {
        let prefix = keys::gm_forward_realm_scan_prefix();
        let end = keys::prefix_end(&prefix);
        self.storage
            .visit_entries(realm_id, &prefix, &end, &mut |key, value| {
                // The forward value holds the member; the owning group lives
                // only in the key (see `decode_gm_forward_group`, which is
                // asserted to invert `encode_gm_forward`).
                let (Some(group_id), Ok(member)) = (
                    keys::decode_gm_forward_group(key),
                    Self::de::<GroupMember>(value),
                ) else {
                    return std::ops::ControlFlow::Continue(());
                };
                visit(GroupMembershipEdge { group_id, member })
            })?;
        Ok(())
    }

    fn orphaned_references(&self, realm_id: &RealmId) -> Result<Vec<OrphanRef>, RbacError> {
        let scan = |prefix: Vec<u8>| {
            let end = keys::prefix_end(&prefix);
            self.storage.scan(realm_id, &prefix, &end)
        };
        let mut archived_perms: HashSet<String> = HashSet::new();
        for entry in scan(keys::permission_scan_prefix(realm_id))? {
            if let Ok(record) = Self::de::<PermissionRecord>(&entry.value) {
                if record.status == PermissionStatus::Archived {
                    archived_perms.insert(record.name.as_str().to_string());
                }
            }
        }
        let mut roles: std::collections::HashMap<RoleId, Role> = std::collections::HashMap::new();
        for entry in scan(keys::role_name_scan_prefix(realm_id))? {
            if let Ok(id) = Self::de::<RoleId>(&entry.value) {
                if let Some(role) = self.load_role(realm_id, &id)? {
                    roles.insert(id, role);
                }
            }
        }

        let mut out: BTreeSet<OrphanRef> = BTreeSet::new();
        let role_ref = |out: &mut BTreeSet<OrphanRef>, id: &RoleId| match roles.get(id) {
            None => {
                out.insert(OrphanRef {
                    kind: OrphanKind::Role,
                    reference: id.to_string(),
                });
            }
            Some(role) if role.status == RoleStatus::Archived => {
                out.insert(OrphanRef {
                    kind: OrphanKind::Role,
                    reference: role.name.clone(),
                });
            }
            Some(_) => {}
        };
        let archived_perm = |out: &mut BTreeSet<OrphanRef>, p: &Permission| {
            if archived_perms.contains(p.as_str()) {
                out.insert(OrphanRef {
                    kind: OrphanKind::Permission,
                    reference: p.as_str().to_string(),
                });
            }
        };

        for role in roles.values().filter(|r| r.status != RoleStatus::Archived) {
            for p in &role.permissions {
                archived_perm(&mut out, p);
            }
            for parent in &role.parent_roles {
                role_ref(&mut out, parent);
            }
        }
        for assignment in self.export_all_assignments(realm_id)? {
            role_ref(&mut out, &assignment.role_id);
        }
        for entry in scan(keys::user_permission_realm_scan_prefix(realm_id))? {
            if let Ok(grant) = Self::de::<UserPermissionGrant>(&entry.value) {
                archived_perm(&mut out, &grant.permission);
            }
        }
        for entry in scan(keys::org_extra_role_realm_scan_prefix(realm_id))? {
            let Ok(name) = Self::de::<String>(&entry.value) else {
                continue;
            };
            match self.load_role_id_by_name(realm_id, &name)? {
                Some(id) => role_ref(&mut out, &id),
                None => {
                    out.insert(OrphanRef {
                        kind: OrphanKind::RoleName,
                        reference: name,
                    });
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    fn visit_all_assignments(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RoleAssignment>,
    ) -> Result<(), RbacError> {
        let prefix = keys::ASSIGN_PRI_PREFIX.as_bytes().to_vec();
        let end = keys::prefix_end(&prefix);
        self.storage
            .visit_entries(
                realm_id,
                &prefix,
                &end,
                &mut |_, value| match Self::de::<RoleAssignment>(value) {
                    Ok(assignment) => visit(assignment),
                    Err(_) => std::ops::ControlFlow::Continue(()),
                },
            )?;
        Ok(())
    }

    // -------------------- Backup import helpers (HEA-2160) --------------------
    //
    // Each writes the primary record plus every secondary index the matching
    // `create_*` path writes, preserving the record's own ID and all fields so
    // a backup round-trip is faithful and referentially intact.

    fn import_role(
        &self,
        realm_id: &RealmId,
        role: &Role,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let role_key = keys::encode_role(&role.id);
        let exists = self.storage.get(realm_id, &role_key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let name_key = keys::encode_role_name(realm_id, &role.name);
        self.write_put_batch(
            realm_id,
            &[
                (role_key, Self::ser(role)?),
                (name_key, Self::ser(&role.id)?),
            ],
        )?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn import_permission(
        &self,
        realm_id: &RealmId,
        record: &PermissionRecord,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let key = keys::encode_permission(realm_id, record.name.as_str());
        let exists = self.storage.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        self.write_put(realm_id, &key, &Self::ser(record)?)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn import_group(
        &self,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::Groups(std::slice::from_ref(group)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_assignment(
        &self,
        realm_id: &RealmId,
        assignment: &RoleAssignment,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::Assignments(std::slice::from_ref(assignment)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_scope(
        &self,
        realm_id: &RealmId,
        scope: &ScopeExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let key = keys::encode_scope(realm_id, &scope.name);
        let exists = self.storage.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let stored = StoredScope {
            name: scope.name.clone(),
            permissions: scope.permissions.clone(),
        };
        self.write_put(realm_id, &key, &Self::ser(&stored)?)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn import_group_membership(
        &self,
        realm_id: &RealmId,
        edge: &GroupMembershipEdge,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::GroupMemberships(std::slice::from_ref(edge)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>> {
        match records {
            RbacImportRecords::Groups(groups) => self.import_staged(realm_id, groups, |group| {
                Self::stage_group(&*self.storage, realm_id, group, overwrite)
            }),
            RbacImportRecords::Assignments(assignments) => {
                self.import_staged(realm_id, assignments, |assignment| {
                    Self::stage_assignment(&*self.storage, realm_id, assignment, overwrite)
                })
            }
            RbacImportRecords::GroupMemberships(edges) => {
                self.import_staged(realm_id, edges, |edge| {
                    Self::stage_group_membership(&*self.storage, realm_id, edge, overwrite)
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{FakeClock, Timestamp};
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    fn mk_engine() -> (EmbeddedRbacEngine, RealmId) {
        let tmp = tempfile::tempdir().expect("tmp");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
        let _ = tmp.keep(); // not mem::forget: LeakSanitizer reports the path
        (EmbeddedRbacEngine::new(storage, clock), RealmId::generate())
    }

    fn perm(s: &str) -> Permission {
        Permission::new(s).expect("valid perm")
    }

    /// The backup export walks every role assignment of the realm (#866).
    #[test]
    fn visit_all_assignments_visits_every_assignment() {
        let (engine, realm) = mk_engine();
        let role = mk_role(&engine, &realm, "reader", "docs.read");
        let users = [UserId::generate(), UserId::generate()];
        for user in &users {
            engine
                .assign_role(
                    &realm,
                    &AssignRoleRequest {
                        subject: Subject::User(user.clone()),
                        role_id: role.clone(),
                        scope: Scope::Realm,
                        assigned_by: None,
                    },
                )
                .expect("assign");
        }

        let mut seen = Vec::new();
        engine
            .visit_all_assignments(&realm, &mut |assignment| {
                seen.push(assignment);
                std::ops::ControlFlow::Continue(())
            })
            .expect("visit");

        assert_eq!(seen.len(), users.len(), "one visit per assignment");
        for user in &users {
            assert!(
                seen.iter()
                    .any(|a| a.subject == Subject::User(user.clone()) && a.role_id == role),
                "the assignment of {user:?} must be visited"
            );
        }
    }

    /// The backup export walks every group membership of the realm (#866).
    #[test]
    fn export_all_group_memberships_visits_every_membership() {
        let (engine, realm) = mk_engine();
        let group = engine
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "Staff".to_string(),
                    slug: "staff".to_string(),
                    description: None,
                },
            )
            .expect("create group");
        let members = [
            GroupMember::User(UserId::generate()),
            GroupMember::User(UserId::generate()),
        ];
        for member in &members {
            engine
                .add_group_member(&realm, &group.id, member)
                .expect("add member");
        }

        let mut seen = Vec::new();
        engine
            .export_all_group_memberships(&realm, &mut |edge| {
                seen.push(edge);
                std::ops::ControlFlow::Continue(())
            })
            .expect("export");

        assert_eq!(seen.len(), members.len(), "one visit per membership");
        for member in &members {
            assert!(
                seen.iter()
                    .any(|e| e.group_id == group.id && &e.member == member),
                "the membership of {member:?} must be visited"
            );
        }
    }

    /// A read view reads the RBAC rows of the storage that it is given (the
    /// follower-read path of a cluster node).
    #[test]
    fn a_read_view_reads_the_rows_of_its_storage() {
        let tmp = tempfile::tempdir().expect("tmp");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
        let engine = EmbeddedRbacEngine::new(Arc::clone(&storage), clock);
        let realm = RealmId::generate();
        let role = mk_role(&engine, &realm, "viewer", "docs.read");

        let view = engine
            .read_view(Arc::clone(&storage))
            .expect("the RBAC engine has a read view");

        let read = view.get_role(&realm, &role).expect("get role");
        assert_eq!(read.map(|r| r.id), Some(role), "the view reads the role");
    }

    #[test]
    fn a_missing_scope_row_reads_as_missing() {
        let (engine, realm) = mk_engine();
        assert_eq!(
            engine
                .scope_permissions(&realm, "nosuch:bundle")
                .expect("lookup"),
            ScopeLookup::Missing,
            "a missing row is not an empty bundle, which every user would satisfy"
        );
    }

    /// A [`StorageEngine`] decorator that counts read operations (`get`,
    /// `scan`) so tests can prove the resolution decision cache actually
    /// avoids re-hitting storage on a hit. All writes and defaults delegate to
    /// the inner engine.
    struct CountingStorage {
        inner: Arc<dyn StorageEngine>,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl CountingStorage {
        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl StorageEngine for CountingStorage {
        fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.get(realm_id, key)
        }
        fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
            self.inner.put(realm_id, key, value)
        }
        fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
            self.inner.delete(realm_id, key)
        }
        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<crate::storage::ScanEntry>, StorageError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.scan(realm_id, start, end)
        }
        fn put_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<(), StorageError> {
            self.inner.put_batch(realm_id, entries)
        }

        fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
            self.inner.list_realms()
        }

        fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
            self.inner.begin_snapshot_restore(snapshot_id)
        }

        fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
            self.inner.complete_snapshot_restore()
        }
    }

    fn mk_counting_engine() -> (EmbeddedRbacEngine, Arc<CountingStorage>, RealmId) {
        let tmp = tempfile::tempdir().expect("tmp");
        let inner = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let _ = tmp.keep(); // not mem::forget: LeakSanitizer reports the path
        let counting = Arc::new(CountingStorage {
            inner,
            reads: std::sync::atomic::AtomicUsize::new(0),
        });
        let storage = counting.clone() as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
        (
            EmbeddedRbacEngine::new(storage, clock),
            counting,
            RealmId::generate(),
        )
    }

    fn assign(engine: &EmbeddedRbacEngine, realm: &RealmId, user: &UserId, role_id: &RoleId) {
        engine
            .assign_role(
                realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role_id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");
    }

    fn mk_role(engine: &EmbeddedRbacEngine, realm: &RealmId, name: &str, p: &str) -> RoleId {
        engine
            .create_role(
                realm,
                &CreateRoleRequest {
                    name: name.to_string(),
                    description: None,
                    permissions: vec![perm(p)],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create role")
            .id
    }

    // HEA-1770: the decision cache must (1) memoize repeated identical
    // resolutions so a hit performs zero storage reads, and (2) invalidate on
    // mutation so a re-issued token never carries a stale (pre-mutation)
    // permission set — a stale read here is a privilege-escalation bug.
    #[test]
    fn resolution_cache_memoizes_and_invalidates_on_mutation() {
        let (engine, storage, realm) = mk_counting_engine();
        engine.seed_realm(&realm).expect("seed");
        let user = UserId::generate();
        let role1 = mk_role(&engine, &realm, "viewer", "docs.view");
        assign(&engine, &realm, &user, &role1);

        // First resolution is a cache miss → touches storage.
        let r1 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(r1.permissions.contains(&perm("docs.view")));
        let after_first = storage.reads();
        assert!(after_first > 0, "first resolve must read storage");

        // Second identical resolution is a hit → zero additional reads.
        let r2 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert_eq!(r2, r1);
        assert_eq!(
            storage.reads(),
            after_first,
            "cache hit must not touch storage"
        );

        // Mutation must invalidate: grant a second permission via a new role.
        let role2 = mk_role(&engine, &realm, "editor", "docs.edit");
        assign(&engine, &realm, &user, &role2);

        let before_third = storage.reads();
        let r3 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(
            storage.reads() > before_third,
            "post-mutation resolve must re-read storage (cache invalidated)"
        );
        assert!(
            r3.permissions.contains(&perm("docs.edit")),
            "resolution after mutation must reflect the new grant (no stale cache)"
        );
        assert!(r3.permissions.contains(&perm("docs.view")));
    }

    // Guards the invalidation path specifically for direct user-permission
    // revocation (a different mutation family than role assignment).
    #[test]
    fn resolution_cache_invalidates_on_permission_revoke() {
        let (engine, _storage, realm) = mk_counting_engine();
        engine.seed_realm(&realm).expect("seed");
        let user = UserId::generate();
        let grant = UserPermissionGrant {
            realm_id: realm.clone(),
            user_id: user.clone(),
            permission: perm("billing.read"),
            scope: Scope::Realm,
            granted_at: Timestamp::from_micros(1),
            granted_by: None,
        };
        engine.grant_user_permission(&realm, &grant).expect("grant");

        let r1 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(r1.permissions.contains(&perm("billing.read")));

        engine
            .revoke_user_permission(&realm, &user, &perm("billing.read"), &Scope::Realm)
            .expect("revoke");

        let r2 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(
            !r2.permissions.contains(&perm("billing.read")),
            "revoked permission must not survive in a cached resolution"
        );
    }

    // HEA-1906 (concurrency regression): the resolution decision cache is now
    // sharded and lock-free. Many threads resolving the same subject concurrently
    // with a writer that grants-then-revokes must (1) never panic/deadlock/error
    // and (2) never lose an invalidation — once the writer settles on a final
    // state, every subsequent resolve must reflect it (no stale hit). A lost
    // invalidation here is privilege escalation, so this pins the security
    // invariant the sharding must preserve.
    #[test]
    fn concurrent_resolves_under_mutation_never_go_stale() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        let (engine, _storage, realm) = mk_counting_engine();
        engine.seed_realm(&realm).expect("seed");
        let engine = Arc::new(engine);
        let user = UserId::generate();

        let readers = 8;
        let barrier = Arc::new(Barrier::new(readers + 1));
        let stop = Arc::new(AtomicBool::new(false));

        let handles: Vec<_> = (0..readers)
            .map(|_| {
                let engine = Arc::clone(&engine);
                let realm = realm.clone();
                let user = user.clone();
                let barrier = Arc::clone(&barrier);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    barrier.wait();
                    while !stop.load(Ordering::Relaxed) {
                        // Every resolve must succeed and be internally consistent;
                        // a torn read from the sharded cache would surface here.
                        let r = engine
                            .resolve_permissions(&user, &realm, None, None)
                            .expect("concurrent resolve must not error");
                        // The set is always well-formed regardless of the racing
                        // grant/revoke: it either contains the permission or not.
                        let _ = r.permissions.contains(&perm("live.edit"));
                    }
                })
            })
            .collect();

        // Writer: repeatedly grant then revoke while readers hammer the cache.
        barrier.wait();
        let grant = UserPermissionGrant {
            realm_id: realm.clone(),
            user_id: user.clone(),
            permission: perm("live.edit"),
            scope: Scope::Realm,
            granted_at: Timestamp::from_micros(1),
            granted_by: None,
        };
        for _ in 0..200 {
            engine.grant_user_permission(&realm, &grant).expect("grant");
            engine
                .revoke_user_permission(&realm, &user, &perm("live.edit"), &Scope::Realm)
                .expect("revoke");
        }
        stop.store(true, Ordering::Relaxed);
        for h in handles {
            h.join().expect("reader thread panicked");
        }

        // Settle on a known final state: grant, and assert every resolve now sees
        // it (invalidation on the grant reached the sharded cache).
        engine.grant_user_permission(&realm, &grant).expect("grant");
        let settled = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(
            settled.permissions.contains(&perm("live.edit")),
            "post-settle grant must be visible (no lost invalidation)"
        );

        // Now revoke and assert the cache does not serve the stale grant.
        engine
            .revoke_user_permission(&realm, &user, &perm("live.edit"), &Scope::Realm)
            .expect("revoke");
        let after_revoke = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(
            !after_revoke.permissions.contains(&perm("live.edit")),
            "post-settle revoke must invalidate — a stale hit is privilege escalation"
        );
    }

    // HEA-1777 (Critical): removing a user from a group must invalidate the
    // resolution cache. Group membership is a primary grant mechanism and
    // removal reduces privilege — a stale cache here re-issues tokens carrying
    // the removed group's permissions, a silent deprovisioning failure.
    #[test]
    fn resolution_cache_invalidates_on_group_member_removal() {
        let (engine, _storage, realm) = mk_counting_engine();
        engine.seed_realm(&realm).expect("seed");
        let user = UserId::generate();

        // Role granting docs.view, bound to a group the user belongs to.
        let role = mk_role(&engine, &realm, "viewer", "docs.view");
        let group = engine
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "Docs Viewers".to_string(),
                    slug: "docs-viewers".to_string(),
                    description: None,
                },
            )
            .expect("create group");
        engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::Group(group.id.clone()),
                    role_id: role,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role to group");
        let member = GroupMember::User(user.clone());
        engine
            .add_group_member(&realm, &group.id, &member)
            .expect("add group member");

        // Resolve caches the full set including the group-granted permission.
        let r1 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(r1.permissions.contains(&perm("docs.view")));

        // Remove the user from the group — the group's grant must disappear.
        engine
            .remove_group_member(&realm, &group.id, &member)
            .expect("remove group member");

        let r2 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(
            !r2.permissions.contains(&perm("docs.view")),
            "group-granted permission must not survive removal in a cached resolution"
        );
    }

    // HEA-1777 (Medium): a direct user-permission grant must invalidate the
    // resolution cache so the new grant appears in freshly issued tokens
    // (fail-closed today, but a real correctness defect).
    #[test]
    fn resolution_cache_invalidates_on_direct_grant() {
        let (engine, _storage, realm) = mk_counting_engine();
        engine.seed_realm(&realm).expect("seed");
        let user = UserId::generate();

        // Prime the cache with the empty set.
        let r1 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(!r1.permissions.contains(&perm("billing.read")));

        let grant = UserPermissionGrant {
            realm_id: realm.clone(),
            user_id: user.clone(),
            permission: perm("billing.read"),
            scope: Scope::Realm,
            granted_at: Timestamp::from_micros(1),
            granted_by: None,
        };
        engine.grant_user_permission(&realm, &grant).expect("grant");

        let r2 = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        assert!(
            r2.permissions.contains(&perm("billing.read")),
            "direct grant must invalidate the cache and appear in a fresh resolution"
        );
    }

    #[test]
    fn create_and_get_role_roundtrip() {
        let (engine, realm) = mk_engine();
        let role = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "docs.viewer".to_string(),
                    description: Some("read docs".to_string()),
                    permissions: vec![perm("docs.view")],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create");
        let fetched = RbacEngine::get_role(&engine, &realm, &role.id)
            .expect("get")
            .expect("some");
        assert_eq!(fetched.id, role.id);
        assert_eq!(fetched.name, "docs.viewer");

        let by_name = engine
            .get_role_by_name(&realm, "docs.viewer")
            .expect("get by name")
            .expect("some");
        assert_eq!(by_name.id, role.id);
    }

    #[test]
    fn duplicate_role_name_rejected() {
        let (engine, realm) = mk_engine();
        engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "r".to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("first");
        let result = engine.create_role(
            &realm,
            &CreateRoleRequest {
                name: "r".to_string(),
                description: None,
                permissions: vec![],
                parent_roles: vec![],
                ..Default::default()
            },
        );
        match result {
            Err(RbacError::DuplicateRoleName) => {}
            other => panic!("expected DuplicateRoleName, got {other:?}"),
        }
    }

    #[test]
    fn reserved_namespace_rejected_for_operator_role() {
        // Per openspec/specs/custom-permissions/spec.md the global namespace is `hearth.*` —
        // operator-created roles may not include it directly.
        let (engine, realm) = mk_engine();
        let result = engine.create_role(
            &realm,
            &CreateRoleRequest {
                name: "evil".to_string(),
                description: None,
                permissions: vec![perm("hearth.admin")],
                parent_roles: vec![],
                ..Default::default()
            },
        );
        match result {
            Err(RbacError::ReservedNamespace { permission }) => {
                assert_eq!(permission, "hearth.admin");
            }
            other => panic!("expected ReservedNamespace, got {other:?}"),
        }
    }

    #[test]
    fn create_group_and_membership() {
        let (engine, realm) = mk_engine();
        let g = engine
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "Engineering".to_string(),
                    slug: "eng".to_string(),
                    description: None,
                },
            )
            .expect("create group");
        let user = UserId::generate();
        engine
            .add_group_member(&realm, &g.id, &GroupMember::User(user.clone()))
            .expect("add member");

        let page = engine
            .list_group_members(&realm, &g.id, None, 100)
            .expect("list");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0], GroupMember::User(user));
    }

    #[test]
    fn duplicate_slug_rejected() {
        let (engine, realm) = mk_engine();
        engine
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "A".to_string(),
                    slug: "slug".to_string(),
                    description: None,
                },
            )
            .expect("first");
        let result = engine.create_group(
            &realm,
            &CreateGroupRequest {
                name: "B".to_string(),
                slug: "slug".to_string(),
                description: None,
            },
        );
        match result {
            Err(RbacError::DuplicateGroupSlug) => {}
            other => panic!("expected DuplicateGroupSlug, got {other:?}"),
        }
    }

    #[test]
    fn group_cycle_rejected_at_write_time() {
        let (engine, realm) = mk_engine();
        let a = engine
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "A".to_string(),
                    slug: "a".to_string(),
                    description: None,
                },
            )
            .expect("a");
        let b = engine
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "B".to_string(),
                    slug: "b".to_string(),
                    description: None,
                },
            )
            .expect("b");
        // A contains B.
        engine
            .add_group_member(&realm, &a.id, &GroupMember::Group(b.id.clone()))
            .expect("add b to a");
        // Adding A to B would create a cycle.
        let result = engine.add_group_member(&realm, &b.id, &GroupMember::Group(a.id.clone()));
        match result {
            Err(RbacError::CycleDetected {
                kind: CycleKind::GroupMembership,
                ..
            }) => {}
            other => panic!("expected group cycle, got {other:?}"),
        }
    }

    #[test]
    fn role_parent_cycle_rejected_at_update_time() {
        let (engine, realm) = mk_engine();
        let a = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "a".to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("a");
        let b = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "b".to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![a.id.clone()],
                    ..Default::default()
                },
            )
            .expect("b with parent a");
        // Now attempt to make A a child of B → cycle.
        let result = engine.update_role(
            &realm,
            &a.id,
            &UpdateRoleRequest {
                parent_roles: Some(vec![b.id.clone()]),
                ..UpdateRoleRequest::default()
            },
        );
        match result {
            Err(RbacError::CycleDetected {
                kind: CycleKind::RoleComposition,
                ..
            }) => {}
            other => panic!("expected role cycle, got {other:?}"),
        }
    }

    #[test]
    fn assign_and_unassign_role_to_user() {
        let (engine, realm) = mk_engine();
        let role = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "r".to_string(),
                    description: None,
                    permissions: vec![perm("docs.view")],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("r");
        let user = UserId::generate();
        let a = engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");

        let list = engine.list_user_assignments(&realm, &user).expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, a.id);

        engine.unassign_role(&realm, &a.id).expect("unassign");
        let list = engine.list_user_assignments(&realm, &user).expect("list");
        assert_eq!(list, [] as [crate::rbac::types::RoleAssignment; 0]);
    }

    #[test]
    fn resolve_permissions_through_engine_returns_union() {
        let (engine, realm) = mk_engine();
        let r1 = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "r1".to_string(),
                    description: None,
                    permissions: vec![perm("docs.view"), perm("docs.edit")],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("r1");
        let user = UserId::generate();
        engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: r1.id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");

        let resolved = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        let names: Vec<&str> = resolved
            .permissions
            .iter()
            .map(Permission::as_str)
            .collect();
        assert!(names.contains(&"docs.view"));
        assert!(names.contains(&"docs.edit"));
        assert_eq!(resolved.permissions.len(), 2);
    }

    #[test]
    fn resolve_is_realm_isolated() {
        let (engine, realm_a) = mk_engine();
        let realm_b = RealmId::generate();
        let r_a = engine
            .create_role(
                &realm_a,
                &CreateRoleRequest {
                    name: "only_in_a".to_string(),
                    description: None,
                    permissions: vec![perm("a.only")],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("r");
        let user = UserId::generate();
        engine
            .assign_role(
                &realm_a,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: r_a.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");

        // Resolve in OTHER realm — must be empty.
        let resolved = engine
            .resolve_permissions(&user, &realm_b, None, None)
            .expect("resolve b");
        assert_eq!(
            resolved.permissions,
            [] as [crate::rbac::types::Permission; 0]
        );
        assert_eq!(resolved.roles, [] as [std::string::String; 0]);
    }

    #[test]
    fn seed_realm_runs_and_is_idempotent() {
        let (engine, realm) = mk_engine();
        engine.seed_realm(&realm).expect("seed 1");
        let first = engine
            .get_role_by_name(&realm, "realm.admin")
            .expect("get")
            .expect("some");
        engine.seed_realm(&realm).expect("seed 2");
        let second = engine
            .get_role_by_name(&realm, "realm.admin")
            .expect("get")
            .expect("some");
        assert_eq!(first.id, second.id);
    }

    #[test]
    fn seeded_realm_admin_resolves_with_hearth_admin() {
        let (engine, realm) = mk_engine();
        engine.seed_realm(&realm).expect("seed");
        let role = engine
            .get_role_by_name(&realm, "realm.admin")
            .expect("get")
            .expect("some");

        let user = UserId::generate();
        engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");

        let resolved = engine
            .resolve_permissions(&user, &realm, None, None)
            .expect("resolve");
        let names: Vec<&str> = resolved
            .permissions
            .iter()
            .map(Permission::as_str)
            .collect();
        assert!(names.contains(&"hearth.admin"));
        assert!(names.contains(&"realm.admin"));
    }

    #[test]
    fn list_role_members_returns_assigned_subjects() {
        let (engine, realm) = mk_engine();
        let role = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "r".to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("r");
        let user = UserId::generate();
        engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");

        let page = engine
            .list_role_members(&realm, &role.id, None, 100)
            .expect("list");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0], RoleSubject::User(user));
    }

    #[test]
    fn delete_role_removes_name_index() {
        let (engine, realm) = mk_engine();
        let r = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "tmp".to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("r");
        RbacEngine::delete_role(&engine, &realm, &r.id, false).expect("delete");
        assert!(RbacEngine::get_role(&engine, &realm, &r.id)
            .expect("get")
            .is_none());
        assert!(RbacEngine::get_role_by_name(&engine, &realm, "tmp")
            .expect("get by name")
            .is_none());
    }

    #[test]
    fn delete_group_cascades_members_and_assignments() {
        let (engine, realm) = mk_engine();
        let g = engine
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "G".to_string(),
                    slug: "g".to_string(),
                    description: None,
                },
            )
            .expect("g");
        let user = UserId::generate();
        engine
            .add_group_member(&realm, &g.id, &GroupMember::User(user))
            .expect("add");
        let role = engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "r".to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("r");
        engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::Group(g.id.clone()),
                    role_id: role.id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign to group");

        engine.delete_group(&realm, &g.id).expect("delete");
        assert!(engine.get_group(&realm, &g.id).expect("get").is_none());
        assert_eq!(
            engine
                .list_group_members(&realm, &g.id, None, 100)
                .expect("list")
                .items,
            [] as [crate::rbac::types::GroupMember; 0]
        );
        assert_eq!(
            engine
                .list_group_assignments(&realm, &g.id)
                .expect("list asgn"),
            [] as [crate::rbac::types::RoleAssignment; 0]
        );
    }

    /// `list_additional_role_holders` finds a role's extra-role holders in
    /// every organization, once each, matches the role name exactly, and
    /// honours its limit (GA sweep 4: the role-change ceiling reads it).
    #[test]
    fn list_additional_role_holders_spans_orgs_and_dedups() {
        let (e, realm) = mk_engine();
        e.seed_realm(&realm).expect("seed");
        let (org1, org2) = (
            OrganizationId::new(uuid::Uuid::new_v4()),
            OrganizationId::new(uuid::Uuid::new_v4()),
        );
        let (a, b, c) = (UserId::generate(), UserId::generate(), UserId::generate());
        for (org, user, role) in [
            (&org1, &a, "realm.admin"),
            (&org2, &a, "realm.admin"),
            (&org2, &b, "realm.admin"),
            (&org1, &c, "realm.member"),
        ] {
            e.add_additional_role(&realm, org, user, role, None)
                .expect("extra role");
        }

        let mut admins = e
            .list_additional_role_holders(&realm, &["realm.admin"], 10)
            .expect("list");
        admins.sort_by_key(|u| *u.as_uuid());
        let mut expected = vec![a.clone(), b.clone()];
        expected.sort_by_key(|u| *u.as_uuid());
        assert_eq!(admins, expected, "each holder once, across orgs");
        assert_eq!(
            e.list_additional_role_holders(&realm, &["realm.member"], 10)
                .expect("list"),
            vec![c],
        );
        assert_eq!(
            e.list_additional_role_holders(&realm, &["realm"], 10)
                .expect("list"),
            [] as [crate::core::UserId; 0]
        );
        assert_eq!(
            e.list_additional_role_holders(&realm, &["realm.admin"], 1)
                .expect("list")
                .len(),
            1,
            "the limit caps the result"
        );
    }

    /// `list_permission_grantees` finds direct grants of the named
    /// permissions at every scope, once per user, and nothing else.
    #[test]
    fn list_permission_grantees_spans_scopes_and_filters_permissions() {
        let (e, realm) = mk_engine();
        let org = OrganizationId::new(uuid::Uuid::new_v4());
        let (a, b, c) = (UserId::generate(), UserId::generate(), UserId::generate());
        for (user, permission, scope) in [
            (&a, "hearth.admin", Scope::Realm),
            (
                &a,
                "hearth.admin",
                Scope::Org {
                    org_id: org.clone(),
                },
            ),
            (
                &b,
                "hearth.users.admin",
                Scope::Org {
                    org_id: org.clone(),
                },
            ),
            (&c, "docs.read", Scope::Realm),
        ] {
            e.seed_user_permission_unchecked(
                &realm,
                &UserPermissionGrant {
                    realm_id: realm.clone(),
                    user_id: user.clone(),
                    permission: perm(permission),
                    scope,
                    granted_at: Timestamp::from_micros(1),
                    granted_by: None,
                },
            )
            .expect("grant");
        }

        let mut found = e
            .list_permission_grantees(&realm, &["hearth.admin", "hearth.users.admin"], 10)
            .expect("list");
        found.sort_by_key(|u| *u.as_uuid());
        let mut expected = vec![a, b];
        expected.sort_by_key(|u| *u.as_uuid());
        assert_eq!(found, expected);
        assert_eq!(
            e.list_permission_grantees(&realm, &["hearth.clients.admin"], 10)
                .expect("list"),
            [] as [crate::core::UserId; 0]
        );
    }

    /// An [`SvBumper`] that holds the RBAC engine it is given to, as the
    /// identity engine does in the server.
    struct HoldsTheRbacEngine {
        _engine: Arc<EmbeddedRbacEngine>,
    }
    impl SvBumper for HoldsTheRbacEngine {
        fn bump_user_sessions(&self, _realm_id: &RealmId, _user_id: &UserId) {}
    }

    #[test]
    fn the_sv_bumper_does_not_keep_the_engines_alive() {
        let (engine, _realm) = mk_engine();
        let engine = Arc::new(engine);
        let bumper = Arc::new(HoldsTheRbacEngine {
            _engine: Arc::clone(&engine),
        });
        engine.init_sv_bumper(Arc::clone(&bumper) as Arc<dyn SvBumper>);
        let rbac = Arc::downgrade(&engine);
        drop(engine);
        drop(bumper);
        assert!(
            rbac.upgrade().is_none(),
            "the bumper and the RBAC engine hold each other, so neither is ever freed"
        );
    }

    #[test]
    fn a_bump_reaches_the_bumper_while_it_lives() {
        struct Counts(std::sync::atomic::AtomicUsize);
        impl SvBumper for Counts {
            fn bump_user_sessions(&self, _realm_id: &RealmId, _user_id: &UserId) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let (engine, realm) = mk_engine();
        let counts = Arc::new(Counts(std::sync::atomic::AtomicUsize::new(0)));
        engine.init_sv_bumper(Arc::clone(&counts) as Arc<dyn SvBumper>);
        engine.bump_sv_for_user(&realm, &UserId::generate());
        assert_eq!(counts.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
