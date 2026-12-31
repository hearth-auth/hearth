use crate::core::LockUnpoisoned;
use std::sync::Mutex;
use std::time::Duration;

use axum::response::IntoResponse as _;

use crate::core::{rate_limit_key_str, ClientId, ExpiringMap, RealmId, UserId};
use crate::rbac::Watched;
use crate::storage::WriteTrace;

pub const LIMITER_CAPACITY: usize = 100_000;

pub const ADMIN_RATE_LIMIT: u32 = 100;

pub const ADMIN_RATE_WINDOW_MICROS: i64 = 60 * 1_000_000;

#[derive(Debug, Clone)]
struct RateTracker {
    count: u32,
    window_start_micros: i64,
}

type TrackerMap = ExpiringMap<String, RateTracker, i64>;

fn tracker_map(window_micros: i64) -> Mutex<TrackerMap> {
    let sweep = Duration::from_micros(u64::try_from(window_micros).unwrap_or(1).max(1));
    Mutex::new(ExpiringMap::new(LIMITER_CAPACITY, sweep))
}

fn count_request(
    trackers: &Mutex<TrackerMap>,
    key: String,
    now_micros: i64,
    window_micros: i64,
) -> (u32, i64) {
    trackers.lock_unpoisoned().upsert(
        key,
        now_micros,
        || RateTracker {
            count: 0,
            window_start_micros: now_micros,
        },
        |tracker| {
            if now_micros - tracker.window_start_micros >= window_micros {
                tracker.count = 0;
                tracker.window_start_micros = now_micros;
            }
            tracker.count = tracker.count.saturating_add(1);
            (
                (tracker.count, tracker.window_start_micros),
                tracker.window_start_micros.saturating_add(window_micros),
            )
        },
    )
}

#[derive(Debug)]
pub struct AdminRateLimiter {
    trackers: Mutex<TrackerMap>,
    limit: u32,
}

impl Default for AdminRateLimiter {
    fn default() -> Self {
        Self::with_limit(ADMIN_RATE_LIMIT)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum RateLimitOutcome {
    Allowed,
    Exceeded,
}

impl AdminRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn disabled() -> Self {
        Self::with_limit(0)
    }

    #[must_use]
    pub fn with_limit(limit: u32) -> Self {
        Self {
            trackers: tracker_map(ADMIN_RATE_WINDOW_MICROS),
            limit,
        }
    }

    pub fn check(&self, user_id: &UserId, now_micros: i64) -> RateLimitOutcome {
        if self.limit == 0 {
            return RateLimitOutcome::Allowed;
        }
        let key = user_id.as_uuid().to_string();
        let (count, _) = count_request(&self.trackers, key, now_micros, ADMIN_RATE_WINDOW_MICROS);
        if count > self.limit {
            RateLimitOutcome::Exceeded
        } else {
            RateLimitOutcome::Allowed
        }
    }
}

pub const TOKEN_RATE_LIMIT: u32 = 200;

pub const TOKEN_RATE_WINDOW_MICROS: i64 = 60 * 1_000_000;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum TokenRateLimitOutcome {
    Allowed,
    Exceeded { retry_after_secs: u32 },
}

pub const EXPORT_RATE_LIMIT: u32 = 10;

pub const EXPORT_RATE_WINDOW_MICROS: i64 = 3_600 * 1_000_000;

#[derive(Debug)]
pub struct ExportRateLimiter {
    trackers: Mutex<TrackerMap>,
    limit: u32,
}

impl Default for ExportRateLimiter {
    fn default() -> Self {
        Self::with_limit(EXPORT_RATE_LIMIT)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ExportRateLimitOutcome {
    Allowed,
    Exceeded,
}

impl ExportRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn disabled() -> Self {
        Self::with_limit(0)
    }

    #[must_use]
    pub fn with_limit(limit: u32) -> Self {
        Self {
            trackers: tracker_map(EXPORT_RATE_WINDOW_MICROS),
            limit,
        }
    }

    pub fn check(&self, user_id: &UserId, now_micros: i64) -> ExportRateLimitOutcome {
        if self.limit == 0 {
            return ExportRateLimitOutcome::Allowed;
        }
        let key = user_id.as_uuid().to_string();
        let (count, _) = count_request(&self.trackers, key, now_micros, EXPORT_RATE_WINDOW_MICROS);
        if count > self.limit {
            ExportRateLimitOutcome::Exceeded
        } else {
            ExportRateLimitOutcome::Allowed
        }
    }
}

#[derive(Debug)]
pub struct TokenRateLimiter {
    trackers: Mutex<TrackerMap>,
    limit: u32,
}

impl Default for TokenRateLimiter {
    fn default() -> Self {
        Self::with_limit(TOKEN_RATE_LIMIT)
    }
}

fn exceeded(window_start_micros: i64, now_micros: i64) -> TokenRateLimitOutcome {
    let remaining_micros = TOKEN_RATE_WINDOW_MICROS - (now_micros - window_start_micros);
    TokenRateLimitOutcome::Exceeded {
        retry_after_secs: u32::try_from((remaining_micros + 999_999) / 1_000_000).unwrap_or(60),
    }
}

impl TokenRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn disabled() -> Self {
        Self::with_limit(0)
    }

    #[must_use]
    pub fn with_limit(limit: u32) -> Self {
        Self {
            trackers: tracker_map(TOKEN_RATE_WINDOW_MICROS),
            limit,
        }
    }

    pub fn check(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        now_micros: i64,
    ) -> TokenRateLimitOutcome {
        self.check_bucket(realm_id, &client_id.as_uuid().to_string(), now_micros)
    }

    pub fn give_back(&self, realm_id: &RealmId, bucket: &str) {
        let key = format!("{}:{}", realm_id.as_uuid(), bucket);
        let mut trackers = self.trackers.lock_unpoisoned();
        if let Some(tracker) = trackers.get_mut(&key) {
            tracker.count = tracker.count.saturating_sub(1);
        }
    }

    #[must_use]
    pub fn anonymous_ip_bucket(client_ip: &str) -> String {
        format!("ip:{}", rate_limit_key_str(client_ip))
    }

    pub fn check_bucket(
        &self,
        realm_id: &RealmId,
        bucket: &str,
        now_micros: i64,
    ) -> TokenRateLimitOutcome {
        if self.limit == 0 {
            return TokenRateLimitOutcome::Allowed;
        }
        let key = format!("{}:{}", realm_id.as_uuid(), bucket);
        let (count, window_start_micros) =
            count_request(&self.trackers, key, now_micros, TOKEN_RATE_WINDOW_MICROS);
        if count > self.limit {
            exceeded(window_start_micros, now_micros)
        } else {
            TokenRateLimitOutcome::Allowed
        }
    }
}

pub const JWKS_RATE_LIMIT_PER_SEC: u32 = 60;

pub const JWKS_RATE_WINDOW_MICROS: i64 = 1_000_000;

#[derive(Debug)]
pub struct JwksRateLimiter {
    rps_limit: u32,
    trackers: Mutex<TrackerMap>,
}

impl Default for JwksRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksRateLimiter {
    pub fn new() -> Self {
        Self::with_rps_limit(JWKS_RATE_LIMIT_PER_SEC)
    }

    pub fn disabled() -> Self {
        Self::with_rps_limit(0)
    }

    pub fn with_rps_limit(rps_limit: u32) -> Self {
        Self {
            rps_limit,
            trackers: tracker_map(JWKS_RATE_WINDOW_MICROS),
        }
    }

    pub fn check(&self, ip: &str, now_micros: i64) -> bool {
        if self.rps_limit == 0 {
            return true;
        }
        let (count, _) = count_request(
            &self.trackers,
            rate_limit_key_str(ip),
            now_micros,
            JWKS_RATE_WINDOW_MICROS,
        );
        count <= self.rps_limit
    }
}

pub const REALMS_ARE_YAML_MANAGED: &str =
    "Realms are managed via hearth.yaml. Remove this endpoint from your client.";

pub(crate) fn realms_are_yaml_managed() -> axum::response::Response {
    (
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        axum::Json(serde_json::json!({
            "error": "method_not_allowed",
            "message": REALMS_ARE_YAML_MANAGED
        })),
    )
        .into_response()
}

pub use crate::rbac::{is_admin_permission, ADMIN_PERMISSIONS, SUPERUSER_PERMISSION};

#[must_use]
pub fn grants_admin_permission(permissions: &[String], required: &str) -> bool {
    permissions
        .iter()
        .any(|p| p == SUPERUSER_PERMISSION || p == required)
}

#[must_use]
pub fn admin_ceiling_gap<'a, I>(actor: &[String], target: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    if actor.iter().any(|p| p == SUPERUSER_PERMISSION) {
        return None;
    }
    target
        .into_iter()
        .filter(|p| is_admin_permission(p))
        .find(|p| !actor.iter().any(|a| a == p))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserCeilingError {
    Exceeded,
    Unresolved,
}

const MAX_CEILING_ORGS: usize = 1_000;

const MAX_CEILING_USERS: usize = 10_000;

const MAX_CEILING_AFFECTED_USERS: usize = 100_000;

const CEILING_DIRECT_CHECKS: usize = 8;

const MAX_CEILING_RESOLUTIONS: usize = 50_000;

const MAX_CEILING_ROLES: usize = 10_000;

const CEILING_PAGE: usize = 200;

fn ceiling_unresolved(
    realm_id: &RealmId,
    what: &str,
    e: &dyn std::fmt::Display,
) -> UserCeilingError {
    tracing::warn!(
        realm_id = %realm_id,
        error = %e,
        "admin ceiling could not resolve {what}; refusing"
    );
    UserCeilingError::Unresolved
}

fn ceiling_too_large(realm_id: &RealmId, what: &str) -> UserCeilingError {
    tracing::warn!(
        realm_id = %realm_id,
        "admin ceiling: {what} exceeds the check's bound; refusing"
    );
    UserCeilingError::Unresolved
}

const STEP_ATTEMPTS: usize = 16;

pub(crate) async fn check_and_write<T, F: std::future::Future<Output = T>>(
    step: impl Fn() -> F,
) -> Result<T, UserCeilingError> {
    for _ in 0..STEP_ATTEMPTS {
        if let Some(answer) = WriteTrace::in_one_step(step()).await {
            return Ok(answer);
        }
    }
    tracing::warn!("admin ceiling: admin rights changed in each attempt; refusing");
    Err(UserCeilingError::Unresolved)
}

pub(crate) fn write_only_while(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    unchanged: Watched<'_>,
) -> Result<(), UserCeilingError> {
    let row = rbac
        .row_to_watch(realm_id, unchanged)
        .map_err(|e| ceiling_unresolved(realm_id, "the rows it depends on", &e))?;
    WriteTrace::next_write_only_while(realm_id, row);
    Ok(())
}

pub async fn check_user_admin_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    target: &UserId,
    actor_permissions: &[String],
) -> Result<(), UserCeilingError> {
    if is_superuser(actor_permissions) {
        return Ok(());
    }
    write_only_while(rbac, realm_id, Watched::AdminRights)?;
    let mut budget = usize::MAX;
    user_ceiling(
        identity,
        rbac,
        realm_id,
        target,
        actor_permissions,
        None,
        &mut budget,
    )
    .await
}

pub(crate) fn is_superuser(actor_permissions: &[String]) -> bool {
    actor_permissions.iter().any(|p| p == SUPERUSER_PERMISSION)
}

async fn user_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    target: &UserId,
    actor_permissions: &[String],
    addition: Option<&RoleAddition>,
    budget: &mut usize,
) -> Result<(), UserCeilingError> {
    let mut refuse = addition.is_none();
    let held = target_admin_permissions(identity, rbac, realm_id, target, budget, &mut |held| {
        refuse |= addition.is_some_and(|a| a.exceeds_a_token(held));
    })
    .await?;
    if !refuse {
        return Ok(());
    }
    match admin_ceiling_gap(actor_permissions, held.iter().map(String::as_str)) {
        None => Ok(()),
        Some(missing) => {
            tracing::warn!(
                realm_id = %realm_id,
                missing_permission = missing,
                "user administration refused: the target holds an admin permission the actor lacks"
            );
            Err(UserCeilingError::Exceeded)
        }
    }
}

async fn target_admin_permissions(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    target: &UserId,
    budget: &mut usize,
    each: &mut (dyn FnMut(&crate::rbac::ResolvedPermissions) + Send),
) -> Result<std::collections::BTreeSet<String>, UserCeilingError> {
    let mut held = std::collections::BTreeSet::new();
    let mut collect = |org: Option<&crate::core::OrganizationId>| {
        if *budget == 0 {
            return Err(ceiling_too_large(realm_id, "the permission resolutions"));
        }
        *budget -= 1;
        let resolved = rbac
            .resolve_without(target, realm_id, org, None)
            .map_err(|e| ceiling_unresolved(realm_id, "the target's permissions", &e))?;
        each(&resolved);
        held.extend(
            resolved
                .permissions
                .iter()
                .map(crate::rbac::Permission::as_str)
                .filter(|p| is_admin_permission(p))
                .map(str::to_string),
        );
        Ok::<(), UserCeilingError>(())
    };
    collect(None)?;

    let mut orgs = std::collections::BTreeSet::new();
    let mut add = |org: crate::core::OrganizationId| {
        orgs.insert(org);
        if orgs.len() > MAX_CEILING_ORGS {
            return Err(ceiling_too_large(realm_id, "the target's organizations"));
        }
        Ok(())
    };
    let mut cursor: Option<String> = None;
    loop {
        let page = identity
            .list_user_organizations(realm_id, target, cursor.as_deref(), CEILING_PAGE)
            .await
            .map_err(|e| ceiling_unresolved(realm_id, "the target's organizations", &e))?;
        for membership in &page.items {
            add(membership.org_id().clone())?;
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    for org in rbac
        .list_user_org_contexts(realm_id, target)
        .map_err(|e| ceiling_unresolved(realm_id, "the target's org-scoped grants", &e))?
    {
        add(org)?;
    }
    for org in &orgs {
        collect(Some(org))?;
    }
    Ok(held)
}

#[derive(Default)]
struct RoleAddition {
    permissions: std::collections::BTreeSet<crate::rbac::Permission>,
    roles: std::collections::BTreeSet<String>,
}

impl RoleAddition {
    fn of(
        rbac: &dyn crate::rbac::RbacEngine,
        realm_id: &RealmId,
        role: &crate::rbac::Role,
        req: &crate::rbac::UpdateRoleRequest,
    ) -> Result<Option<Self>, crate::rbac::RbacError> {
        let before = Self::conferred(rbac, realm_id, &role.permissions, &role.parent_roles)?;
        let mut after = Self::conferred(
            rbac,
            realm_id,
            req.permissions.as_ref().unwrap_or(&role.permissions),
            req.parent_roles.as_ref().unwrap_or(&role.parent_roles),
        )?;
        after
            .permissions
            .retain(|p| !before.permissions.contains(p));
        after.roles.retain(|r| !before.roles.contains(r));
        let adds = !after.permissions.is_empty() || !after.roles.is_empty();
        Ok(adds.then_some(after))
    }

    fn conferred(
        rbac: &dyn crate::rbac::RbacEngine,
        realm_id: &RealmId,
        permissions: &[crate::rbac::Permission],
        parents: &[crate::rbac::RoleId],
    ) -> Result<Self, crate::rbac::RbacError> {
        let mut all = Self::default();
        all.permissions.extend(permissions.iter().cloned());
        let mut seen = std::collections::HashSet::new();
        let mut queue = parents.to_vec();
        while let Some(id) = queue.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let Some(role) = rbac.get_role(realm_id, &id)? else {
                continue;
            };
            if role.status == crate::rbac::RoleStatus::Archived {
                continue;
            }
            all.permissions.extend(role.permissions);
            all.roles.insert(role.name);
            queue.extend(role.parent_roles);
        }
        Ok(all)
    }

    fn exceeds_a_token(&self, held: &crate::rbac::ResolvedPermissions) -> bool {
        let mut permissions = self.permissions.clone();
        permissions.extend(held.permissions.iter().cloned());
        let mut roles = self.roles.clone();
        roles.extend(held.roles.iter().cloned());
        let permissions: Vec<_> = permissions.into_iter().collect();
        let roles: Vec<_> = roles.into_iter().collect();
        crate::rbac::enforce_token_caps(&permissions, &roles, &[]).is_err()
    }
}

struct CeilingWalk<'a> {
    identity: &'a crate::identity::IdentityFacade,
    rbac: &'a dyn crate::rbac::RbacEngine,
    realm_id: &'a RealmId,
    actor: &'a [String],
    addition: Option<RoleAddition>,
    users: std::collections::HashSet<UserId>,
    groups: std::collections::HashSet<crate::rbac::GroupId>,
    budget: usize,
    holders: Option<std::collections::HashSet<UserId>>,
}

impl<'a> CeilingWalk<'a> {
    fn new(
        identity: &'a crate::identity::IdentityFacade,
        rbac: &'a dyn crate::rbac::RbacEngine,
        realm_id: &'a RealmId,
        actor: &'a [String],
    ) -> Result<Self, UserCeilingError> {
        write_only_while(rbac, realm_id, Watched::AdminRights)?;
        Ok(Self {
            identity,
            rbac,
            realm_id,
            actor,
            addition: None,
            users: std::collections::HashSet::new(),
            groups: std::collections::HashSet::new(),
            budget: MAX_CEILING_RESOLUTIONS,
            holders: None,
        })
    }

    fn holds_nothing_admin(&mut self, user: &UserId) -> Result<bool, UserCeilingError> {
        if self.holders.is_none() {
            self.holders = Some(admin_holders(self.rbac, self.realm_id)?);
        }
        Ok(self.holders.as_ref().is_some_and(|h| !h.contains(user)))
    }

    async fn user(&mut self, user: &UserId) -> Result<(), UserCeilingError> {
        if !self.users.insert(user.clone()) {
            return Ok(());
        }
        if self.users.len() > MAX_CEILING_AFFECTED_USERS {
            return Err(ceiling_too_large(self.realm_id, "the affected users"));
        }
        let look_up_first = self.addition.is_some() || self.users.len() > CEILING_DIRECT_CHECKS;
        if look_up_first && self.holds_nothing_admin(user)? {
            return Ok(());
        }
        user_ceiling(
            self.identity,
            self.rbac,
            self.realm_id,
            user,
            self.actor,
            self.addition.as_ref(),
            &mut self.budget,
        )
        .await
    }

    async fn group(&mut self, group: &crate::rbac::GroupId) -> Result<(), UserCeilingError> {
        use crate::rbac::GroupMember;

        let mut queue = vec![group.clone()];
        while let Some(gid) = queue.pop() {
            if !self.groups.insert(gid.clone()) {
                continue;
            }
            write_only_while(self.rbac, self.realm_id, Watched::MembersOf(&gid))?;
            let mut cursor: Option<String> = None;
            loop {
                let page = self
                    .rbac
                    .list_group_members(self.realm_id, &gid, cursor.as_deref(), CEILING_PAGE)
                    .map_err(|e| ceiling_unresolved(self.realm_id, "the group's members", &e))?;
                for member in page.items {
                    match member {
                        GroupMember::User(user) => self.user(&user).await?,
                        GroupMember::Group(child) => queue.push(child),
                    }
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
        }
        Ok(())
    }
}

pub async fn check_group_admin_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    group: &crate::rbac::GroupId,
    actor_permissions: &[String],
) -> Result<(), UserCeilingError> {
    if is_superuser(actor_permissions) {
        return Ok(());
    }
    CeilingWalk::new(identity, rbac, realm_id, actor_permissions)?
        .group(group)
        .await
}

pub async fn check_users_admin_ceiling<'u>(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    users: impl IntoIterator<Item = &'u UserId>,
    actor_permissions: &[String],
) -> Result<(), UserCeilingError> {
    if is_superuser(actor_permissions) {
        return Ok(());
    }
    let mut walk = CeilingWalk::new(identity, rbac, realm_id, actor_permissions)?;
    for user in users {
        walk.user(user).await?;
    }
    Ok(())
}

pub async fn check_org_admin_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    org: &crate::core::OrganizationId,
    actor_permissions: &[String],
) -> Result<(), UserCeilingError> {
    if is_superuser(actor_permissions) {
        return Ok(());
    }
    let mut walk = CeilingWalk::new(identity, rbac, realm_id, actor_permissions)?;
    let members = identity
        .organization_as_stored(realm_id, org)
        .await
        .map_err(|e| ceiling_unresolved(realm_id, "the organization", &e))?;
    WriteTrace::next_write_only_while(realm_id, members);
    let mut cursor: Option<String> = None;
    loop {
        let page = identity
            .list_members(realm_id, org, cursor.as_deref(), CEILING_PAGE)
            .await
            .map_err(|e| ceiling_unresolved(realm_id, "the organization's members", &e))?;
        for membership in &page.items {
            walk.user(membership.user_id()).await?;
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub enum RoleChange<'a> {
    Delete,
    Update(&'a crate::rbac::UpdateRoleRequest),
}

pub async fn check_role_change_admin_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    role_id: &crate::rbac::RoleId,
    change: RoleChange<'_>,
    actor_permissions: &[String],
) -> Result<(), UserCeilingError> {
    use crate::rbac::RoleSubject;

    if is_superuser(actor_permissions) {
        return Ok(());
    }
    if let RoleChange::Update(req) = change {
        if req.name.is_none() && req.permissions.is_none() && req.parent_roles.is_none() {
            return Ok(());
        }
    }
    let mut walk = CeilingWalk::new(identity, rbac, realm_id, actor_permissions)?;
    let Some(role) = rbac
        .get_role(realm_id, role_id)
        .map_err(|e| ceiling_unresolved(realm_id, "the role", &e))?
    else {
        return Ok(());
    };
    if !role_change_removes_admin_permission(rbac, realm_id, &role, change)? {
        if let RoleChange::Update(req) = change {
            walk.addition = RoleAddition::of(rbac, realm_id, &role, req)
                .map_err(|e| ceiling_unresolved(realm_id, "the role's new definition", &e))?;
        }
        if walk.addition.is_none() {
            return Ok(());
        }
    }
    let roles = roles_inheriting_from(rbac, realm_id, &role)?;
    for (id, _) in &roles {
        write_only_while(rbac, realm_id, Watched::HoldersOf(id))?;
        let mut cursor: Option<String> = None;
        loop {
            let page = rbac
                .list_role_members(realm_id, id, cursor.as_deref(), CEILING_PAGE)
                .map_err(|e| ceiling_unresolved(realm_id, "the role's holders", &e))?;
            for subject in page.items {
                match subject {
                    RoleSubject::User(user) => walk.user(&user).await?,
                    RoleSubject::Group(group) => walk.group(&group).await?,
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }
    let names: Vec<&str> = roles.iter().map(|(_, name)| name.as_str()).collect();
    let extra = rbac
        .list_additional_role_holders(realm_id, &names, MAX_CEILING_AFFECTED_USERS + 1)
        .map_err(|e| ceiling_unresolved(realm_id, "the role's org holders", &e))?;
    for user in &extra {
        walk.user(user).await?;
    }
    Ok(())
}

fn role_change_removes_admin_permission(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    role: &crate::rbac::Role,
    change: RoleChange<'_>,
) -> Result<bool, UserCeilingError> {
    let current = rbac
        .resolve_role_permissions(realm_id, &role.id)
        .map_err(|e| ceiling_unresolved(realm_id, "the role's permissions", &e))?;
    let admin: Vec<&str> = current
        .iter()
        .map(crate::rbac::Permission::as_str)
        .filter(|p| is_admin_permission(p))
        .collect();
    if admin.is_empty() {
        return Ok(false);
    }
    let req = match change {
        RoleChange::Delete => return Ok(true),
        RoleChange::Update(req) => req,
    };
    if req.name.as_ref().is_some_and(|n| *n != role.name) {
        return Ok(true);
    }
    let mut after: std::collections::HashSet<String> = req
        .permissions
        .as_ref()
        .unwrap_or(&role.permissions)
        .iter()
        .map(|p| p.as_str().to_string())
        .collect();
    for parent in req.parent_roles.as_ref().unwrap_or(&role.parent_roles) {
        if let Ok(perms) = rbac.resolve_role_permissions(realm_id, parent) {
            after.extend(perms.iter().map(|p| p.as_str().to_string()));
        }
    }
    Ok(admin.iter().any(|p| !after.contains(*p)))
}

fn roles_inheriting_from(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    role: &crate::rbac::Role,
) -> Result<Vec<(crate::rbac::RoleId, String)>, UserCeilingError> {
    let all = all_roles(rbac, realm_id)?;
    Ok(inheriting(&all, vec![role]))
}

fn all_roles(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
) -> Result<Vec<crate::rbac::Role>, UserCeilingError> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = rbac
            .list_roles(realm_id, cursor.as_deref(), CEILING_PAGE)
            .map_err(|e| ceiling_unresolved(realm_id, "the realm's roles", &e))?;
        all.extend(page.items);
        if all.len() > MAX_CEILING_ROLES {
            return Err(ceiling_too_large(realm_id, "the realm's roles"));
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(all),
        }
    }
}

fn inheriting(
    all: &[crate::rbac::Role],
    seeds: Vec<&crate::rbac::Role>,
) -> Vec<(crate::rbac::RoleId, String)> {
    let mut affected: std::collections::HashSet<crate::rbac::RoleId> =
        seeds.iter().map(|r| r.id.clone()).collect();
    let mut out: Vec<_> = seeds
        .into_iter()
        .map(|r| (r.id.clone(), r.name.clone()))
        .collect();
    loop {
        let before = out.len();
        for r in all {
            if !affected.contains(&r.id) && r.parent_roles.iter().any(|p| affected.contains(p)) {
                affected.insert(r.id.clone());
                out.push((r.id.clone(), r.name.clone()));
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

pub(crate) const OWN_ADMIN: &str = "This would take away your own access as an administrator of \
     this server. Another administrator with hearth.admin has to do this.";

pub(crate) fn holds_admin_without(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    user: &UserId,
    removal: Option<&crate::rbac::AccessRemoval>,
) -> Result<bool, crate::rbac::RbacError> {
    let held = rbac.resolve_without(user, realm_id, None, removal)?;
    Ok(gives_admin(&held))
}

pub(crate) fn holds_admin(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    user: &UserId,
) -> bool {
    rbac.resolve_uncapped(user, realm_id, None)
        .is_ok_and(|held| gives_admin(&held))
}

pub(crate) fn may_export<'a>(mut permissions: impl Iterator<Item = &'a str>) -> bool {
    permissions.any(|p| p == "hearth.export")
}

fn gives_admin(held: &crate::rbac::ResolvedPermissions) -> bool {
    held.permissions
        .iter()
        .any(|p| p.as_str() == SUPERUSER_PERMISSION)
}

pub(crate) fn is_own_operator_account(realm_id: &RealmId, actor: &UserId, target: &UserId) -> bool {
    crate::identity::keys::is_system_realm(realm_id) && actor == target
}

pub(crate) fn admin_holders(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
) -> Result<std::collections::HashSet<UserId>, UserCeilingError> {
    use crate::rbac::{GroupMember, RoleSubject};

    let all = all_roles(rbac, realm_id)?;
    let seeds: Vec<&crate::rbac::Role> = all
        .iter()
        .filter(|r| {
            r.permissions
                .iter()
                .any(|p| is_admin_permission(p.as_str()))
        })
        .collect();
    let admin_roles = inheriting(&all, seeds);

    let mut holders = std::collections::HashSet::new();
    let add = |user: UserId, holders: &mut std::collections::HashSet<UserId>| {
        holders.insert(user);
        if holders.len() > MAX_CEILING_USERS {
            return Err(ceiling_too_large(realm_id, "the realm's admin holders"));
        }
        Ok(())
    };
    let mut groups = Vec::new();
    for (id, _) in &admin_roles {
        let mut cursor: Option<String> = None;
        loop {
            let page = rbac
                .list_role_members(realm_id, id, cursor.as_deref(), CEILING_PAGE)
                .map_err(|e| ceiling_unresolved(realm_id, "an admin role's holders", &e))?;
            for subject in page.items {
                match subject {
                    RoleSubject::User(user) => add(user, &mut holders)?,
                    RoleSubject::Group(group) => groups.push(group),
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }
    let mut seen_groups = std::collections::HashSet::new();
    while let Some(gid) = groups.pop() {
        if !seen_groups.insert(gid.clone()) {
            continue;
        }
        let mut cursor: Option<String> = None;
        loop {
            let page = rbac
                .list_group_members(realm_id, &gid, cursor.as_deref(), CEILING_PAGE)
                .map_err(|e| ceiling_unresolved(realm_id, "an admin group's members", &e))?;
            for member in page.items {
                match member {
                    GroupMember::User(user) => add(user, &mut holders)?,
                    GroupMember::Group(child) => groups.push(child),
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }
    let names: Vec<&str> = admin_roles.iter().map(|(_, n)| n.as_str()).collect();
    for user in rbac
        .list_additional_role_holders(realm_id, &names, MAX_CEILING_USERS + 1)
        .map_err(|e| ceiling_unresolved(realm_id, "admin extra-role holders", &e))?
    {
        add(user, &mut holders)?;
    }
    for user in rbac
        .list_permission_grantees(realm_id, ADMIN_PERMISSIONS, MAX_CEILING_USERS + 1)
        .map_err(|e| ceiling_unresolved(realm_id, "admin grantees", &e))?
    {
        add(user, &mut holders)?;
    }
    Ok(holders)
}

pub async fn check_member_admin_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    member: &crate::rbac::GroupMember,
    actor_permissions: &[String],
) -> Result<(), UserCeilingError> {
    match member {
        crate::rbac::GroupMember::User(user) => {
            check_user_admin_ceiling(identity, rbac, realm_id, user, actor_permissions).await
        }
        crate::rbac::GroupMember::Group(group) => {
            check_group_admin_ceiling(identity, rbac, realm_id, group, actor_permissions).await
        }
    }
}

pub async fn check_assignment_admin_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    assignment: &crate::rbac::AssignmentId,
    actor_permissions: &[String],
) -> Result<(), UserCeilingError> {
    use crate::rbac::Subject;

    if is_superuser(actor_permissions) {
        return Ok(());
    }
    let found = rbac.get_assignment(realm_id, assignment).map_err(|e| {
        tracing::warn!(
            realm_id = %realm_id,
            error = %e,
            "admin ceiling could not load the assignment; refusing"
        );
        UserCeilingError::Unresolved
    })?;
    match found.map(|a| a.subject) {
        None => Ok(()),
        Some(Subject::User(user)) => {
            check_user_admin_ceiling(identity, rbac, realm_id, &user, actor_permissions).await
        }
        Some(Subject::Group(group)) => {
            check_group_admin_ceiling(identity, rbac, realm_id, &group, actor_permissions).await
        }
    }
}

pub use crate::identity::CROSS_REALM_ADMIN_CAPABILITY;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRealmScope {
    Permitted,
    OtherRealm,
    PolicyDenied,
}

pub async fn admin_realm_scope(
    identity: &crate::identity::IdentityFacade,
    caller_realm: &RealmId,
    target_realm: &RealmId,
) -> Result<AdminRealmScope, crate::identity::IdentityError> {
    if caller_realm == target_realm {
        return Ok(AdminRealmScope::Permitted);
    }
    if !caller_realm.as_uuid().is_nil() {
        return Ok(AdminRealmScope::OtherRealm);
    }
    let limit = operator_limit(identity, target_realm).await?;
    if limit == OperatorLimit::Allowed {
        return Ok(AdminRealmScope::Permitted);
    }
    let refused = limit == OperatorLimit::Refused;
    tracing::warn!(
        source_realm = %caller_realm.as_uuid(),
        target_realm = %target_realm.as_uuid(),
        capability = CROSS_REALM_ADMIN_CAPABILITY,
        refused,
        "cross-realm admin operation decided by the trust policies of the realm; \
         a realm without one permits it"
    );
    Ok(if refused {
        AdminRealmScope::PolicyDenied
    } else {
        AdminRealmScope::Permitted
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperatorLimit {
    NoPolicy,
    Allowed,
    Refused,
}

pub(crate) async fn operator_limit(
    identity: &crate::identity::IdentityFacade,
    realm: &RealmId,
) -> Result<OperatorLimit, crate::identity::IdentityError> {
    let system = crate::identity::keys::system_realm_id();
    if identity
        .check_cross_realm_policy(realm, &system, CROSS_REALM_ADMIN_CAPABILITY)
        .await?
    {
        return Ok(OperatorLimit::Allowed);
    }
    let policies = identity.list_cross_realm_policies(realm).await?;
    Ok(if policies.iter().any(|p| p.source_realm_id == system) {
        OperatorLimit::Refused
    } else {
        OperatorLimit::NoPolicy
    })
}

pub(crate) fn realm_wide_permissions(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    claims: &crate::identity::TokenClaims,
) -> Result<Vec<String>, crate::rbac::RbacError> {
    let subject = claims.sub.strip_prefix("user_").unwrap_or(&claims.sub);
    let Ok(user) = subject.parse::<uuid::Uuid>() else {
        return Ok(Vec::new());
    };
    let realm_wide = rbac
        .resolve_uncapped(&UserId::new(user), realm_id, None)?
        .permissions;
    Ok(claims
        .permissions
        .iter()
        .filter(|p| realm_wide.iter().any(|r| r.as_str() == p.as_str()))
        .cloned()
        .collect())
}

pub(crate) fn refuse_admin_role_in_one_organization(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    role_id: &crate::rbac::RoleId,
) -> Result<(), crate::rbac::RbacError> {
    let conferred = rbac.resolve_role_permissions(realm_id, role_id)?;
    match conferred
        .into_iter()
        .find(crate::rbac::Permission::is_reserved)
    {
        None => Ok(()),
        Some(permission) => Err(crate::rbac::RbacError::AdminRoleNeedsRealmScope {
            permission: permission.as_str().to_string(),
        }),
    }
}

pub(crate) async fn assign_role_to_user(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
    req: &crate::rbac::AssignRoleRequest,
) -> Result<crate::rbac::RoleAssignment, crate::rbac::RbacError> {
    loop {
        let still_member = still_member(identity, realm_id, user_id, &req.scope).await?;
        refuse_admin_role_in_organization_scope(rbac, realm_id, req)?;
        if let Some(assignment) = rbac.assign_role_while(realm_id, req, &still_member)? {
            return Ok(assignment);
        }
    }
}

pub(crate) async fn grant_permission_to_user(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    grant: &crate::rbac::UserPermissionGrant,
) -> Result<crate::rbac::UserPermissionGrant, crate::rbac::RbacError> {
    loop {
        let still_member = still_member(identity, realm_id, &grant.user_id, &grant.scope).await?;
        if rbac.grant_user_permission_while(realm_id, grant, &still_member)? {
            return Ok(grant.clone());
        }
    }
}

async fn still_member(
    identity: &crate::identity::IdentityFacade,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
    scope: &crate::rbac::Scope,
) -> Result<Vec<crate::storage::Precondition>, crate::rbac::RbacError> {
    let crate::rbac::Scope::Org { org_id } = scope else {
        return Ok(Vec::new());
    };
    identity
        .membership_as_stored(realm_id, org_id, user_id)
        .await
        .map_err(|e| crate::rbac::RbacError::Storage(Box::new(e)))?
        .map(|row| vec![row])
        .ok_or(crate::rbac::RbacError::NotAMemberOfTheOrganization)
}

pub(crate) fn assign_role(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    req: &crate::rbac::AssignRoleRequest,
) -> Result<crate::rbac::RoleAssignment, crate::rbac::RbacError> {
    refuse_admin_role_in_organization_scope(rbac, realm_id, req)?;
    rbac.assign_role(realm_id, req)
}

fn refuse_admin_role_in_organization_scope(
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    req: &crate::rbac::AssignRoleRequest,
) -> Result<(), crate::rbac::RbacError> {
    if matches!(req.scope, crate::rbac::Scope::Org { .. }) {
        refuse_admin_role_in_one_organization(rbac, realm_id, &req.role_id)?;
    }
    Ok(())
}

pub(crate) async fn token_client_may_administer(
    identity: &crate::identity::IdentityFacade,
    realm_id: &RealmId,
    claims: &crate::identity::TokenClaims,
) -> Result<bool, crate::identity::IdentityError> {
    let Some(raw) = claims.client_id() else {
        return Ok(true);
    };
    let Some(client_id) = crate::identity::tokens::parse_issued_client_id(raw) else {
        return Ok(false);
    };
    Ok(identity
        .get_client(realm_id, &client_id)
        .await?
        .is_some_and(|client| {
            client.trust_level() == crate::identity::ClientTrustLevel::FirstParty
        }))
}

#[cfg(test)]
mod tests;
