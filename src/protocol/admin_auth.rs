use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::core::{rate_limit_key_str, ClientId, ExpiringMap, RealmId, UserId};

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
    trackers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .upsert(
            key,
            now_micros,
            || RateTracker {
                count: 0,
                window_start_micros: now_micros,
            },
            |tracker| {
                if now_micros - tracker.window_start_micros > window_micros {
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
            let elapsed = now_micros - window_start_micros;
            let remaining_micros = TOKEN_RATE_WINDOW_MICROS - elapsed;
            let retry_after_secs =
                u32::try_from((remaining_micros / 1_000_000).max(1)).unwrap_or(60);
            TokenRateLimitOutcome::Exceeded { retry_after_secs }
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

pub const SUPERUSER_PERMISSION: &str = "hearth.admin";

pub const ADMIN_PERMISSIONS: &[&str] = &[
    SUPERUSER_PERMISSION,
    "hearth.users.admin",
    "hearth.clients.admin",
    "hearth.realm.admin",
    "hearth.agents.admin",
];

#[must_use]
pub fn is_admin_permission(permission: &str) -> bool {
    ADMIN_PERMISSIONS.contains(&permission)
}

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
    let mut budget = usize::MAX;
    user_ceiling(
        identity,
        rbac,
        realm_id,
        target,
        actor_permissions,
        &mut budget,
    )
    .await
}

fn is_superuser(actor_permissions: &[String]) -> bool {
    actor_permissions.iter().any(|p| p == SUPERUSER_PERMISSION)
}

async fn user_ceiling(
    identity: &crate::identity::IdentityFacade,
    rbac: &dyn crate::rbac::RbacEngine,
    realm_id: &RealmId,
    target: &UserId,
    actor_permissions: &[String],
    budget: &mut usize,
) -> Result<(), UserCeilingError> {
    let held = target_admin_permissions(identity, rbac, realm_id, target, budget).await?;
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
) -> Result<std::collections::BTreeSet<String>, UserCeilingError> {
    let mut held = std::collections::BTreeSet::new();
    let mut collect = |org: Option<&crate::core::OrganizationId>| {
        if *budget == 0 {
            return Err(ceiling_too_large(realm_id, "the permission resolutions"));
        }
        *budget -= 1;
        let resolved = rbac
            .resolve_permissions(target, realm_id, org, None)
            .map_err(|e| ceiling_unresolved(realm_id, "the target's permissions", &e))?;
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

struct CeilingWalk<'a> {
    identity: &'a crate::identity::IdentityFacade,
    rbac: &'a dyn crate::rbac::RbacEngine,
    realm_id: &'a RealmId,
    actor: &'a [String],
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
    ) -> Self {
        Self {
            identity,
            rbac,
            realm_id,
            actor,
            users: std::collections::HashSet::new(),
            groups: std::collections::HashSet::new(),
            budget: MAX_CEILING_RESOLUTIONS,
            holders: None,
        }
    }

    async fn user(&mut self, user: &UserId) -> Result<(), UserCeilingError> {
        if !self.users.insert(user.clone()) {
            return Ok(());
        }
        if self.users.len() > MAX_CEILING_AFFECTED_USERS {
            return Err(ceiling_too_large(self.realm_id, "the affected users"));
        }
        if self.users.len() > CEILING_DIRECT_CHECKS {
            if self.holders.is_none() {
                self.holders = Some(admin_holders(self.rbac, self.realm_id)?);
            }
            if self.holders.as_ref().is_some_and(|h| !h.contains(user)) {
                return Ok(());
            }
        }
        user_ceiling(
            self.identity,
            self.rbac,
            self.realm_id,
            user,
            self.actor,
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
    CeilingWalk::new(identity, rbac, realm_id, actor_permissions)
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
    let mut walk = CeilingWalk::new(identity, rbac, realm_id, actor_permissions);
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
    let mut walk = CeilingWalk::new(identity, rbac, realm_id, actor_permissions);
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
    let Some(role) = rbac
        .get_role(realm_id, role_id)
        .map_err(|e| ceiling_unresolved(realm_id, "the role", &e))?
    else {
        return Ok(());
    };
    if !role_change_removes_admin_permission(rbac, realm_id, &role, change)? {
        return Ok(());
    }

    let mut walk = CeilingWalk::new(identity, rbac, realm_id, actor_permissions);
    for (id, name) in roles_inheriting_from(rbac, realm_id, &role)? {
        let mut cursor: Option<String> = None;
        loop {
            let page = rbac
                .list_role_members(realm_id, &id, cursor.as_deref(), CEILING_PAGE)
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
        let extra = rbac
            .list_additional_role_holders(
                realm_id,
                &[name.as_str()],
                MAX_CEILING_AFFECTED_USERS + 1,
            )
            .map_err(|e| ceiling_unresolved(realm_id, "the role's org holders", &e))?;
        for user in &extra {
            walk.user(user).await?;
        }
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

fn admin_holders(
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

pub const CROSS_REALM_ADMIN_CAPABILITY: &str = "hearth.admin";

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
    now_micros: i64,
) -> Result<AdminRealmScope, crate::identity::IdentityError> {
    if caller_realm == target_realm {
        return Ok(AdminRealmScope::Permitted);
    }
    if !caller_realm.as_uuid().is_nil() {
        return Ok(AdminRealmScope::OtherRealm);
    }
    if identity
        .check_cross_realm_policy(target_realm, caller_realm, CROSS_REALM_ADMIN_CAPABILITY)
        .await?
    {
        return Ok(AdminRealmScope::Permitted);
    }
    let now = crate::core::Timestamp::from_micros(now_micros);
    let governed = identity
        .list_cross_realm_policies(target_realm)
        .await?
        .iter()
        .any(|p| &p.source_realm_id == caller_realm && p.expires_at.is_none_or(|exp| now < exp));
    if governed {
        tracing::warn!(
            source_realm = %caller_realm.as_uuid(),
            target_realm = %target_realm.as_uuid(),
            capability = CROSS_REALM_ADMIN_CAPABILITY,
            "cross-realm admin operation refused by trust policy"
        );
        return Ok(AdminRealmScope::PolicyDenied);
    }
    tracing::warn!(
        source_realm = %caller_realm.as_uuid(),
        target_realm = %target_realm.as_uuid(),
        capability = CROSS_REALM_ADMIN_CAPABILITY,
        "cross-realm admin operation permitted by default: no cross-realm trust \
         policy governs this realm pair"
    );
    Ok(AdminRealmScope::Permitted)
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
mod tests {
    use super::*;
    use uuid::Uuid;

    fn user() -> UserId {
        UserId::new(Uuid::new_v4())
    }

    fn realm() -> RealmId {
        RealmId::new(Uuid::new_v4())
    }

    fn client() -> ClientId {
        ClientId::new(Uuid::new_v4())
    }

    #[test]
    fn allows_under_limit() {
        let limiter = AdminRateLimiter::new();
        let u = user();
        for _ in 0..ADMIN_RATE_LIMIT {
            assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn rejects_over_limit() {
        let limiter = AdminRateLimiter::new();
        let u = user();
        for _ in 0..ADMIN_RATE_LIMIT {
            let _ = limiter.check(&u, 0);
        }
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
    }

    #[test]
    fn resets_after_window() {
        let limiter = AdminRateLimiter::new();
        let u = user();
        for _ in 0..ADMIN_RATE_LIMIT {
            let _ = limiter.check(&u, 0);
        }
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
        let later = ADMIN_RATE_WINDOW_MICROS + 1;
        assert_eq!(limiter.check(&u, later), RateLimitOutcome::Allowed);
    }

    #[test]
    fn separate_users_independent() {
        let limiter = AdminRateLimiter::new();
        let a = user();
        let b = user();
        for _ in 0..ADMIN_RATE_LIMIT {
            let _ = limiter.check(&a, 0);
        }
        assert_eq!(limiter.check(&a, 0), RateLimitOutcome::Exceeded);
        assert_eq!(limiter.check(&b, 0), RateLimitOutcome::Allowed);
    }

    #[test]
    fn admin_limit_honours_configured_value() {
        let limiter = AdminRateLimiter::with_limit(3);
        let u = user();
        for _ in 0..3 {
            assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
        }
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
    }

    #[test]
    fn admin_limit_zero_never_sheds() {
        let limiter = AdminRateLimiter::with_limit(0);
        let u = user();
        for _ in 0..(ADMIN_RATE_LIMIT * 10) {
            assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn admin_default_still_caps_at_compiled_default() {
        let limiter = AdminRateLimiter::new();
        let u = user();
        for _ in 0..ADMIN_RATE_LIMIT {
            let _ = limiter.check(&u, 0);
        }
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
    }

    #[test]
    fn token_limit_honours_configured_value() {
        let limiter = TokenRateLimiter::with_limit(2);
        let (r, c) = (realm(), client());
        for _ in 0..2 {
            assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
        }
        assert!(matches!(
            limiter.check(&r, &c, 0),
            TokenRateLimitOutcome::Exceeded { .. }
        ));
    }

    #[test]
    fn token_limit_zero_never_sheds() {
        let limiter = TokenRateLimiter::with_limit(0);
        let (r, c) = (realm(), client());
        for _ in 0..(TOKEN_RATE_LIMIT * 10) {
            assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn export_limit_honours_configured_value() {
        let limiter = ExportRateLimiter::with_limit(1);
        let u = user();
        assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
        assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Exceeded);
    }

    #[test]
    fn export_limit_zero_never_sheds() {
        let limiter = ExportRateLimiter::with_limit(0);
        let u = user();
        for _ in 0..(EXPORT_RATE_LIMIT * 10) {
            assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn token_allows_under_limit() {
        let limiter = TokenRateLimiter::new();
        let r = realm();
        let c = client();
        for _ in 0..TOKEN_RATE_LIMIT {
            assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn token_rejects_over_limit() {
        let limiter = TokenRateLimiter::new();
        let r = realm();
        let c = client();
        for _ in 0..TOKEN_RATE_LIMIT {
            let _ = limiter.check(&r, &c, 0);
        }
        assert!(matches!(
            limiter.check(&r, &c, 0),
            TokenRateLimitOutcome::Exceeded { .. }
        ));
    }

    #[test]
    fn token_retry_after_is_positive() {
        let limiter = TokenRateLimiter::new();
        let r = realm();
        let c = client();
        for _ in 0..TOKEN_RATE_LIMIT {
            let _ = limiter.check(&r, &c, 0);
        }
        match limiter.check(&r, &c, 0) {
            TokenRateLimitOutcome::Exceeded { retry_after_secs } => {
                assert!(retry_after_secs > 0);
                assert!(retry_after_secs <= 60);
            }
            TokenRateLimitOutcome::Allowed => panic!("expected Exceeded"),
        }
    }

    #[test]
    fn token_resets_after_window() {
        let limiter = TokenRateLimiter::new();
        let r = realm();
        let c = client();
        for _ in 0..TOKEN_RATE_LIMIT {
            let _ = limiter.check(&r, &c, 0);
        }
        assert!(matches!(
            limiter.check(&r, &c, 0),
            TokenRateLimitOutcome::Exceeded { .. }
        ));
        let later = TOKEN_RATE_WINDOW_MICROS + 1;
        assert_eq!(limiter.check(&r, &c, later), TokenRateLimitOutcome::Allowed);
    }

    #[test]
    fn token_separate_clients_independent() {
        let limiter = TokenRateLimiter::new();
        let r = realm();
        let c1 = client();
        let c2 = client();
        for _ in 0..TOKEN_RATE_LIMIT {
            let _ = limiter.check(&r, &c1, 0);
        }
        assert!(matches!(
            limiter.check(&r, &c1, 0),
            TokenRateLimitOutcome::Exceeded { .. }
        ));
        assert_eq!(limiter.check(&r, &c2, 0), TokenRateLimitOutcome::Allowed);
    }

    #[test]
    fn token_separate_realms_independent() {
        let limiter = TokenRateLimiter::new();
        let r1 = realm();
        let r2 = realm();
        let c = client();
        for _ in 0..TOKEN_RATE_LIMIT {
            let _ = limiter.check(&r1, &c, 0);
        }
        assert!(matches!(
            limiter.check(&r1, &c, 0),
            TokenRateLimitOutcome::Exceeded { .. }
        ));
        assert_eq!(limiter.check(&r2, &c, 0), TokenRateLimitOutcome::Allowed);
    }

    #[test]
    fn export_allows_under_limit() {
        let limiter = ExportRateLimiter::new();
        let u = user();
        for _ in 0..EXPORT_RATE_LIMIT {
            assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn export_rejects_over_limit() {
        let limiter = ExportRateLimiter::new();
        let u = user();
        for _ in 0..EXPORT_RATE_LIMIT {
            let _ = limiter.check(&u, 0);
        }
        assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Exceeded);
    }

    #[test]
    fn export_resets_after_hour_window() {
        let limiter = ExportRateLimiter::new();
        let u = user();
        for _ in 0..EXPORT_RATE_LIMIT {
            let _ = limiter.check(&u, 0);
        }
        assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Exceeded);
        let later = EXPORT_RATE_WINDOW_MICROS + 1;
        assert_eq!(
            limiter.check(&u, later),
            ExportRateLimitOutcome::Allowed,
            "window must reset after 1 hour"
        );
    }

    #[test]
    fn export_separate_users_are_independent() {
        let limiter = ExportRateLimiter::new();
        let a = user();
        let b = user();
        for _ in 0..EXPORT_RATE_LIMIT {
            let _ = limiter.check(&a, 0);
        }
        assert_eq!(limiter.check(&a, 0), ExportRateLimitOutcome::Exceeded);
        assert_eq!(
            limiter.check(&b, 0),
            ExportRateLimitOutcome::Allowed,
            "different users must have independent quotas"
        );
    }

    #[test]
    fn admin_disabled_never_limits() {
        let limiter = AdminRateLimiter::disabled();
        let u = user();
        for _ in 0..(ADMIN_RATE_LIMIT * 10) {
            assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn token_disabled_never_limits() {
        let limiter = TokenRateLimiter::disabled();
        let r = realm();
        let c = client();
        for _ in 0..(TOKEN_RATE_LIMIT * 10) {
            assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn export_disabled_never_limits() {
        let limiter = ExportRateLimiter::disabled();
        let u = user();
        for _ in 0..(EXPORT_RATE_LIMIT * 10) {
            assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
        }
    }

    #[test]
    fn new_default_is_enabled() {
        let limiter = TokenRateLimiter::new();
        let r = realm();
        let c = client();
        for _ in 0..TOKEN_RATE_LIMIT {
            let _ = limiter.check(&r, &c, 0);
        }
        assert!(
            matches!(
                limiter.check(&r, &c, 0),
                TokenRateLimitOutcome::Exceeded { .. }
            ),
            "new() must be rate-limited; only disabled() bypasses"
        );
    }

    #[test]
    fn jwks_allows_under_limit() {
        let limiter = JwksRateLimiter::with_rps_limit(5);
        for _ in 0..5 {
            assert!(
                limiter.check("1.2.3.4", 0),
                "requests within limit must be allowed"
            );
        }
    }

    #[test]
    fn jwks_rejects_over_limit() {
        let limiter = JwksRateLimiter::with_rps_limit(3);
        for _ in 0..3 {
            let _ = limiter.check("1.2.3.4", 0);
        }
        assert!(
            !limiter.check("1.2.3.4", 0),
            "request beyond limit must be rejected"
        );
    }

    #[test]
    fn jwks_resets_after_one_second_window() {
        let limiter = JwksRateLimiter::with_rps_limit(2);
        for _ in 0..2 {
            let _ = limiter.check("1.2.3.4", 0);
        }
        assert!(!limiter.check("1.2.3.4", 0), "must be limited in-window");
        let later = JWKS_RATE_WINDOW_MICROS + 1;
        assert!(
            limiter.check("1.2.3.4", later),
            "window must reset after 1 second"
        );
    }

    #[test]
    fn jwks_separate_ips_are_independent() {
        let limiter = JwksRateLimiter::with_rps_limit(1);
        assert!(limiter.check("10.0.0.1", 0));
        assert!(!limiter.check("10.0.0.1", 0), "ip1 must be limited");
        assert!(
            limiter.check("10.0.0.2", 0),
            "different IP must have independent quota"
        );
    }

    #[test]
    fn jwks_custom_rps_limit_respected() {
        let limit: u32 = 10;
        let limiter = JwksRateLimiter::with_rps_limit(limit);
        for i in 0..limit {
            assert!(
                limiter.check("5.5.5.5", 0),
                "request {i} must be allowed (limit={limit})"
            );
        }
        assert!(
            !limiter.check("5.5.5.5", 0),
            "request {} must be rejected (over limit)",
            limit
        );
    }

    #[test]
    fn jwks_limit_zero_never_sheds() {
        let limiter = JwksRateLimiter::with_rps_limit(0);
        for i in 0..(JWKS_RATE_LIMIT_PER_SEC * 10) {
            assert!(
                limiter.check("6.6.6.6", 0),
                "request {i} must be allowed — 0 means unlimited, not deny-all"
            );
        }
    }

    #[test]
    fn jwks_disabled_never_sheds() {
        let limiter = JwksRateLimiter::disabled();
        for i in 0..(JWKS_RATE_LIMIT_PER_SEC * 10) {
            assert!(limiter.check("7.7.7.7", 0), "request {i} must be allowed");
        }
    }

    fn held(trackers: &Mutex<TrackerMap>) -> usize {
        trackers.lock().expect("tracker lock").len()
    }

    #[test]
    fn jwks_trackers_are_swept_after_their_window() {
        let limiter = JwksRateLimiter::new();
        for i in 0..5_000u32 {
            assert!(limiter.check(&std::net::Ipv4Addr::from(i).to_string(), 0));
        }
        assert_eq!(held(&limiter.trackers), 5_000);
        assert!(limiter.check("198.51.100.1", 3 * JWKS_RATE_WINDOW_MICROS));
        assert_eq!(
            held(&limiter.trackers),
            1,
            "expired per-IP windows are dropped"
        );
    }

    #[test]
    fn token_trackers_are_swept_after_their_window() {
        let limiter = TokenRateLimiter::new();
        let realm = realm();
        for _ in 0..3_000 {
            let client = ClientId::new(Uuid::new_v4());
            assert_eq!(
                limiter.check(&realm, &client, 0),
                TokenRateLimitOutcome::Allowed
            );
        }
        assert_eq!(held(&limiter.trackers), 3_000);
        let later = 2 * TOKEN_RATE_WINDOW_MICROS + 1;
        assert_eq!(
            limiter.check(&realm, &client(), later),
            TokenRateLimitOutcome::Allowed
        );
        assert_eq!(held(&limiter.trackers), 1);
    }

    #[test]
    fn token_trackers_are_hard_capped_under_invented_client_ids() {
        let limiter = TokenRateLimiter::new();
        let realm = realm();
        for i in 0..(LIMITER_CAPACITY + 2_000) {
            let _ = limiter.check_bucket(&realm, &format!("c{i}"), 0);
        }
        assert!(held(&limiter.trackers) <= LIMITER_CAPACITY);
    }

    #[test]
    fn admin_and_export_trackers_are_swept_after_their_window() {
        let admin = AdminRateLimiter::new();
        let export = ExportRateLimiter::new();
        for _ in 0..2_000 {
            let u = UserId::new(Uuid::new_v4());
            assert_eq!(admin.check(&u, 0), RateLimitOutcome::Allowed);
            assert_eq!(export.check(&u, 0), ExportRateLimitOutcome::Allowed);
        }
        assert_eq!(held(&admin.trackers), 2_000);
        assert_eq!(held(&export.trackers), 2_000);
        let _ = admin.check(&user(), 2 * ADMIN_RATE_WINDOW_MICROS + 1);
        let _ = export.check(&user(), 2 * EXPORT_RATE_WINDOW_MICROS + 1);
        assert_eq!(held(&admin.trackers), 1);
        assert_eq!(held(&export.trackers), 1);
    }

    #[test]
    fn jwks_counts_an_ipv6_slash64_as_one_caller() {
        let limiter = JwksRateLimiter::with_rps_limit(2);
        assert!(limiter.check("2001:db8:0:1::1", 0));
        assert!(limiter.check("2001:db8:0:1::2", 0));
        assert!(
            !limiter.check("2001:db8:0:1::3", 0),
            "a third address in the same /64 exceeds the shared budget"
        );
        assert!(
            limiter.check("2001:db8:0:2::1", 0),
            "another /64 is another caller"
        );
    }

    #[test]
    fn anonymous_token_bucket_is_per_slash64() {
        assert_eq!(
            TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:1::1"),
            TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:1:ffff::9"),
        );
        assert_ne!(
            TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:1::1"),
            TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:2::1"),
        );
        assert_eq!(
            TokenRateLimiter::anonymous_ip_bucket("203.0.113.5"),
            "ip:203.0.113.5"
        );
    }

    #[test]
    fn every_seeded_admin_permission_is_admin_grade() {
        let seeded_admin: Vec<&str> = crate::rbac::SEED_PERMISSIONS
            .iter()
            .map(|(name, _)| *name)
            .filter(|n| {
                let parts: Vec<&str> = n.split('.').collect();
                *n == SUPERUSER_PERMISSION || matches!(parts.as_slice(), ["hearth", _, "admin"])
            })
            .collect();
        assert_eq!(seeded_admin.len(), ADMIN_PERMISSIONS.len());
        for name in seeded_admin {
            assert!(
                is_admin_permission(name),
                "{name} missing from ADMIN_PERMISSIONS"
            );
        }
    }

    #[test]
    fn every_admin_permission_is_seeded() {
        for name in ADMIN_PERMISSIONS {
            assert!(
                crate::rbac::seed_permission_description(name).is_some(),
                "{name} is not a seeded permission"
            );
        }
    }

    #[test]
    fn non_admin_permissions_are_not_admin_grade() {
        for name in [
            "hearth.export",
            "hearth.sv_feed",
            "realm.admin",
            "user.write",
            "",
        ] {
            assert!(!is_admin_permission(name), "{name} must not be admin-grade");
        }
    }

    fn owned(ps: &[&str]) -> Vec<String> {
        ps.iter().map(|p| (*p).to_string()).collect()
    }

    #[test]
    fn ceiling_superuser_outranks_everyone() {
        let actor = owned(&["hearth.admin"]);
        assert_eq!(
            admin_ceiling_gap(&actor, ADMIN_PERMISSIONS.iter().copied()),
            None
        );
    }

    #[test]
    fn ceiling_sub_admin_may_not_act_on_a_superuser() {
        let actor = owned(&["hearth.users.admin", "hearth.realm.admin"]);
        assert_eq!(
            admin_ceiling_gap(&actor, ["hearth.admin"]),
            Some("hearth.admin")
        );
    }

    #[test]
    fn ceiling_sub_admin_needs_every_admin_permission_the_target_holds() {
        let actor = owned(&["hearth.users.admin"]);
        assert_eq!(
            admin_ceiling_gap(&actor, ["hearth.users.admin", "hearth.clients.admin"]),
            Some("hearth.clients.admin")
        );
        assert_eq!(
            admin_ceiling_gap(&actor, ["hearth.users.admin"]),
            None,
            "same level"
        );
    }

    #[test]
    fn ceiling_ignores_non_admin_permissions_and_plain_targets() {
        let provisioning_token: Vec<String> = Vec::new();
        assert_eq!(
            admin_ceiling_gap(&provisioning_token, ["user.write", "hearth.export"]),
            None
        );
        assert_eq!(
            admin_ceiling_gap(&provisioning_token, ["hearth.agents.admin"]),
            Some("hearth.agents.admin"),
            "an empty actor set may act on no admin principal"
        );
    }

    #[test]
    fn grants_admin_permission_requires_superuser_or_the_named_permission() {
        let perms = |ps: &[&str]| ps.iter().map(|p| (*p).to_string()).collect::<Vec<_>>();

        assert!(grants_admin_permission(
            &perms(&["hearth.users.admin"]),
            "hearth.users.admin"
        ));
        assert!(grants_admin_permission(
            &perms(&["hearth.admin"]),
            "hearth.users.admin"
        ));
        assert!(!grants_admin_permission(
            &perms(&["hearth.clients.admin", "hearth.realm.admin"]),
            "hearth.users.admin"
        ));
        assert!(!grants_admin_permission(&[], "hearth.users.admin"));
    }
}
