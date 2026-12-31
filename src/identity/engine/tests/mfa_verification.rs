use super::*;

fn login_failed_metadata(audit: &EmbeddedAuditEngine, realm: &RealmId) -> Vec<serde_json::Value> {
    let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
    query.action = Some(AuditAction::LoginFailed);
    audit
        .query(&query)
        .expect("query audit")
        .into_iter()
        .map(|e| e.metadata.unwrap_or(serde_json::Value::Null))
        .collect()
}

#[test]
fn failed_totp_verification_is_audited() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    enrol_totp(&engine, &clock, &realm, user.id());

    assert!(
        login_failed_metadata(&audit, &realm).is_empty(),
        "enrolment alone must not record a login failure"
    );

    let err = engine
        .verify_totp(&realm, user.id(), "000000")
        .expect_err("a wrong code must be refused");
    assert!(matches!(err, IdentityError::InvalidMfaCode));

    let events = login_failed_metadata(&audit, &realm);
    assert_eq!(events.len(), 1, "got: {events:?}");
    assert_eq!(
        events[0].get("stage").and_then(serde_json::Value::as_str),
        Some("mfa"),
        "the event must distinguish the second factor from the password stage"
    );
    assert_eq!(
        events[0].get("factor").and_then(serde_json::Value::as_str),
        Some("totp")
    );
}

#[test]
fn failed_recovery_code_verification_is_audited() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    enrol_totp(&engine, &clock, &realm, user.id());

    let err = engine
        .verify_recovery_code(&realm, user.id(), "not-a-real-recovery-code")
        .expect_err("a wrong recovery code must be refused");
    assert!(matches!(err, IdentityError::InvalidMfaCode));

    let events = login_failed_metadata(&audit, &realm);
    assert_eq!(events.len(), 1, "got: {events:?}");
    assert_eq!(
        events[0].get("factor").and_then(serde_json::Value::as_str),
        Some("recovery_code"),
        "the recovery-code arm must be distinguishable from the TOTP arm"
    );
}

#[test]
fn a_successful_second_factor_records_no_login_failure() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let codes = enrol_totp(&engine, &clock, &realm, user.id());

    engine
        .verify_recovery_code(&realm, user.id(), &codes[0])
        .expect("a valid recovery code must verify");
    assert!(
        login_failed_metadata(&audit, &realm).is_empty(),
        "a successful second factor must not record a failure"
    );
}

#[test]
fn the_audit_chain_still_verifies_after_a_failed_second_factor() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    enrol_totp(&engine, &clock, &realm, user.id());

    for _ in 0..3 {
        let _ = engine.verify_totp(&realm, user.id(), "000000");
    }

    assert!(
        audit
            .verify_integrity(&realm, None, None)
            .expect("verify integrity"),
        "the HMAC chain must verify after the new failure events"
    );
}

#[test]
fn mfa_brute_force_lockout() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");

    let now_secs = clock.now().as_unix_secs();
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");
    let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
    engine
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify enrollment");

    for _ in 0..5 {
        let err = engine.verify_totp(&realm, user.id(), "000000");
        assert!(
            matches!(err, Err(IdentityError::InvalidMfaCode)),
            "should be InvalidMfaCode"
        );
    }

    clock.advance(30_000_000);
    let now_secs2 = clock.now().as_unix_secs();
    let correct_code = crate::identity::totp::compute_totp(&secret_bytes, now_secs2 / 30);
    let err = engine
        .verify_totp(&realm, user.id(), &correct_code)
        .expect_err("should be rate limited");
    assert!(
        matches!(err, IdentityError::RateLimited),
        "should be RateLimited, got: {err:?}"
    );

    clock.advance(300_000_000);
    let now_secs3 = clock.now().as_unix_secs();
    let correct_code2 = crate::identity::totp::compute_totp(&secret_bytes, now_secs3 / 30);
    engine
        .verify_totp(&realm, user.id(), &correct_code2)
        .expect("should succeed after lockout expires");
}

#[test]
fn mfa_replay_protection() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");

    let now_secs = clock.now().as_unix_secs();
    let step = now_secs / 30;
    let code = crate::identity::totp::compute_totp(&secret_bytes, step);
    engine
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify enrollment");

    clock.advance(30_000_000);
    let now_secs2 = clock.now().as_unix_secs();
    let step2 = now_secs2 / 30;
    let code2 = crate::identity::totp::compute_totp(&secret_bytes, step2);

    engine
        .verify_totp(&realm, user.id(), &code2)
        .expect("first use should succeed");

    let err = engine
        .verify_totp(&realm, user.id(), &code2)
        .expect_err("replay should fail");
    assert!(
        matches!(err, IdentityError::InvalidMfaCode),
        "replay should be InvalidMfaCode, got: {err:?}"
    );

    clock.advance(30_000_000);
    let now_secs3 = clock.now().as_unix_secs();
    let step3 = now_secs3 / 30;
    let code3 = crate::identity::totp::compute_totp(&secret_bytes, step3);
    engine
        .verify_totp(&realm, user.id(), &code3)
        .expect("next step should succeed");
}

#[test]
fn org_requires_mfa_reads_past_the_first_page_of_organizations() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let page = crate::core::MAX_PAGE_LIMIT as usize;
    for i in 0..=page {
        let org = engine
            .create_organization(
                &realm_id,
                &CreateOrganizationRequest {
                    name: format!("Org {i}"),
                    slug: format!("org-{i:03}"),
                    ..CreateOrganizationRequest::default()
                },
            )
            .expect("create organization");
        engine
            .add_member(&realm_id, org.id(), user.id(), OrganizationRole::Member)
            .expect("add member");
    }
    assert!(
        !engine
            .effective_mfa_requirement(&realm_id, user.id(), None)
            .expect("mfa"),
        "setup: no organization requires MFA yet"
    );

    let first = engine
        .list_user_organizations(&realm_id, user.id(), None, page)
        .expect("first page");
    let cursor = first.next_cursor.expect("a second page");
    let second = engine
        .list_user_organizations(&realm_id, user.id(), Some(&cursor), page)
        .expect("second page");
    let on_second_page = second
        .items
        .last()
        .expect("an organization on the second page")
        .org_id()
        .clone();
    engine
        .update_organization(
            &realm_id,
            &on_second_page,
            &UpdateOrganizationRequest {
                config: Some(crate::identity::types::org::OrganizationConfig {
                    mfa_required: true.into(),
                    ..crate::identity::types::org::OrganizationConfig::default()
                }),
                ..UpdateOrganizationRequest::default()
            },
        )
        .expect("update organization");
    assert!(
        engine
            .effective_mfa_requirement(&realm_id, user.id(), None)
            .expect("mfa"),
        "an organization on the second page that requires MFA must count"
    );
}

#[test]
fn create_session_needs_a_second_factor_in_a_realm_that_requires_mfa() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);

    assert!(
        matches!(
            engine.create_session(&realm_id, user.id(), &SessionContext::default()),
            Err(IdentityError::MfaRequired)
        ),
        "a session without a second factor must be refused"
    );
    engine
        .create_session(
            &realm_id,
            user.id(),
            &SessionContext {
                mfa_proof: crate::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("a session with a proved second factor is allowed");
}

#[test]
fn create_session_needs_the_second_factor_that_the_user_holds() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    enrol_totp(&engine, &clock, &realm_id, user.id());

    assert!(
        matches!(
            engine.create_session(&realm_id, user.id(), &SessionContext::default()),
            Err(IdentityError::MfaRequired)
        ),
        "a session without the held factor must be refused"
    );
    engine
        .create_session(
            &realm_id,
            user.id(),
            &SessionContext {
                mfa_proof: crate::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("a session with the factor proved is allowed");
}

#[test]
fn mfa_required_roles_applies_only_to_a_user_with_a_listed_role() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required_roles: Some(vec!["admins".to_string()]),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user_with_role = |role_name: &str| {
        let user = create_test_user(&engine, &realm_id);
        let role = engine
            .rbac
            .create_role(
                &realm_id,
                &crate::rbac::CreateRoleRequest {
                    name: role_name.to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    scope_kind: crate::rbac::RoleScopeKind::Any,
                },
            )
            .expect("create role");
        engine
            .rbac
            .assign_role(
                &realm_id,
                &crate::rbac::AssignRoleRequest {
                    subject: crate::rbac::Subject::User(user.id().clone()),
                    role_id: role.id,
                    scope: crate::rbac::Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
        user
    };
    let admin = user_with_role("admins");
    let staff = user_with_role("staff");

    assert!(
        engine
            .effective_mfa_requirement(&realm_id, admin.id(), None)
            .expect("mfa"),
        "a user with a listed role must need MFA"
    );
    assert!(
        !engine
            .effective_mfa_requirement(&realm_id, staff.id(), None)
            .expect("mfa"),
        "a user with no listed role must not need MFA"
    );
}

#[test]
fn recovery_code_respects_mfa_rate_limit() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");
    let now_secs = clock.now().as_unix_secs();
    let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
    engine
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("activate");

    for _ in 0..5 {
        let _ = engine.verify_totp(&realm, user.id(), "000000");
    }

    let err = engine
        .verify_recovery_code(&realm, user.id(), "AAAAA-BBBBB")
        .expect_err("should be rate limited");
    assert!(
        matches!(err, IdentityError::RateLimited),
        "expected RateLimited after MFA lockout, got: {err:?}"
    );
}

struct RoleRig {
    engine: EmbeddedIdentityEngine,
    realm_id: RealmId,
    admins: crate::rbac::RoleId,
    _dir: tempfile::TempDir,
}

impl RoleRig {
    fn new() -> Self {
        let (dir, engine, _clock) = setup_engine();
        let config = RealmConfig {
            mfa_required_roles: Some(vec!["admins".to_string()]),
            ..RealmConfig::default()
        };
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: "role-mfa".to_string(),
                config: Some(config),
            })
            .expect("create realm")
            .id()
            .clone();
        let mut rig = Self {
            engine,
            realm_id,
            admins: crate::rbac::RoleId::generate(),
            _dir: dir,
        };
        rig.admins = rig.role("admins", vec![]);
        rig
    }

    fn role(&self, name: &str, parent_roles: Vec<crate::rbac::RoleId>) -> crate::rbac::RoleId {
        let request = crate::rbac::CreateRoleRequest {
            name: name.to_string(),
            parent_roles,
            scope_kind: crate::rbac::RoleScopeKind::Any,
            ..Default::default()
        };
        let role = self.engine.rbac.create_role(&self.realm_id, &request);
        role.expect("create role").id
    }

    fn assign(
        &self,
        subject: crate::rbac::Subject,
        role_id: &crate::rbac::RoleId,
        scope: crate::rbac::Scope,
    ) {
        let request = crate::rbac::AssignRoleRequest {
            subject,
            role_id: role_id.clone(),
            scope,
            assigned_by: None,
        };
        self.engine
            .rbac
            .assign_role(&self.realm_id, &request)
            .expect("assign role");
    }

    fn group(&self, slug: &str, member: &crate::rbac::GroupMember) -> crate::rbac::GroupId {
        let request = crate::rbac::CreateGroupRequest {
            name: slug.to_string(),
            slug: slug.to_string(),
            description: None,
        };
        let rbac = &self.engine.rbac;
        let group = rbac.create_group(&self.realm_id, &request).expect("group");
        rbac.add_group_member(&self.realm_id, &group.id, member)
            .expect("add group member");
        group.id
    }

    fn needs_mfa(&self, user: &User) -> bool {
        self.engine
            .effective_mfa_requirement(&self.realm_id, user.id(), None)
            .expect("mfa")
    }
}

#[test]
fn mfa_required_roles_applies_to_a_role_held_through_a_group() {
    let rig = RoleRig::new();
    let direct = create_test_user(&rig.engine, &rig.realm_id);
    let nested = create_test_user(&rig.engine, &rig.realm_id);
    let staff = rig.group(
        "staff",
        &crate::rbac::GroupMember::User(direct.id().clone()),
    );
    let inner = rig.group(
        "inner",
        &crate::rbac::GroupMember::User(nested.id().clone()),
    );
    let outer = rig.group("outer", &crate::rbac::GroupMember::Group(inner));
    assert!(!rig.needs_mfa(&direct) && !rig.needs_mfa(&nested));

    for group in [staff, outer] {
        let subject = crate::rbac::Subject::Group(group);
        rig.assign(subject, &rig.admins, crate::rbac::Scope::Realm);
    }
    assert!(rig.needs_mfa(&direct), "through a group");
    assert!(rig.needs_mfa(&nested), "through a group in a group");
}

#[test]
fn mfa_required_roles_applies_to_a_role_held_through_a_parent_role() {
    let rig = RoleRig::new();
    let user = create_test_user(&rig.engine, &rig.realm_id);
    let owner = rig.role("owner", vec![rig.admins.clone()]);
    let subject = crate::rbac::Subject::User(user.id().clone());
    assert!(!rig.needs_mfa(&user));
    rig.assign(subject, &owner, crate::rbac::Scope::Realm);
    assert!(rig.needs_mfa(&user));
}

#[test]
fn mfa_required_roles_applies_to_a_role_held_in_an_organization() {
    let rig = RoleRig::new();
    let request = CreateOrganizationRequest {
        name: "Acme".to_string(),
        slug: "acme".to_string(),
        ..CreateOrganizationRequest::default()
    };
    let org = rig.engine.create_organization(&rig.realm_id, &request);
    let org_id = org.expect("create organization").id().clone();
    let assigned = create_test_user(&rig.engine, &rig.realm_id);
    let additional = create_test_user(&rig.engine, &rig.realm_id);
    for user in [&assigned, &additional] {
        rig.engine
            .add_member(&rig.realm_id, &org_id, user.id(), OrganizationRole::Member)
            .expect("add member");
        assert!(!rig.needs_mfa(user));
    }

    let subject = crate::rbac::Subject::User(assigned.id().clone());
    let scope = crate::rbac::Scope::Org {
        org_id: org_id.clone(),
    };
    rig.assign(subject, &rig.admins, scope);
    rig.engine
        .rbac
        .add_additional_role(&rig.realm_id, &org_id, additional.id(), "admins", None)
        .expect("additional role");
    assert!(rig.needs_mfa(&assigned), "assigned for the organization");
    assert!(rig.needs_mfa(&additional), "additional role of the member");
}
