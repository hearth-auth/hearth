use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{LockUnpoisoned, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::magic_link;
use crate::identity::prelude::*;
use crate::identity::types::{
    CreateUserRequest, InvitationAcceptor, NewMember, PasswordPolicy, Realm, RealmStatus,
    RegisterUserRequest, RegisterUserResponse, RegistrationMail, RegistrationPolicy, SignInMethod,
    User, UserStatus,
};
use crate::identity::CleartextPassword;
use crate::identity::{keys, validation};

use super::users::NewUser;
use super::{AttemptTracker, EmbeddedIdentityEngine, RateTrackerBlob, RecentFailures};

impl EmbeddedIdentityEngine {
    pub(super) fn registration_email_tracker_key(realm_id: &RealmId, email: &str) -> String {
        Self::registration_email_tracker_key_hashed(realm_id, &keys::hash_rate_limit_email(email))
    }

    pub(super) fn registration_email_tracker_key_hashed(
        realm_id: &RealmId,
        email_hash: &str,
    ) -> String {
        format!("reg-email:{}:{email_hash}", realm_id.as_uuid())
    }

    pub(super) fn check_registration_rate_limit(
        &self,
        realm_id: &RealmId,
        email: &str,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now().as_micros();

        let email_key = Self::registration_email_tracker_key(realm_id, email);
        {
            let trackers = self.registration_email_rate_trackers.lock_unpoisoned();
            if let Some(tracker) = trackers.get(&email_key) {
                if tracker.failed_count >= Self::REGISTRATION_EMAIL_MAX_REQUESTS
                    && now - tracker.last_failure_micros < Self::REGISTRATION_RATE_WINDOW_MICROS
                {
                    return Err(IdentityError::RateLimited);
                }
            }
        }

        let per_hour = self.config.rate_limit.registrations_per_hour;
        if let Some(ip) = client_ip.filter(|_| per_hour > 0) {
            let ip_key = crate::core::rate_limit_key_str(ip);
            let trackers = self.registration_ip_rate_trackers.lock_unpoisoned();
            let blocked = trackers.get(&ip_key).and_then(|tracker| {
                tracker.blocked_for_micros(per_hour, Self::REGISTRATION_RATE_WINDOW_MICROS, now)
            });
            if blocked.is_some() {
                return Err(IdentityError::RateLimited);
            }
        }

        Ok(())
    }

    pub(super) fn registration_mail_was_recent(&self, realm_id: &RealmId, counted: &str) -> bool {
        let now = self.clock.now().as_micros();
        self.registration_email_rate_trackers
            .lock_unpoisoned()
            .get(&Self::registration_email_tracker_key(realm_id, counted))
            .is_some_and(|t| now - t.last_failure_micros < Self::REGISTRATION_RATE_WINDOW_MICROS)
    }

    pub(super) fn record_registration_attempt(
        &self,
        realm_id: &RealmId,
        email: &str,
        client_ip: Option<&str>,
    ) {
        let now = self.clock.now().as_micros();
        self.count_registration_attempt(realm_id, email, |tracker| {
            tracker.count_failure(
                Self::REGISTRATION_EMAIL_MAX_REQUESTS,
                Self::REGISTRATION_RATE_WINDOW_MICROS,
                now,
            );
        });
        if let Some(ip) = client_ip {
            let key = crate::core::rate_limit_key_str(ip);
            let per_hour = self.config.rate_limit.registrations_per_hour;
            let window = Self::REGISTRATION_RATE_WINDOW_MICROS;
            self.registration_ip_rate_trackers.lock_unpoisoned().upsert(
                key,
                now,
                RecentFailures::default,
                |attempts| {
                    attempts.record(per_hour, window, now);
                    ((), attempts.kept_until(window))
                },
            );
        }
    }

    pub(super) fn give_back_registration_attempt(&self, realm_id: &RealmId, email: &str) {
        let now = self.clock.now().as_micros();
        self.count_registration_attempt(realm_id, email, |tracker| {
            tracker.failed_count = tracker.failed_count.saturating_sub(1);
            tracker.last_failure_micros = now - Self::REGISTRATION_RATE_WINDOW_MICROS;
        });
    }

    fn give_back_registration_from(&self, client_ip: Option<&str>) {
        let Some(ip) = client_ip else { return };
        let mut trackers = self.registration_ip_rate_trackers.lock_unpoisoned();
        if let Some(tracker) = trackers.get_mut(&crate::core::rate_limit_key_str(ip)) {
            tracker.0.pop();
        }
    }

    fn count_registration_attempt(
        &self,
        realm_id: &RealmId,
        email: &str,
        change: impl FnOnce(&mut AttemptTracker),
    ) {
        let now = self.clock.now().as_micros();

        let email_key = Self::registration_email_tracker_key(realm_id, email);
        let counted = {
            let mut trackers = self.registration_email_rate_trackers.lock_unpoisoned();
            let first = || AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            };
            trackers.upsert(email_key, now, first, |tracker| {
                change(tracker);
                let until = tracker.kept_until(Self::REGISTRATION_RATE_WINDOW_MICROS);
                (tracker.clone(), until)
            })
        };
        let wal_key = keys::encode_registration_email_rl_tracker(email);
        let blob = RateTrackerBlob {
            failed_count: u64::from(counted.failed_count),
            last_failure_micros: counted.last_failure_micros,
            recent_micros: Vec::new(),
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }
    }

    pub(super) fn require_jit_registration_allowed(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let policy = realm
            .config()
            .registration_policy
            .clone()
            .unwrap_or_default();
        match &policy {
            RegistrationPolicy::Open => Ok(()),
            RegistrationPolicy::Disabled => Err(IdentityError::RegistrationDisabled),
            RegistrationPolicy::InviteOnly => Err(IdentityError::RegistrationRequiresInvitation),
            RegistrationPolicy::DomainRestricted(_) => check_email_domain(&policy, email),
        }
    }

    pub(super) fn require_allowed_email_domain(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        realm
            .config()
            .registration_policy
            .as_ref()
            .map_or(Ok(()), |policy| check_email_domain(policy, email))
    }
}

fn check_email_domain(policy: &RegistrationPolicy, email: &str) -> Result<(), IdentityError> {
    let RegistrationPolicy::DomainRestricted(allowed) = policy else {
        return Ok(());
    };
    let (_, domain) = email
        .rsplit_once('@')
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: "email must contain '@'".to_string(),
        })?;
    if allowed.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
        return Ok(());
    }
    Err(IdentityError::RegistrationDomainNotAllowed {
        domain: domain.to_string(),
    })
}

impl EmbeddedIdentityEngine {
    pub(super) fn register_user_account(
        &self,
        realm_id: &RealmId,
        request: &RegisterUserRequest,
    ) -> Result<RegisterUserResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "register_user",
            });
        }
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if realm.status() != RealmStatus::Active {
            return Err(IdentityError::RealmSuspended);
        }
        let policy = realm
            .config()
            .registration_policy
            .clone()
            .unwrap_or_default();

        let profile = Self::validated_registration_profile(&realm, request)?;
        let email = profile.email.clone();

        self.check_registration_policy(realm_id, &policy, &email, request)?;
        self.check_user_quota(realm_id)?;

        self.check_registration_rate_limit(realm_id, &email, request.client_ip.as_deref())?;

        let client_ip = request.client_ip.as_deref();
        self.record_registration_attempt(realm_id, &email, client_ip);

        let give_place_back = |e: &IdentityError| {
            if matches!(e, IdentityError::KdfOverloaded { .. }) {
                self.give_back_registration_attempt(realm_id, &email);
                self.give_back_registration_from(client_ip);
            }
        };

        let password = realm
            .config()
            .allows_auth_method("password")
            .then_some(&request.password);

        if let (RegistrationPolicy::InviteOnly, Some(token)) = (&policy, &request.invitation_token)
        {
            let member = NewMember {
                display_name: profile.display_name.clone(),
                first_name: profile.first_name.clone(),
                last_name: profile.last_name.clone(),
                password: password.map(|p| CleartextPassword::new(p.as_bytes().to_vec())),
            };
            let membership = self
                .redeem_invitation(realm_id, token, &InvitationAcceptor::NewMember(member))
                .inspect_err(give_place_back)?;
            return Ok(RegisterUserResponse {
                user_id: membership.user_id().clone(),
                verification_token: None,
                mail: RegistrationMail::Nothing,
            });
        }

        if let Some(password) = password {
            self.refuse_breached_password(realm_id, password, "registration", &email)
                .inspect_err(give_place_back)?;
        }

        let created = self.create_user_record(
            realm_id,
            &profile,
            &NewUser {
                password,
                ..NewUser::with_status(UserStatus::PendingVerification)
            },
            None,
        );
        let user = match created {
            Err(IdentityError::DuplicateEmail | IdentityError::EmailReserved) => {
                return self.answer_for_taken_address(realm_id, &email);
            }
            created => created.inspect_err(give_place_back)?,
        };
        if password.is_some() {
            self.record_audit(
                realm_id,
                None,
                AuditAction::CredentialSet,
                "credential",
                &user.id().as_uuid().to_string(),
            )?;
        }

        let new_user_id = user.id().clone();
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::Anonymous,
                metadata: None,
            }),
            AuditAction::UserCreated,
            "user",
            &new_user_id.as_uuid().to_string(),
        )?;

        let verification_token = self.store_verification_token(realm_id, &user, None)?;
        Ok(RegisterUserResponse {
            user_id: new_user_id,
            verification_token: Some(verification_token),
            mail: RegistrationMail::VerificationLink,
        })
    }

    fn answer_for_taken_address(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<RegisterUserResponse, IdentityError> {
        let (token, mail) = match self.get_user_by_email(realm_id, email)? {
            Some(user)
                if user.status() == UserStatus::PendingVerification
                    || self.has_no_way_in(realm_id, &user)? =>
            {
                (
                    self.store_verification_token(realm_id, &user, None)?,
                    RegistrationMail::VerificationLink,
                )
            }
            owner => {
                let made_up = magic_link::generate_magic_link_token()?;
                let mail = match owner {
                    Some(_) => RegistrationMail::AccountExists,
                    None => RegistrationMail::Nothing,
                };
                (made_up.as_str().to_string(), mail)
            }
        };
        Ok(RegisterUserResponse {
            user_id: UserId::generate(),
            verification_token: Some(token),
            mail,
        })
    }

    fn has_no_way_in(&self, realm_id: &RealmId, user: &User) -> Result<bool, IdentityError> {
        let factors = self.second_factors(realm_id, user.id())?;
        Ok(user.status() == UserStatus::Active
            && factors.lacks_the_way_in(SignInMethod::Inbox)
            && self
                .list_external_identities_for_user(realm_id, user.id())?
                .is_empty())
    }

    fn validated_registration_profile(
        realm: &Realm,
        request: &RegisterUserRequest,
    ) -> Result<CreateUserRequest, IdentityError> {
        let email = validation::validate_email(&request.email)?;
        let first_name = validation::validate_name_part(&request.first_name, "First name")?;
        let last_name = validation::validate_name_part(&request.last_name, "Last name")?;
        let display_name = if request.display_name.trim().is_empty() {
            let synthesized = format!("{first_name} {last_name}").trim().to_string();
            if synthesized.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "Display name or first/last name is required".to_string(),
                });
            }
            validation::validate_display_name(&synthesized)?
        } else {
            validation::validate_display_name(&request.display_name)?
        };
        let profile = CreateUserRequest {
            email,
            display_name,
            first_name,
            last_name,
            ..Default::default()
        };
        if realm.config().allows_auth_method("password") {
            Self::check_first_password(
                realm.config().password_policy.as_ref(),
                (&profile.display_name, &profile.email),
                &request.password,
            )?;
        }
        Ok(profile)
    }

    fn check_first_password(
        policy: Option<&PasswordPolicy>,
        (display_name, email): (&str, &str),
        password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        validation::validate_password_length(password.as_bytes())?;
        validation::validate_password_floor(password.as_bytes())?;
        if let Some(policy) = policy {
            validation::validate_password_against_policy(
                password.as_bytes(),
                policy,
                Some(display_name),
                Some(email),
            )?;
        }
        Ok(())
    }

    pub(super) fn vet_first_password(
        &self,
        realm_id: &RealmId,
        user: &User,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        Self::check_first_password(
            self.password_policy_for_realm(realm_id)?.as_ref(),
            (user.display_name(), user.email()),
            password,
        )?;
        self.refuse_breached_password(realm_id, password, "new_user", user.email())
    }

    fn check_registration_policy(
        &self,
        realm_id: &RealmId,
        policy: &RegistrationPolicy,
        email: &str,
        request: &RegisterUserRequest,
    ) -> Result<(), IdentityError> {
        match policy {
            RegistrationPolicy::Disabled => {
                return Err(IdentityError::RegistrationDisabled);
            }
            RegistrationPolicy::Open => {}
            RegistrationPolicy::DomainRestricted(_) => check_email_domain(policy, email)?,
            RegistrationPolicy::InviteOnly => {
                let invited = match request.invitation_token.as_deref() {
                    Some(token) => self.invitation_details(realm_id, token),
                    None => Err(IdentityError::InvitationInvalid),
                };
                match invited {
                    Ok(invited) if invited.email.eq_ignore_ascii_case(email) => {}
                    Ok(_) | Err(IdentityError::InvitationInvalid) => {
                        return Err(IdentityError::RegistrationRequiresInvitation);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
}
