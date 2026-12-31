use super::*;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use ciborium::Value;
use rcgen::{CertificateParams, CustomExtension, DnType, IsCa, KeyPair};

const ORIGIN: &str = "https://example.com";
const AAGUID: [u8; 16] = [7; 16];
const AAGUID_OID: [u64; 9] = [1, 3, 6, 1, 4, 1, 45724, 1, 1];

struct Maker {
    key: KeyPair,
    certificate: Vec<u8>,
}

fn maker(unit: &str, aaguid: Option<[u8; 16]>, ca: IsCa) -> Maker {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("attestation key");
    let mut params = CertificateParams::default();
    params.is_ca = ca;
    let name = &mut params.distinguished_name;
    name.push(DnType::OrganizationalUnitName, unit);
    if let Some(aaguid) = aaguid {
        let oid = [&AAGUID_OID[..], &[4]].concat();
        let content = [&[0x04, 0x10], &aaguid[..]].concat();
        let extension = CustomExtension::from_oid_content(&oid, content);
        params.custom_extensions.push(extension);
    }
    let certificate = params.self_signed(&key).expect("certificate");
    Maker {
        certificate: certificate.der().to_vec(),
        key,
    }
}

fn authenticator_maker(aaguid: Option<[u8; 16]>) -> Maker {
    maker("Authenticator Attestation", aaguid, IsCa::ExplicitNoCa)
}

impl Maker {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let key = self.key.serialize_der();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key).expect("key");
        let rng = aws_lc_rs::rand::SystemRandom::new();
        key.sign(&rng, data).expect("sign").as_ref().to_vec()
    }
}

struct Ceremony {
    helper: WebAuthnTestHelper,
    challenge: Vec<u8>,
    client_data: Vec<u8>,
    auth_data: Vec<u8>,
}

impl Ceremony {
    fn new(aaguid: [u8; 16]) -> Self {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("challenge");
        let client_data =
            WebAuthnTestHelper::build_client_data_json("webauthn.create", &challenge, ORIGIN);
        let mut auth_data = helper.build_auth_data(0, true);
        auth_data[37..53].copy_from_slice(&aaguid);
        Self {
            helper,
            challenge,
            client_data,
            auth_data,
        }
    }

    fn client_data_hash(&self) -> Vec<u8> {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.client_data)
            .as_ref()
            .to_vec()
    }

    fn packed_message(&self) -> Vec<u8> {
        [self.auth_data.clone(), self.client_data_hash()].concat()
    }

    fn u2f_message(&self) -> Vec<u8> {
        let (_, key) = extract_public_key_bytes(&self.helper.cose_public_key()).expect("key");
        [
            vec![0],
            self.auth_data[..32].to_vec(),
            self.client_data_hash(),
            self.helper.credential_id.clone(),
            key,
        ]
        .concat()
    }

    fn register(
        &self,
        format: &str,
        alg: Option<i64>,
        signature: Vec<u8>,
        chain: Vec<Vec<u8>>,
    ) -> Result<(), IdentityError> {
        let text = |name: &str| Value::Text(name.to_string());
        let chain = chain.into_iter().map(Value::Bytes).collect();
        let mut statement = vec![
            (text("sig"), Value::Bytes(signature)),
            (text("x5c"), Value::Array(chain)),
        ];
        if let Some(alg) = alg {
            statement.push((text("alg"), Value::Integer(alg.into())));
        }
        let object = Value::Map(vec![
            (text("fmt"), text(format)),
            (text("attStmt"), Value::Map(statement)),
            (text("authData"), Value::Bytes(self.auth_data.clone())),
        ]);
        let mut attestation = Vec::new();
        ciborium::into_writer(&object, &mut attestation).expect("encode");
        let pending = PendingWebAuthnChallenge {
            challenge: self.challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
            started_under: uuid::Uuid::nil(),
        };
        let policy = crate::identity::WebAuthnAttestationPolicy {
            allow_none: false,
            aaguid_allowlist: vec![],
            require_prf: false,
            require_large_blob: false,
        };
        complete_registration(
            &pending,
            &self.client_data,
            &attestation,
            ORIGIN,
            1_000_000,
            Some(&policy),
            &ClientExtensionResults::default(),
        )
        .map(|_| ())
    }

    fn packed(&self, maker: &Maker) -> Result<(), IdentityError> {
        let signature = maker.sign(&self.packed_message());
        let chain = vec![maker.certificate.clone()];
        self.register("packed", Some(COSE_ALG_ES256), signature, chain)
    }

    fn u2f(&self, maker: &Maker) -> Result<(), IdentityError> {
        let signature = maker.sign(&self.u2f_message());
        self.register("fido-u2f", None, signature, vec![maker.certificate.clone()])
    }
}

fn assert_refused(result: &Result<(), IdentityError>, case: &str) {
    assert!(
        matches!(result, Err(IdentityError::InvalidAttestation { .. })),
        "{case}: {result:?}"
    );
}

#[test]
fn a_security_key_that_signs_with_its_makers_certificate_is_registered() {
    let ceremony = Ceremony::new(AAGUID);
    for aaguid in [None, Some(AAGUID)] {
        let registered = ceremony.packed(&authenticator_maker(aaguid));
        registered.unwrap_or_else(|e| panic!("aaguid extension {aaguid:?}: {e}"));
    }
}

#[test]
fn a_u2f_security_key_is_registered() {
    Ceremony::new([0; 16])
        .u2f(&authenticator_maker(None))
        .expect("fido-u2f");
}

#[test]
fn a_certificate_that_is_not_one_of_an_authenticator_is_refused() {
    let ceremony = Ceremony::new(AAGUID);
    let other = authenticator_maker(Some([8; 16]));
    assert_refused(&ceremony.packed(&other), "another model of authenticator");
    let server = maker("Web server", None, IsCa::ExplicitNoCa);
    assert_refused(&ceremony.packed(&server), "a web server");
    let unlimited = rcgen::BasicConstraints::Unconstrained;
    let issuer = maker("Authenticator Attestation", None, IsCa::Ca(unlimited));
    assert_refused(&ceremony.packed(&issuer), "an issuer of certificates");
}

#[test]
fn a_statement_whose_signature_does_not_fit_is_refused() {
    let ceremony = Ceremony::new(AAGUID);
    let maker = authenticator_maker(None);
    let chain = || vec![maker.certificate.clone()];
    let packed = |alg, signature, chain| ceremony.register("packed", alg, signature, chain);
    let good = maker.sign(&ceremony.packed_message());

    let by_another = authenticator_maker(None).sign(&ceremony.packed_message());
    assert_refused(
        &packed(Some(COSE_ALG_ES256), by_another, chain()),
        "signed by another key",
    );
    let of_another = maker.sign(&Ceremony::new(AAGUID).packed_message());
    assert_refused(
        &packed(Some(COSE_ALG_ES256), of_another, chain()),
        "signature of another registration",
    );
    let self_signed = ceremony.helper.sign(&ceremony.packed_message());
    assert_refused(
        &packed(Some(COSE_ALG_ES256), self_signed, chain()),
        "signed by the passkey itself",
    );
    assert_refused(&packed(Some(-257), good.clone(), chain()), "another alg");
    assert_refused(&packed(Some(-65535), good.clone(), chain()), "SHA-1");
    assert_refused(
        &packed(Some(COSE_ALG_ES256), good.clone(), vec![vec![0; 32]]),
        "no certificate",
    );
    assert_refused(
        &packed(Some(COSE_ALG_ES256), good, vec![]),
        "an empty chain",
    );
}

#[test]
fn a_u2f_statement_that_does_not_fit_is_refused() {
    let maker = authenticator_maker(None);
    assert_refused(&Ceremony::new(AAGUID).u2f(&maker), "U2F with an AAGUID");
    let ceremony = Ceremony::new([0; 16]);
    let chain = vec![maker.certificate.clone()];
    let packed = maker.sign(&ceremony.packed_message());
    assert_refused(
        &ceremony.register("fido-u2f", None, packed, chain.clone()),
        "the message of another format",
    );
    let signature = maker.sign(&ceremony.u2f_message());
    let two = [chain.clone(), chain].concat();
    assert_refused(
        &ceremony.register("fido-u2f", None, signature, two),
        "two certificates",
    );
}
