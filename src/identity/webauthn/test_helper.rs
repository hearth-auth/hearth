use super::*;
use aws_lc_rs::rand::SecureRandom as _;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

pub(crate) struct WebAuthnTestHelper {
    key_pair_pkcs8: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub rp_id: String,
}

impl WebAuthnTestHelper {
    pub fn new(rp_id: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("generate P-256 key");

        let mut cred_id = vec![0u8; 32];
        rng.fill(&mut cred_id).expect("random cred id");

        Self {
            key_pair_pkcs8: pkcs8.as_ref().to_vec(),
            credential_id: cred_id,
            rp_id: rp_id.to_string(),
        }
    }

    pub fn cose_public_key(&self) -> Vec<u8> {
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.key_pair_pkcs8)
                .expect("load key pair");

        let pub_key = key_pair.public_key().as_ref();
        assert_eq!(pub_key.len(), 65);
        let x = &pub_key[1..33];
        let y = &pub_key[33..65];

        let cose_map = ciborium::Value::Map(vec![
            (
                ciborium::Value::Integer(COSE_LABEL_KTY.into()),
                ciborium::Value::Integer(COSE_KTY_EC2.into()),
            ),
            (
                ciborium::Value::Integer(COSE_LABEL_ALG.into()),
                ciborium::Value::Integer(COSE_ALG_ES256.into()),
            ),
            (
                ciborium::Value::Integer(COSE_LABEL_CRV.into()),
                ciborium::Value::Integer(COSE_CRV_P256.into()),
            ),
            (
                ciborium::Value::Integer(COSE_LABEL_X.into()),
                ciborium::Value::Bytes(x.to_vec()),
            ),
            (
                ciborium::Value::Integer(COSE_LABEL_Y.into()),
                ciborium::Value::Bytes(y.to_vec()),
            ),
        ]);

        let mut buf = Vec::new();
        ciborium::into_writer(&cose_map, &mut buf).expect("encode COSE key");
        buf
    }

    pub fn build_auth_data(&self, sign_count: u32, include_credential: bool) -> Vec<u8> {
        let rp_id_hash =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, self.rp_id.as_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(rp_id_hash.as_ref());

        let flags: u8 = if include_credential { 0x41 } else { 0x01 };
        data.push(flags);

        data.extend_from_slice(&sign_count.to_be_bytes());

        if include_credential {
            data.extend_from_slice(&[0u8; 16]);
            let cred_id_len =
                u16::try_from(self.credential_id.len()).expect("credential id fits u16");
            data.extend_from_slice(&cred_id_len.to_be_bytes());
            data.extend_from_slice(&self.credential_id);
            data.extend_from_slice(&self.cose_public_key());
        }

        data
    }

    pub fn build_client_data_json(ceremony_type: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
        let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
        serde_json::to_vec(&serde_json::json!({
            "type": ceremony_type,
            "challenge": challenge_b64,
            "origin": origin,
        }))
        .expect("serialize clientDataJSON")
    }

    pub fn build_registration_response(
        &self,
        challenge: &[u8],
        origin: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        self.build_registration_response_with_extensions(challenge, origin, &[])
    }

    pub fn build_registration_response_with_extensions(
        &self,
        challenge: &[u8],
        origin: &str,
        extensions: &[(&str, bool)],
    ) -> (Vec<u8>, Vec<u8>) {
        let client_data_json = Self::build_client_data_json("webauthn.create", challenge, origin);
        let mut auth_data = self.build_auth_data(0, true);
        if !extensions.is_empty() {
            auth_data[32] |= 0x80;
            let map = ciborium::Value::Map(
                extensions
                    .iter()
                    .map(|(k, v)| {
                        (
                            ciborium::Value::Text((*k).to_string()),
                            ciborium::Value::Bool(*v),
                        )
                    })
                    .collect(),
            );
            ciborium::into_writer(&map, &mut auth_data).expect("encode extensions");
        }

        let att_obj = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("fmt".to_string()),
                ciborium::Value::Text("none".to_string()),
            ),
            (
                ciborium::Value::Text("attStmt".to_string()),
                ciborium::Value::Map(vec![]),
            ),
            (
                ciborium::Value::Text("authData".to_string()),
                ciborium::Value::Bytes(auth_data),
            ),
        ]);

        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode attestation");

        (client_data_json, att_bytes)
    }

    pub fn build_packed_registration_response(
        &self,
        challenge: &[u8],
        origin: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        let client_data_json = Self::build_client_data_json("webauthn.create", challenge, origin);
        let auth_data = self.build_auth_data(0, true);

        let client_data_hash =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &client_data_json);
        let mut signed_data = auth_data.clone();
        signed_data.extend_from_slice(client_data_hash.as_ref());

        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.key_pair_pkcs8)
                .expect("load key pair for signing");
        let sig = key_pair.sign(&rng, &signed_data).expect("sign");

        let att_obj = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("fmt".to_string()),
                ciborium::Value::Text("packed".to_string()),
            ),
            (
                ciborium::Value::Text("attStmt".to_string()),
                ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text("alg".to_string()),
                        ciborium::Value::Integer(COSE_ALG_ES256.into()),
                    ),
                    (
                        ciborium::Value::Text("sig".to_string()),
                        ciborium::Value::Bytes(sig.as_ref().to_vec()),
                    ),
                ]),
            ),
            (
                ciborium::Value::Text("authData".to_string()),
                ciborium::Value::Bytes(auth_data),
            ),
        ]);

        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode attestation");

        (client_data_json, att_bytes)
    }

    pub fn build_authentication_response(
        &self,
        challenge: &[u8],
        origin: &str,
        sign_count: u32,
        user_handle: Option<&str>,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
        let client_data_json = Self::build_client_data_json("webauthn.get", challenge, origin);
        let auth_data = self.build_auth_data(sign_count, false);

        let client_data_hash =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &client_data_json);
        let mut signed_data = auth_data.clone();
        signed_data.extend_from_slice(client_data_hash.as_ref());

        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.key_pair_pkcs8)
                .expect("load key pair");
        let sig = key_pair.sign(&rng, &signed_data).expect("sign");

        let handle = user_handle.map(|h| h.as_bytes().to_vec());

        (client_data_json, auth_data, sig.as_ref().to_vec(), handle)
    }

    pub fn build_auth_data_custom_rp(rp_id: &str, sign_count: u32) -> Vec<u8> {
        let rp_id_hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, rp_id.as_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(rp_id_hash.as_ref());
        data.push(0x01);
        data.extend_from_slice(&sign_count.to_be_bytes());
        data
    }

    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.key_pair_pkcs8)
                .expect("load key pair");
        let sig = key_pair.sign(&rng, data).expect("sign");
        sig.as_ref().to_vec()
    }
}
