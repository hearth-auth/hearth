use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SECRET_BYTES: usize = 16;

pub const BACKUP_TOKEN_PREFIX: &str = "hearth_backup_";

const SHORTEST_TOKEN_PART_TO_HIDE: usize = 8;

#[must_use]
pub fn random_secret_bytes() -> [u8; SECRET_BYTES] {
    let mut buf = [0u8; SECRET_BYTES];
    OsRng.fill_bytes(&mut buf);
    buf
}

#[must_use]
pub fn random_secret_hex() -> String {
    hex::encode(random_secret_bytes())
}

#[must_use]
pub fn random_secret_uuid() -> Uuid {
    Uuid::from_bytes(random_secret_bytes())
}

#[must_use]
pub fn ct_eq_secret(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    ha.ct_eq(&hb).into()
}

#[must_use]
pub fn ct_eq_secret_str(a: &str, b: &str) -> bool {
    ct_eq_secret(a.as_bytes(), b.as_bytes())
}

#[must_use]
pub fn ct_eq_secret_opt(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => ct_eq_secret_str(a, b),
        _ => false,
    }
}

#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct FormSecret(String);

impl FormSecret {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl std::ops::Deref for FormSecret {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for FormSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FormSecret(<redacted>)")
    }
}

impl<'de> serde::Deserialize<'de> for FormSecret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

#[must_use]
pub fn hide_backup_tokens(text: &str, mask: &str) -> String {
    let mut parts = text.split(BACKUP_TOKEN_PREFIX);
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let rest = part.trim_start_matches(|c: char| c.is_ascii_hexdigit());
        let is_token = part.len() - rest.len() >= SHORTEST_TOKEN_PART_TO_HIDE;
        out.push_str(if is_token { mask } else { BACKUP_TOKEN_PREFIX });
        out.push_str(if is_token { rest } else { part });
    }
    out
}

#[cfg(test)]
pub(crate) fn assert_zeroize_on_drop<T: ZeroizeOnDrop>(_: &T) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_all_128_bits_vary(samples: &[[u8; 16]]) {
        let mut seen_zero = [false; 128];
        let mut seen_one = [false; 128];
        for s in samples {
            for bit in 0..128 {
                let set = s[bit / 8] & (0x80 >> (bit % 8)) != 0;
                if set {
                    seen_one[bit] = true;
                } else {
                    seen_zero[bit] = true;
                }
            }
        }
        for bit in 0..128 {
            assert!(
                seen_zero[bit] && seen_one[bit],
                "bit {bit} never took both values across {} samples — \
                 it is structurally fixed, so the value carries < 128 bits",
                samples.len()
            );
        }
    }

    #[test]
    fn random_secret_bytes_uses_all_128_bits() {
        let samples: Vec<[u8; 16]> = (0..256).map(|_| random_secret_bytes()).collect();
        assert_all_128_bits_vary(&samples);
    }

    #[test]
    fn random_secret_uuid_uses_all_128_bits() {
        let samples: Vec<[u8; 16]> = (0..256).map(|_| *random_secret_uuid().as_bytes()).collect();
        assert_all_128_bits_vary(&samples);
    }

    #[test]
    fn random_secret_hex_decodes_to_16_bytes() {
        let s = random_secret_hex();
        assert_eq!(s.len(), 32, "expected 32 hex characters");
        let decoded = hex::decode(&s).expect("valid hex");
        assert_eq!(decoded.len(), SECRET_BYTES);
    }

    #[test]
    fn random_secret_hex_uses_all_128_bits() {
        let samples: Vec<[u8; 16]> = (0..256)
            .map(|_| {
                let mut out = [0u8; 16];
                let raw = hex::decode(random_secret_hex()).expect("valid hex");
                out.copy_from_slice(&raw);
                out
            })
            .collect();
        assert_all_128_bits_vary(&samples);
    }

    #[test]
    fn random_secret_uuid_round_trips_through_string() {
        let u = random_secret_uuid();
        let parsed: Uuid = u.to_string().parse().expect("full-entropy UUID must parse");
        assert_eq!(u, parsed);
    }

    #[test]
    fn ct_eq_secret_matches_equality_semantics() {
        assert!(ct_eq_secret_str("abc", "abc"));
        assert!(!ct_eq_secret_str("abc", "abd"));
        assert!(!ct_eq_secret_str("abc", "abcd"));
        assert!(!ct_eq_secret_str("", "a"));
        assert!(ct_eq_secret_str("", ""));
    }

    #[test]
    fn ct_eq_secret_opt_requires_both_sides() {
        assert!(ct_eq_secret_opt(Some("x"), Some("x")));
        assert!(!ct_eq_secret_opt(Some("x"), Some("y")));
        assert!(!ct_eq_secret_opt(None, Some("x")));
        assert!(!ct_eq_secret_opt(Some("x"), None));
        assert!(!ct_eq_secret_opt(None, None));
    }

    #[derive(serde::Deserialize, Debug)]
    struct Body {
        name: String,
        secret: FormSecret,
        #[serde(default)]
        maybe: Option<FormSecret>,
    }

    #[test]
    fn form_secret_deserializes_from_a_urlencoded_form() {
        let body: Body = serde_urlencoded::from_str("name=a&secret=CANARY-f0rm&maybe=CANARY-opt")
            .expect("form parses");
        assert_eq!(body.name, "a");
        assert_eq!(body.secret.expose(), "CANARY-f0rm");
        assert_eq!(
            body.maybe.as_ref().map(FormSecret::expose),
            Some("CANARY-opt")
        );
        assert_zeroize_on_drop(&body.secret);
        assert_zeroize_on_drop(&body.maybe);
    }

    #[test]
    fn form_secret_deserializes_from_json_and_defaults_when_absent() {
        let body: Body =
            serde_json::from_str(r#"{"name":"a","secret":"CANARY-js0n"}"#).expect("json parses");
        assert_eq!(body.secret.expose(), "CANARY-js0n");
        assert!(body.maybe.is_none(), "an absent optional secret is None");
    }

    #[test]
    fn form_secret_debug_never_prints_the_value() {
        let body: Body = serde_urlencoded::from_str("name=a&secret=CANARY-f0rm&maybe=CANARY-opt")
            .expect("form parses");
        let dbg = format!("{body:?}");
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
        assert!(
            dbg.contains("name: \"a\""),
            "non-secret fields still print: {dbg}"
        );
    }

    #[test]
    fn form_secret_zeroize_wipes_the_buffer() {
        let mut s = FormSecret::new("CANARY-wipe".to_string());
        assert_eq!(s.len(), 11);
        zeroize::Zeroize::zeroize(&mut s);
        assert!(s.is_empty(), "zeroize must leave no content behind");
    }

    #[test]
    fn a_text_loses_every_token_and_nothing_else() {
        let (token, hash) = (
            format!("{BACKUP_TOKEN_PREFIX}{}", random_secret_hex()),
            "ab".repeat(32),
        );
        let (token, prefix) = (token.as_str(), BACKUP_TOKEN_PREFIX);
        let text = format!("{token}: \"{token}\", {prefix} {hash} {prefix}store {prefix}cafe");
        let hidden = format!("***: \"***\", {prefix} {hash} {prefix}store {prefix}cafe");
        assert_eq!(hide_backup_tokens(&text, "***"), hidden);
    }
}
