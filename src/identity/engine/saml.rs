#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SamlStoredKey {
    pub(crate) pkcs8: Vec<u8>,
    pub(crate) cert: Vec<u8>,
}
