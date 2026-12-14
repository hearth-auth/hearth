use serde::Deserialize;

#[derive(Deserialize)]
pub(super) struct ClientDataChallenge {
    #[serde(default)]
    pub(super) challenge: Option<String>,
}
