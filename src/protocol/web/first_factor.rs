use crate::core::{IdpId, Timestamp};
use crate::identity::{MfaProof, ProviderSignIn, SignInMethod};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstFactor {
    Password,
    Passkey,
    Federated(Option<ProviderSignIn>),
    Inbox,
    VerifiedPasskey,
}

impl FirstFactor {
    #[must_use]
    pub fn proof_after_email_otp(self) -> MfaProof {
        match self {
            Self::VerifiedPasskey => MfaProof::ProvedWebAuthn,
            Self::Password | Self::Passkey | Self::Federated(_) | Self::Inbox => MfaProof::EmailOtp,
        }
    }

    #[must_use]
    pub fn allows_email_otp(self) -> bool {
        self != Self::Inbox
    }

    #[must_use]
    pub fn proof(self) -> MfaProof {
        match self {
            Self::VerifiedPasskey => MfaProof::ProvedWebAuthn,
            Self::Passkey => MfaProof::PasskeyPossession,
            Self::Password | Self::Federated(_) | Self::Inbox => MfaProof::None,
        }
    }

    #[must_use]
    pub fn of_sign_in(method: SignInMethod) -> Self {
        match method {
            SignInMethod::Unknown | SignInMethod::Password => Self::Password,
            SignInMethod::Passkey => Self::Passkey,
            SignInMethod::Inbox => Self::Inbox,
            SignInMethod::Federated => Self::Federated(None),
            SignInMethod::FederatedBy(provider) => Self::Federated(Some(provider)),
        }
    }

    #[must_use]
    pub fn sign_in_method(self) -> SignInMethod {
        match self {
            Self::Password => SignInMethod::Password,
            Self::Passkey | Self::VerifiedPasskey => SignInMethod::Passkey,
            Self::Federated(Some(provider)) => SignInMethod::FederatedBy(provider),
            Self::Federated(None) => SignInMethod::Federated,
            Self::Inbox => SignInMethod::Inbox,
        }
    }

    pub(super) fn wire(self) -> String {
        match self {
            Self::Password => "p".to_string(),
            Self::Passkey => "k".to_string(),
            Self::Federated(None) => "f".to_string(),
            Self::Federated(Some(provider)) => {
                let connector = provider.connector();
                let until = provider.until().map(|at| at.as_micros());
                let until = until.map(|micros| micros.to_string()).unwrap_or_default();
                let at = provider
                    .authenticated_at()
                    .map(|at| format!("~{}", at.as_micros()))
                    .unwrap_or_default();
                format!("f~{}~{until}{at}", connector.as_uuid())
            }
            Self::Inbox => "i".to_string(),
            Self::VerifiedPasskey => "v".to_string(),
        }
    }

    pub(super) fn from_wire(s: &str) -> Option<Self> {
        match s {
            "p" => Some(Self::Password),
            "k" => Some(Self::Passkey),
            "i" => Some(Self::Inbox),
            "f" => Some(Self::Federated(None)),
            "v" => Some(Self::VerifiedPasskey),
            provider => {
                let (connector, until) = provider.strip_prefix("f~")?.split_once('~')?;
                let connector = IdpId::new(connector.parse().ok()?);
                let (until, at) = until.split_once('~').unwrap_or((until, ""));
                let time = |micros: &str| match micros {
                    "" => Some(None),
                    micros => Some(Some(Timestamp::from_micros(micros.parse().ok()?))),
                };
                let provider =
                    ProviderSignIn::new(&connector, time(until)?).authenticated(time(at)?);
                Some(Self::Federated(Some(provider)))
            }
        }
    }
}
