use std::fmt;

#[non_exhaustive]
#[derive(Debug)]
pub enum TransportError {
    Connect(Box<dyn std::error::Error + Send + Sync>),
    Rpc(tonic::Status),
    Serialize(String),
    Deserialize(String),
    TooLarge(usize),
    Tls(String),
    Internal(String),
    InjectedPartition(u64),
    Timeout(std::time::Duration),
    InjectedLostReply(u64),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "peer connect: {e}"),
            Self::Rpc(s) => write!(f, "peer RPC: code={}, message={}", s.code(), s.message()),
            Self::Serialize(e) => write!(f, "payload serialize: {e}"),
            Self::Deserialize(e) => write!(f, "payload deserialize: {e}"),
            Self::Tls(e) => write!(f, "TLS: {e}"),
            Self::Internal(e) => write!(f, "internal: {e}"),
            Self::TooLarge(n) => write!(
                f,
                "a {n}-byte peer message exceeds the {}-byte limit",
                crate::cluster::wire::MAX_PEER_MESSAGE_BYTES
            ),
            Self::Timeout(d) => write!(f, "no answer within {} ms", d.as_millis()),
            Self::InjectedLostReply(peer) => {
                write!(f, "injected fault: the reply from peer {peer} was lost")
            }
            Self::InjectedPartition(peer) => {
                write!(
                    f,
                    "injected partition: peer {peer} is isolated from this node"
                )
            }
        }
    }
}

impl std::error::Error for TransportError {}
