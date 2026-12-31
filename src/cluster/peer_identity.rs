use std::sync::Arc;

use tokio_rustls::rustls::{
    self,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tonic::metadata::{MetadataMap, MetadataValue};
use x509_parser::extensions::{GeneralName, ParsedExtension};

use crate::cluster::types::{ClusterId, StoreDigest};

pub(crate) const CLUSTER_ID_KEY: &str = "x-hearth-cluster-id";
pub(crate) const SOURCE_NODE_KEY: &str = "x-hearth-source-node";
pub(crate) const TARGET_NODE_KEY: &str = "x-hearth-target-node";
pub(crate) const STORE_KEY: &str = "x-hearth-store-digest";
pub(crate) const TARGET_VOTES_KEY: &str = "x-hearth-target-votes";
pub(crate) const REFUSAL_KEY: &str = "x-hearth-peer-refusal";

pub const NODE_URI_PREFIX: &str = "urn:hearth:node:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerClaim {
    pub cluster_id: Option<ClusterId>,
    pub source: u64,
    pub target: u64,
    pub store: Option<StoreDigest>,
    pub target_votes: bool,
}

impl PeerClaim {
    pub(crate) fn stamp(&self, metadata: &mut MetadataMap) {
        if let Some(id) = self.cluster_id {
            if let Ok(value) = MetadataValue::try_from(id.as_uuid().to_string()) {
                metadata.insert(CLUSTER_ID_KEY, value);
            }
        }
        if let Some(Ok(value)) = self.store.map(|d| MetadataValue::try_from(hex::encode(d))) {
            metadata.insert(STORE_KEY, value);
        }
        if self.target_votes {
            metadata.insert(TARGET_VOTES_KEY, MetadataValue::from_static("1"));
        }
        metadata.insert(SOURCE_NODE_KEY, MetadataValue::from(self.source));
        metadata.insert(TARGET_NODE_KEY, MetadataValue::from(self.target));
    }

    pub(crate) fn read(metadata: &MetadataMap) -> Result<Self, PeerRefusal> {
        let text = |key: &str| -> Result<Option<&str>, PeerRefusal> {
            metadata
                .get(key)
                .map(|v| v.to_str().map_err(|_| PeerRefusal::MissingIdentity))
                .transpose()
        };
        let node = |key: &str| -> Result<u64, PeerRefusal> {
            text(key)?
                .and_then(|v| v.parse().ok())
                .ok_or(PeerRefusal::MissingIdentity)
        };
        let cluster_id = text(CLUSTER_ID_KEY)?
            .map(|v| {
                uuid::Uuid::parse_str(v)
                    .map(ClusterId::new)
                    .map_err(|_| PeerRefusal::MissingIdentity)
            })
            .transpose()?;
        let store = text(STORE_KEY)?
            .map(|v| {
                let mut digest = StoreDigest::default();
                hex::decode_to_slice(v, &mut digest)
                    .map(|()| digest)
                    .map_err(|_| PeerRefusal::MissingIdentity)
            })
            .transpose()?;
        Ok(Self {
            cluster_id,
            source: node(SOURCE_NODE_KEY)?,
            target: node(TARGET_NODE_KEY)?,
            store,
            target_votes: metadata.contains_key(TARGET_VOTES_KEY),
        })
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRefusal {
    MissingIdentity,
    CertificateMismatch,
    WrongNode,
    WrongCluster,
    NotAMember,
    Removed,
    OtherData,
    NoClusterYet,
    LostItsStore,
}

impl PeerRefusal {
    const ALL: [Self; 9] = [
        Self::MissingIdentity,
        Self::CertificateMismatch,
        Self::WrongNode,
        Self::WrongCluster,
        Self::NotAMember,
        Self::Removed,
        Self::OtherData,
        Self::NoClusterYet,
        Self::LostItsStore,
    ];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingIdentity => "MISSING_IDENTITY",
            Self::CertificateMismatch => "CERTIFICATE_MISMATCH",
            Self::WrongNode => "WRONG_NODE",
            Self::WrongCluster => "WRONG_CLUSTER",
            Self::NotAMember => "NOT_A_MEMBER",
            Self::Removed => "REMOVED",
            Self::OtherData => "OTHER_DATA",
            Self::NoClusterYet => "NO_CLUSTER_YET",
            Self::LostItsStore => "LOST_ITS_STORE",
        }
    }

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::MissingIdentity => {
                "the RPC names no source or target node ID (a peer of an older Hearth build?)"
            }
            Self::CertificateMismatch => {
                "the peer certificate does not name the node ID this RPC claims \
                 (URI SAN urn:hearth:node:<id>)"
            }
            Self::WrongNode => "this RPC is meant for another node ID",
            Self::WrongCluster => "this RPC comes from another cluster",
            Self::NotAMember => "the sender is not a member of this node's cluster",
            Self::Removed => "the sender was removed from this cluster",
            Self::OtherData => {
                "the node that refuses holds data, and the cluster of the sender was not formed \
                 from the same data. It did not join, and its data is unchanged. If its data is \
                 the data to keep, stop every node, replace the data directory of each other node \
                 by a copy of its data directory (without raft.db), and start them again. If the \
                 data of the cluster is the data to keep, stop the node that refuses. If it was \
                 never a member of the cluster, start it on an empty data directory. If it was \
                 one, replace it by a new node ID with `hearth cluster members replace`"
            }
            Self::NoClusterYet => {
                "the node that refuses belongs to no cluster yet and does not know that it may \
                 take part in this one: it is still asking its peers whether they belong to a \
                 cluster, or it has cluster.join_existing set and has not joined"
            }
            Self::LostItsStore => {
                "the node that refuses is a voter of the sender's cluster and has no record of \
                 it: it lost its data directory, and with it votes and writes that it had \
                 acknowledged. Replace it by a new node ID with `hearth cluster members replace`"
            }
        }
    }

    pub(crate) fn to_status(self) -> tonic::Status {
        let message = format!("{}: {}", self.code(), self.message());
        let mut status = match self {
            Self::CertificateMismatch => tonic::Status::permission_denied(message),
            _ => tonic::Status::failed_precondition(message),
        };
        status
            .metadata_mut()
            .insert(REFUSAL_KEY, MetadataValue::from_static(self.code()));
        status
    }

    pub(crate) fn from_status(status: &tonic::Status) -> Option<Self> {
        let code = status.metadata().get(REFUSAL_KEY)?.to_str().ok()?;
        Self::ALL.into_iter().find(|r| r.code() == code)
    }
}

impl std::fmt::Display for PeerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStanding {
    Pristine,
    Member,
    NotAMember,
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRpc {
    AppendEntries,
    Vote,
    InstallSnapshot,
    ForwardWrite,
    ForwardAuditedWrite,
    GetNodeInfo,
    ForwardMembershipChange,
    GetLeaderContact,
    TakeLeadership,
}

impl PeerRpc {
    const fn is_from_leader(self) -> bool {
        matches!(self, Self::AppendEntries | Self::InstallSnapshot)
    }

    const fn is_raft(self) -> bool {
        matches!(
            self,
            Self::AppendEntries | Self::InstallSnapshot | Self::Vote | Self::GetLeaderContact
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Serve,
    AdoptClusterId(ClusterId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstStart {
    Over,
    AsksItsPeers,
    JoinsOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPeer {
    pub node_id: u64,
    pub cluster_id: Option<ClusterId>,
    pub first_start: FirstStart,
    pub unshared_data: Option<StoreDigest>,
}

pub fn admit(
    local: LocalPeer,
    claim: &PeerClaim,
    cert_node: Option<u64>,
    rpc: PeerRpc,
    standing: impl FnOnce(u64) -> PeerStanding,
) -> Result<Admission, PeerRefusal> {
    if cert_node != Some(claim.source) {
        return Err(PeerRefusal::CertificateMismatch);
    }
    if claim.target != local.node_id {
        return Err(PeerRefusal::WrongNode);
    }
    let offered = match (local.cluster_id, claim.cluster_id) {
        (Some(ours), Some(theirs)) if ours == theirs => None,
        (Some(_), _) => return Err(PeerRefusal::WrongCluster),
        (None, Some(theirs)) if rpc.is_from_leader() => Some(theirs),
        (None, _) => None,
    };
    if rpc.is_raft() && local.cluster_id.is_none() {
        match local.first_start {
            FirstStart::JoinsOnly if claim.target_votes => return Err(PeerRefusal::LostItsStore),
            FirstStart::JoinsOnly if rpc.is_from_leader() => {}
            FirstStart::Over => {}
            FirstStart::AsksItsPeers | FirstStart::JoinsOnly => {
                return Err(PeerRefusal::NoClusterYet)
            }
        }
    }
    if rpc.is_raft() && local.unshared_data.is_some() && local.unshared_data != claim.store {
        return Err(PeerRefusal::OtherData);
    }
    match standing(claim.source) {
        PeerStanding::Retired => Err(PeerRefusal::Removed),
        PeerStanding::NotAMember if !rpc.is_raft() => Err(PeerRefusal::NotAMember),
        PeerStanding::Member | PeerStanding::Pristine | PeerStanding::NotAMember => {
            Ok(offered.map_or(Admission::Serve, Admission::AdoptClusterId))
        }
    }
}

#[must_use]
pub fn certificate_node_id(der: &[u8]) -> Option<u64> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let mut found: Option<u64> = None;
    for ext in cert.extensions() {
        let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() else {
            continue;
        };
        for name in &san.general_names {
            let GeneralName::URI(uri) = name else {
                continue;
            };
            let Some(id) = uri.strip_prefix(NODE_URI_PREFIX) else {
                continue;
            };
            let id = canonical_node_id(id)?;
            match found {
                Some(other) if other != id => return None,
                _ => found = Some(id),
            }
        }
    }
    found
}

fn canonical_node_id(text: &str) -> Option<u64> {
    let canonical =
        text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

struct WrongPeerCertificate {
    expected: u64,
    found: Option<u64>,
}

impl std::fmt::Debug for WrongPeerCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for WrongPeerCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.found {
            Some(found) => write!(
                f,
                "the peer certificate names node {found}, not node {} (URI SAN \
                 {NODE_URI_PREFIX}<id>)",
                self.expected
            ),
            None => write!(
                f,
                "the peer certificate names no node ID; node {} needs the URI SAN \
                 {NODE_URI_PREFIX}{}",
                self.expected, self.expected
            ),
        }
    }
}

impl std::error::Error for WrongPeerCertificate {}

#[derive(Debug)]
pub(crate) struct NodeIdServerVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    expected: u64,
}

impl NodeIdServerVerifier {
    pub(crate) fn new(ca_pem: &[u8], expected: u64) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            let cert = cert.map_err(|e| format!("cannot read the cluster CA PEM: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| format!("unusable cluster CA certificate: {e}"))?;
        }
        if roots.is_empty() {
            return Err("the cluster CA PEM holds no certificate".to_string());
        }
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
        let inner =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| format!("cannot build the peer certificate verifier: {e}"))?;
        Ok(Self { inner, expected })
    }
}

impl rustls::client::danger::ServerCertVerifier for NodeIdServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let found = certificate_node_id(end_entity);
        if found != Some(self.expected) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    WrongPeerCertificate {
                        expected: self.expected,
                        found,
                    },
                ))),
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
pub(crate) mod test_pki {
    pub(crate) struct TestCa {
        cert: rcgen::Certificate,
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    }

    pub(crate) struct TestLeaf {
        pub(crate) cert_pem: String,
        pub(crate) key_pem: String,
        pub(crate) der: Vec<u8>,
    }

    impl TestCa {
        pub(crate) fn new() -> Self {
            let mut params =
                rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let key = rcgen::KeyPair::generate().expect("ca key");
            let cert = params.self_signed(&key).expect("ca cert");
            Self {
                cert,
                issuer: rcgen::Issuer::new(params, key),
            }
        }

        pub(crate) fn pem(&self) -> String {
            self.cert.pem()
        }

        pub(crate) fn leaf_with_uris(&self, uris: &[String]) -> TestLeaf {
            let mut params = rcgen::CertificateParams::new(vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
            ])
            .expect("leaf params");
            for uri in uris {
                params.subject_alt_names.push(rcgen::SanType::URI(
                    rcgen::string::Ia5String::try_from(uri.as_str()).expect("ia5 uri"),
                ));
            }
            let key = rcgen::KeyPair::generate().expect("leaf key");
            let cert = params.signed_by(&key, &self.issuer).expect("leaf cert");
            TestLeaf {
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
                der: cert.der().to_vec(),
            }
        }

        pub(crate) fn leaf_for_node(&self, node: u64) -> TestLeaf {
            self.leaf_with_uris(&[format!("{}{node}", super::NODE_URI_PREFIX)])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_pki::TestCa;
    use super::*;

    const A: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xA));
    const B: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xB));

    fn local(cluster_id: Option<ClusterId>) -> LocalPeer {
        LocalPeer {
            node_id: 2,
            cluster_id,
            first_start: FirstStart::Over,
            unshared_data: None,
        }
    }

    fn claim(cluster_id: Option<ClusterId>, source: u64, target: u64) -> PeerClaim {
        PeerClaim {
            cluster_id,
            source,
            target,
            store: None,
            target_votes: false,
        }
    }

    #[test]
    fn a_node_without_a_cluster_takes_part_in_raft_only_when_it_may() {
        use FirstStart::{AsksItsPeers, JoinsOnly, Over};
        use PeerRefusal::{LostItsStore, NoClusterYet};
        let got = |first_start, target_votes, rpc| {
            let local = LocalPeer {
                first_start,
                ..local(None)
            };
            let claim = PeerClaim {
                target_votes,
                ..claim(Some(A), 1, 2)
            };
            admit(local, &claim, Some(1), rpc, member).err()
        };
        let (append, snapshot) = (PeerRpc::AppendEntries, PeerRpc::InstallSnapshot);
        for votes in [false, true] {
            for rpc in [append, snapshot, PeerRpc::Vote] {
                assert_eq!(got(AsksItsPeers, votes, rpc), Some(NoClusterYet));
                assert_eq!(got(Over, votes, rpc), None);
            }
            assert_eq!(got(AsksItsPeers, votes, PeerRpc::GetNodeInfo), None);
        }
        for rpc in [append, snapshot, PeerRpc::Vote] {
            assert_eq!(got(JoinsOnly, true, rpc), Some(LostItsStore));
        }
        assert_eq!(got(JoinsOnly, false, PeerRpc::Vote), Some(NoClusterYet));
        assert_eq!(got(JoinsOnly, false, append), None);
        assert_eq!(got(JoinsOnly, false, snapshot), None);
    }

    #[test]
    fn a_node_with_data_joins_only_a_cluster_formed_from_the_same_data() {
        let holds = |digest| LocalPeer {
            unshared_data: Some(digest),
            ..local(None)
        };
        let from = |store| PeerClaim {
            store,
            ..claim(Some(A), 1, 2)
        };
        for rpc in [
            PeerRpc::Vote,
            PeerRpc::AppendEntries,
            PeerRpc::InstallSnapshot,
        ] {
            for other in [None, Some([8; 32])] {
                let got = admit(holds([7; 32]), &from(other), Some(1), rpc, member);
                assert_eq!(got, Err(PeerRefusal::OtherData), "{rpc:?} {other:?}");
            }
            let got = admit(holds([7; 32]), &from(Some([7; 32])), Some(1), rpc, member);
            assert!(got.is_ok(), "{rpc:?}: {got:?}");
            let empty = admit(local(None), &from(Some([8; 32])), Some(1), rpc, member);
            assert!(empty.is_ok(), "an empty node joins: {rpc:?}: {empty:?}");
        }
        let asked = admit(
            holds([7; 32]),
            &from(None),
            Some(1),
            PeerRpc::GetNodeInfo,
            member,
        );
        assert_eq!(asked, Ok(Admission::Serve), "it still says what it holds");
    }

    #[test]
    fn the_store_digest_and_the_role_survive_the_metadata() {
        let sent = PeerClaim {
            store: Some([0xA7; 32]),
            target_votes: true,
            ..claim(Some(A), 1, 2)
        };
        let mut md = MetadataMap::new();
        sent.stamp(&mut md);
        assert_eq!(PeerClaim::read(&md), Ok(sent));

        md.insert(STORE_KEY, MetadataValue::from_static("a7"));
        assert_eq!(PeerClaim::read(&md), Err(PeerRefusal::MissingIdentity));
    }

    fn member(_: u64) -> PeerStanding {
        PeerStanding::Member
    }

    #[test]
    fn a_correct_rpc_is_served() {
        let got = admit(
            local(Some(A)),
            &claim(Some(A), 1, 2),
            Some(1),
            PeerRpc::Vote,
            member,
        );
        assert_eq!(got, Ok(Admission::Serve));
    }

    #[test]
    fn an_rpc_for_another_node_is_wrong_node() {
        let got = admit(
            local(Some(A)),
            &claim(Some(A), 1, 3),
            Some(1),
            PeerRpc::Vote,
            member,
        );
        assert_eq!(got, Err(PeerRefusal::WrongNode));
    }

    #[test]
    fn an_rpc_from_another_cluster_is_wrong_cluster() {
        let rpc = PeerRpc::AppendEntries;
        let got = admit(local(Some(A)), &claim(Some(B), 1, 2), Some(1), rpc, member);
        assert_eq!(got, Err(PeerRefusal::WrongCluster));
        let got = admit(local(Some(A)), &claim(None, 1, 2), Some(1), rpc, member);
        assert_eq!(got, Err(PeerRefusal::WrongCluster));
    }

    const RAFT_RPCS: [PeerRpc; 4] = [
        PeerRpc::AppendEntries,
        PeerRpc::InstallSnapshot,
        PeerRpc::Vote,
        PeerRpc::GetLeaderContact,
    ];
    const FORWARDED_RPCS: [PeerRpc; 5] = [
        PeerRpc::ForwardWrite,
        PeerRpc::ForwardAuditedWrite,
        PeerRpc::ForwardMembershipChange,
        PeerRpc::GetNodeInfo,
        PeerRpc::TakeLeadership,
    ];

    #[test]
    fn a_non_member_and_a_retired_node_get_their_own_codes() {
        for rpc in FORWARDED_RPCS {
            let got = admit(local(Some(A)), &claim(Some(A), 7, 2), Some(7), rpc, |_| {
                PeerStanding::NotAMember
            });
            assert_eq!(got, Err(PeerRefusal::NotAMember), "{rpc:?}");
        }
        for rpc in RAFT_RPCS.into_iter().chain(FORWARDED_RPCS) {
            let got = admit(local(Some(A)), &claim(Some(A), 3, 2), Some(3), rpc, |_| {
                PeerStanding::Retired
            });
            assert_eq!(got, Err(PeerRefusal::Removed), "{rpc:?}");
        }
    }

    #[test]
    fn a_raft_rpc_from_a_non_member_is_served() {
        let non_member = |_| PeerStanding::NotAMember;
        for rpc in RAFT_RPCS {
            let got = admit(
                local(Some(A)),
                &claim(Some(A), 7, 2),
                Some(7),
                rpc,
                non_member,
            );
            assert_eq!(got, Ok(Admission::Serve), "{rpc:?}");
            let got = admit(
                local(Some(A)),
                &claim(Some(B), 7, 2),
                Some(7),
                rpc,
                non_member,
            );
            assert_eq!(got, Err(PeerRefusal::WrongCluster), "{rpc:?}");
            let got = admit(
                local(Some(A)),
                &claim(Some(A), 7, 3),
                Some(7),
                rpc,
                non_member,
            );
            assert_eq!(got, Err(PeerRefusal::WrongNode), "{rpc:?}");
            let got = admit(
                local(Some(A)),
                &claim(Some(A), 7, 2),
                Some(1),
                rpc,
                non_member,
            );
            assert_eq!(got, Err(PeerRefusal::CertificateMismatch), "{rpc:?}");
        }
        for rpc in [PeerRpc::AppendEntries, PeerRpc::InstallSnapshot] {
            let got = admit(local(None), &claim(Some(A), 7, 2), Some(7), rpc, non_member);
            assert_eq!(got, Ok(Admission::AdoptClusterId(A)), "{rpc:?}");
        }
        let got = admit(
            local(None),
            &claim(Some(A), 7, 2),
            Some(7),
            PeerRpc::Vote,
            non_member,
        );
        assert_eq!(got, Ok(Admission::Serve));
    }

    #[test]
    fn a_certificate_for_another_node_is_a_mismatch() {
        let rpc = PeerRpc::Vote;
        let got = admit(local(Some(A)), &claim(Some(A), 5, 2), Some(2), rpc, member);
        assert_eq!(got, Err(PeerRefusal::CertificateMismatch));
        let got = admit(local(Some(A)), &claim(Some(A), 5, 2), None, rpc, member);
        assert_eq!(got, Err(PeerRefusal::CertificateMismatch));
    }

    #[test]
    fn the_certificate_is_checked_before_the_standing() {
        let got = admit(
            local(Some(A)),
            &claim(Some(A), 5, 2),
            Some(2),
            PeerRpc::Vote,
            |_| panic!("standing looked up before the certificate check"),
        );
        assert_eq!(got, Err(PeerRefusal::CertificateMismatch));
    }

    #[test]
    fn a_pristine_node_adopts_a_leaders_cluster_id_only() {
        let pristine = |_| PeerStanding::Pristine;
        for rpc in [PeerRpc::AppendEntries, PeerRpc::InstallSnapshot] {
            let got = admit(local(None), &claim(Some(A), 1, 2), Some(1), rpc, pristine);
            assert_eq!(got, Ok(Admission::AdoptClusterId(A)), "{rpc:?}");
        }
        for rpc in [
            PeerRpc::Vote,
            PeerRpc::ForwardWrite,
            PeerRpc::ForwardAuditedWrite,
            PeerRpc::GetNodeInfo,
            PeerRpc::ForwardMembershipChange,
            PeerRpc::GetLeaderContact,
            PeerRpc::TakeLeadership,
        ] {
            let got = admit(local(None), &claim(Some(A), 1, 2), Some(1), rpc, pristine);
            assert_eq!(got, Ok(Admission::Serve), "{rpc:?}");
        }
        let got = admit(
            local(None),
            &claim(None, 1, 2),
            Some(1),
            PeerRpc::Vote,
            pristine,
        );
        assert_eq!(got, Ok(Admission::Serve));
    }

    #[test]
    fn a_member_without_a_cluster_id_adopts_a_leaders_cluster_id() {
        for rpc in [PeerRpc::AppendEntries, PeerRpc::InstallSnapshot] {
            let got = admit(local(None), &claim(Some(A), 1, 2), Some(1), rpc, member);
            assert_eq!(got, Ok(Admission::AdoptClusterId(A)), "{rpc:?}");
            let got = admit(local(None), &claim(None, 1, 2), Some(1), rpc, member);
            assert_eq!(got, Ok(Admission::Serve), "{rpc:?} without an ID");
        }
        for rpc in [
            PeerRpc::Vote,
            PeerRpc::ForwardWrite,
            PeerRpc::ForwardAuditedWrite,
            PeerRpc::GetNodeInfo,
            PeerRpc::ForwardMembershipChange,
            PeerRpc::GetLeaderContact,
            PeerRpc::TakeLeadership,
        ] {
            let got = admit(local(None), &claim(Some(A), 1, 2), Some(1), rpc, member);
            assert_eq!(got, Ok(Admission::Serve), "{rpc:?}");
        }
    }

    #[test]
    fn a_node_with_a_cluster_id_never_adopts_another() {
        let standings = [PeerStanding::Pristine, PeerStanding::Member];
        let rpcs = [
            PeerRpc::AppendEntries,
            PeerRpc::InstallSnapshot,
            PeerRpc::Vote,
            PeerRpc::ForwardWrite,
            PeerRpc::ForwardAuditedWrite,
            PeerRpc::GetNodeInfo,
            PeerRpc::ForwardMembershipChange,
            PeerRpc::GetLeaderContact,
            PeerRpc::TakeLeadership,
        ];
        let cases = [
            (Some(A), Ok(Admission::Serve)),
            (Some(B), Err(PeerRefusal::WrongCluster)),
            (None, Err(PeerRefusal::WrongCluster)),
        ];
        for standing in standings {
            for rpc in rpcs {
                for (sent, want) in cases {
                    let sender = claim(sent, 1, 2);
                    let got = admit(local(Some(A)), &sender, Some(1), rpc, |_| standing);
                    assert_eq!(got, want, "{standing:?} {rpc:?} {sent:?}");
                }
            }
        }
    }

    #[test]
    fn a_claim_round_trips_through_metadata() {
        let mut md = MetadataMap::new();
        let sent = claim(Some(A), 1, 2);
        sent.stamp(&mut md);
        assert_eq!(PeerClaim::read(&md), Ok(sent));

        let mut md = MetadataMap::new();
        claim(None, 4, 9).stamp(&mut md);
        assert!(md.get(CLUSTER_ID_KEY).is_none());
        assert_eq!(PeerClaim::read(&md), Ok(claim(None, 4, 9)));
    }

    #[test]
    fn a_claim_without_node_ids_is_missing_identity() {
        assert_eq!(
            PeerClaim::read(&MetadataMap::new()),
            Err(PeerRefusal::MissingIdentity)
        );
        let mut md = MetadataMap::new();
        md.insert(SOURCE_NODE_KEY, MetadataValue::from_static("one"));
        md.insert(TARGET_NODE_KEY, MetadataValue::from_static("2"));
        assert_eq!(PeerClaim::read(&md), Err(PeerRefusal::MissingIdentity));
    }

    #[test]
    fn each_refusal_round_trips_through_its_status() {
        for refusal in PeerRefusal::ALL {
            let status = refusal.to_status();
            assert!(status.message().starts_with(refusal.code()));
            assert_eq!(PeerRefusal::from_status(&status), Some(refusal));
        }
        assert_eq!(
            PeerRefusal::CertificateMismatch.to_status().code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            PeerRefusal::WrongNode.to_status().code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            PeerRefusal::from_status(&tonic::Status::internal("x")),
            None
        );
    }

    #[test]
    fn certificate_node_id_reads_the_uri_san() {
        let ca = TestCa::new();
        assert_eq!(certificate_node_id(&ca.leaf_for_node(7).der), Some(7));
        assert_eq!(certificate_node_id(&ca.leaf_with_uris(&[]).der), None);
        let spiffe = ["spiffe://example.org/x".to_string()];
        assert_eq!(certificate_node_id(&ca.leaf_with_uris(&spiffe).der), None);
        let two = [format!("{NODE_URI_PREFIX}1"), format!("{NODE_URI_PREFIX}2")];
        assert_eq!(certificate_node_id(&ca.leaf_with_uris(&two).der), None);
        let twice = [format!("{NODE_URI_PREFIX}7"), format!("{NODE_URI_PREFIX}7")];
        assert_eq!(certificate_node_id(&ca.leaf_with_uris(&twice).der), Some(7));
        let bad = [format!("{NODE_URI_PREFIX}x")];
        assert_eq!(certificate_node_id(&ca.leaf_with_uris(&bad).der), None);
        assert_eq!(certificate_node_id(b"not a certificate"), None);
    }

    #[test]
    fn certificate_node_id_refuses_a_non_canonical_node_id() {
        let ca = TestCa::new();
        for id in ["+5", "05", "005", "", " 5", "5 "] {
            let uri = [format!("{NODE_URI_PREFIX}{id}")];
            assert_eq!(
                certificate_node_id(&ca.leaf_with_uris(&uri).der),
                None,
                "{id:?}"
            );
        }
        assert_eq!(certificate_node_id(&ca.leaf_for_node(0).der), Some(0));
        assert_eq!(certificate_node_id(&ca.leaf_for_node(50).der), Some(50));
    }
}
