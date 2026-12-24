use std::fmt;

use serde::de::{DeserializeOwned, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const MAX_PEER_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

pub const MAX_COMMAND_BYTES: usize = 4 * 1024 * 1024;

pub const APPEND_BATCH_BYTES: usize = 2 * 1024 * 1024;

pub(crate) const BATCH_STEP_BYTES: usize = 64 * 1024;

pub const SNAPSHOT_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    ciborium::from_reader(bytes).map_err(|e| e.to_string())
}

pub(crate) fn encoded_len<T: Serialize>(value: &T) -> Result<usize, String> {
    let mut counter = ByteCounter(0);
    ciborium::into_writer(value, &mut counter).map_err(|e| e.to_string())?;
    Ok(counter.0)
}

struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ByteStr<'a>(&'a [u8]);

impl Serialize for ByteStr<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
    }
}

struct ByteBuf(Vec<u8>);

impl<'de> Deserialize<'de> for ByteBuf {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_byte_buf(ByteBufVisitor).map(ByteBuf)
    }
}

struct ByteBufVisitor;

impl<'de> Visitor<'de> for ByteBufVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a byte string")
    }

    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
        Ok(v.to_vec())
    }

    fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(64 * 1024));
        while let Some(b) = seq.next_element::<u8>()? {
            out.push(b);
        }
        Ok(out)
    }
}

pub(crate) mod bytes {
    use super::{ByteBuf, ByteStr};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        ByteStr(v).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        ByteBuf::deserialize(d).map(|b| b.0)
    }
}

pub(crate) mod byte_list {
    use super::{ByteBuf, ByteStr};
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for item in v {
            seq.serialize_element(&ByteStr(item))?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<ByteBuf>::deserialize(d).map(|v| v.into_iter().map(|b| b.0).collect())
    }
}

type BytePairs = Vec<(Vec<u8>, Vec<u8>)>;

pub(crate) mod byte_pairs {
    use super::{ByteBuf, ByteStr};
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        v: &[(Vec<u8>, Vec<u8>)],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for (k, val) in v {
            seq.serialize_element(&(ByteStr(k), ByteStr(val)))?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<super::BytePairs, D::Error> {
        Vec::<(ByteBuf, ByteBuf)>::deserialize(d)
            .map(|v| v.into_iter().map(|(k, val)| (k.0, val.0)).collect())
    }
}

pub(crate) mod preconditions {
    use super::{ByteBuf, ByteStr};
    use crate::storage::Precondition;
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &[Precondition], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for c in v {
            seq.serialize_element(&(ByteStr(&c.key), c.expected.as_deref().map(ByteStr)))?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<Precondition>, D::Error> {
        Vec::<(ByteBuf, Option<ByteBuf>)>::deserialize(d).map(|v| {
            v.into_iter()
                .map(|(key, expected)| Precondition {
                    key: key.0,
                    expected: expected.map(|b| b.0),
                })
                .collect()
        })
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireInstallSnapshot {
    vote: openraft::Vote<u64>,
    meta: openraft::SnapshotMeta<u64, crate::cluster::types::HearthNode>,
    offset: u64,
    #[serde(with = "bytes")]
    data: Vec<u8>,
    done: bool,
}

type InstallSnapshotReq =
    openraft::raft::InstallSnapshotRequest<crate::cluster::types::HearthRaftConfig>;

impl From<InstallSnapshotReq> for WireInstallSnapshot {
    fn from(r: InstallSnapshotReq) -> Self {
        Self {
            vote: r.vote,
            meta: r.meta,
            offset: r.offset,
            data: r.data,
            done: r.done,
        }
    }
}

impl From<WireInstallSnapshot> for InstallSnapshotReq {
    fn from(w: WireInstallSnapshot) -> Self {
        Self {
            vote: w.vote,
            meta: w.meta,
            offset: w.offset,
            data: w.data,
            done: w.done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::types::{HearthLogResponse, RaftCommand};
    use crate::core::RealmId;
    use crate::storage::Precondition;

    fn sample() -> RaftCommand {
        RaftCommand::WriteBatch {
            leader_timestamp: 42,
            realm: RealmId::new(uuid::Uuid::nil()),
            puts: vec![
                (b"k1".to_vec(), vec![0xFF; 300]),
                (b"k2".to_vec(), Vec::new()),
            ],
            deletes: vec![b"gone".to_vec()],
        }
    }

    fn conditional_sample() -> RaftCommand {
        RaftCommand::WriteBatchIf {
            leader_timestamp: 42,
            realm: RealmId::new(uuid::Uuid::nil()),
            conditions: vec![
                Precondition::unchanged(b"row".to_vec(), vec![0xFF; 300]),
                Precondition::unchanged(b"empty".to_vec(), Vec::new()),
                Precondition::absent(b"index".to_vec()),
            ],
            puts: vec![(b"row".to_vec(), vec![1; 300])],
            deletes: vec![b"gone".to_vec()],
        }
    }

    #[test]
    fn cbor_encodes_byte_fields_as_byte_strings() {
        let cmd = RaftCommand::Put {
            leader_timestamp: 1,
            realm: RealmId::new(uuid::Uuid::nil()),
            key: b"k".to_vec(),
            value: vec![200; 1024 * 1024],
        };
        let wire = encode(&cmd).unwrap();
        assert!(
            wire.len() < 1024 * 1024 + 256,
            "a 1 MiB value took {} bytes on the wire",
            wire.len()
        );
        assert!(serde_json::to_vec(&cmd).unwrap().len() > 3 * 1024 * 1024);
        assert!(cmd.wire_size_estimate() >= wire.len());
    }

    #[test]
    fn cbor_round_trips_every_byte_field_shape() {
        for cmd in [sample(), conditional_sample()] {
            let back: RaftCommand = decode(&encode(&cmd).unwrap()).unwrap();
            assert_eq!(format!("{back:?}"), format!("{cmd:?}"));
            assert!(cmd.wire_size_estimate() >= encode(&cmd).unwrap().len());
            let logged: RaftCommand =
                serde_json::from_str(&serde_json::to_string(&cmd).unwrap()).unwrap();
            assert_eq!(format!("{logged:?}"), format!("{cmd:?}"));
        }
        let resp = HearthLogResponse {
            success: false,
            payload: vec![1, 2, 3],
        };
        let back: HearthLogResponse = decode(&encode(&resp).unwrap()).unwrap();
        assert_eq!((back.success, back.payload), (false, vec![1, 2, 3]));
    }

    #[test]
    fn json_log_entries_keep_their_encoding_and_still_decode() {
        let json = serde_json::to_string(&sample()).unwrap();
        assert!(
            json.contains("[[[107,49],[255,255")
                && json.contains(r#""deletes":[[103,111,110,101]]"#),
            "the JSON encoding of byte fields changed: {json}"
        );
        let back: RaftCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(format!("{back:?}"), format!("{:?}", sample()));
    }
}
