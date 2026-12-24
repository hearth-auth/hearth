use std::collections::BTreeSet;

use crate::core::UserId;
use crate::identity::types::User;

pub(crate) type IndexPut = (Vec<u8>, Vec<u8>);

pub(crate) const OUTBOX_PREFIX: &[u8] = b"usr:srch:ob:";
pub(crate) const FORWARD_PREFIX: &[u8] = b"usr:srch:fwd:";
pub(crate) const DOC_PREFIX: &[u8] = b"usr:srch:doc:";
pub(crate) const SEQ_KEY: &[u8] = b"usr:srch:seq";
pub(crate) const GENERATION_KEY: &[u8] = b"usr:srch:gen";
pub(crate) const POSTING_PREFIX: &[u8] = b"usr:srch:p:";

pub(crate) const MAX_WRITE_BYTES: usize = 256 * 1024;

pub(crate) const TRIGRAM_LEN: usize = 12;
const BUCKET_BITS: u32 = 16;
const BUCKET_LEN: usize = 6;
const NONCE_LEN: usize = 8;
const ID_LEN: usize = 16;

const LIST_TAG: u8 = 0;
const BITMAP_TAG: u8 = 1;
const BITMAP_LEN: usize = 1 << (BUCKET_BITS - 3);

pub(crate) type Trigram = [char; 3];

pub(crate) fn trigrams_of(text: &str) -> BTreeSet<Trigram> {
    let chars: Vec<char> = text.to_lowercase().chars().collect();
    chars.windows(3).map(|w| [w[0], w[1], w[2]]).collect()
}

pub(crate) fn user_trigrams(user: &User) -> BTreeSet<Trigram> {
    let mut set = trigrams_of(user.email());
    set.extend(trigrams_of(user.display_name()));
    set
}

pub(crate) fn encode_trigram(trigram: &Trigram) -> [u8; TRIGRAM_LEN] {
    let mut out = [0; TRIGRAM_LEN];
    let (slots, _) = out.as_chunks_mut::<4>();
    for (slot, c) in slots.iter_mut().zip(trigram) {
        *slot = u32::from(*c).to_be_bytes();
    }
    out
}

pub(crate) fn decode_trigram(bytes: &[u8]) -> Option<Trigram> {
    if bytes.len() != TRIGRAM_LEN {
        return None;
    }
    let mut out = ['\0'; 3];
    let (chunks, _) = bytes.as_chunks::<4>();
    for (c, chunk) in out.iter_mut().zip(chunks) {
        *c = char::from_u32(u32::from_be_bytes(*chunk))?;
    }
    Some(out)
}

pub(crate) fn posting_key(trigram: &Trigram, docid: u64) -> Vec<u8> {
    let mut key = posting_prefix(trigram);
    key.extend_from_slice(&bucket_of(docid).to_be_bytes()[8 - BUCKET_LEN..]);
    key
}

pub(crate) fn posting_prefix(trigram: &Trigram) -> Vec<u8> {
    let mut key = Vec::with_capacity(POSTING_PREFIX.len() + TRIGRAM_LEN + BUCKET_LEN);
    key.extend_from_slice(POSTING_PREFIX);
    key.extend_from_slice(&encode_trigram(trigram));
    key
}

pub(crate) fn posting_bucket(trigram_prefix: &[u8], key: &[u8]) -> Option<u64> {
    let raw = key.strip_prefix(trigram_prefix)?;
    if raw.len() != BUCKET_LEN {
        return None;
    }
    let mut be = [0u8; 8];
    be[8 - BUCKET_LEN..].copy_from_slice(raw);
    Some(u64::from_be_bytes(be))
}

pub(crate) fn forward_key(user_id: &UserId) -> Vec<u8> {
    let mut key = FORWARD_PREFIX.to_vec();
    key.extend_from_slice(user_id.as_uuid().as_bytes());
    key
}

pub(crate) fn doc_key(docid: u64) -> Vec<u8> {
    let mut key = DOC_PREFIX.to_vec();
    key.extend_from_slice(&docid.to_be_bytes());
    key
}

pub(crate) fn next_generation(current: Option<&[u8]>) -> Vec<u8> {
    let current = current.and_then(|bytes| <[u8; 8]>::try_from(bytes).ok());
    let next = current.map_or(1, |bytes| u64::from_be_bytes(bytes).wrapping_add(1));
    next.to_be_bytes().to_vec()
}

pub(crate) fn new_outbox_key(user_id: &UserId) -> Vec<u8> {
    let mut key = OUTBOX_PREFIX.to_vec();
    key.extend_from_slice(user_id.as_uuid().as_bytes());
    key.extend_from_slice(&uuid::Uuid::new_v4().as_bytes()[..NONCE_LEN]);
    key
}

pub(crate) fn outbox_user(key: &[u8]) -> Option<UserId> {
    let raw = key.strip_prefix(OUTBOX_PREFIX)?;
    if raw.len() != ID_LEN + NONCE_LEN {
        return None;
    }
    let id = uuid::Uuid::from_slice(&raw[..ID_LEN]).ok()?;
    Some(UserId::new(id))
}

pub(crate) fn outbox_write(old: Option<&User>, new: Option<&User>) -> Option<IndexPut> {
    let text = |u: &User| (u.email().to_lowercase(), u.display_name().to_lowercase());
    let id = match (old, new) {
        (None, None) => return None,
        (Some(a), Some(b)) if text(a) == text(b) => return None,
        (_, Some(user)) | (Some(user), None) => user.id(),
    };
    Some((new_outbox_key(id), Vec::new()))
}

pub(crate) fn encode_forward(docid: u64, trigrams: &BTreeSet<Trigram>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + trigrams.len() * TRIGRAM_LEN);
    out.extend_from_slice(&docid.to_be_bytes());
    for t in trigrams {
        out.extend_from_slice(&encode_trigram(t));
    }
    out
}

pub(crate) fn decode_forward(bytes: &[u8]) -> Option<(u64, BTreeSet<Trigram>)> {
    if bytes.len() < 8 || !(bytes.len() - 8).is_multiple_of(TRIGRAM_LEN) {
        return None;
    }
    let (head, rest) = bytes.split_at(8);
    let mut be = [0u8; 8];
    be.copy_from_slice(head);
    let (chunks, _) = rest.as_chunks::<TRIGRAM_LEN>();
    let trigrams = chunks
        .iter()
        .map(|chunk| decode_trigram(chunk))
        .collect::<Option<BTreeSet<_>>>()?;
    Some((u64::from_be_bytes(be), trigrams))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PostingBlock {
    offsets: BTreeSet<u16>,
}

impl PostingBlock {
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let (&tag, body) = bytes.split_first()?;
        let mut offsets = BTreeSet::new();
        match tag {
            LIST_TAG => {
                let (pairs, odd) = body.as_chunks::<2>();
                if !odd.is_empty() {
                    return None;
                }
                for pair in pairs {
                    offsets.insert(u16::from_be_bytes(*pair));
                }
            }
            BITMAP_TAG => {
                if body.len() != BITMAP_LEN {
                    return None;
                }
                for (i, byte) in body.iter().enumerate() {
                    for bit in 0..8 {
                        if byte & (1 << bit) != 0 {
                            offsets.insert(u16::try_from(i * 8 + bit).ok()?);
                        }
                    }
                }
            }
            _ => return None,
        }
        Some(Self { offsets })
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        if self.offsets.len() * 2 < BITMAP_LEN {
            let mut out = Vec::with_capacity(1 + self.offsets.len() * 2);
            out.push(LIST_TAG);
            for o in &self.offsets {
                out.extend_from_slice(&o.to_be_bytes());
            }
            out
        } else {
            let mut out = vec![0u8; 1 + BITMAP_LEN];
            out[0] = BITMAP_TAG;
            for &o in &self.offsets {
                out[1 + usize::from(o / 8)] |= 1 << (o % 8);
            }
            out
        }
    }

    pub(crate) fn insert(&mut self, offset: u16) -> bool {
        self.offsets.insert(offset)
    }

    pub(crate) fn remove(&mut self, offset: u16) -> bool {
        self.offsets.remove(&offset)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.offsets.len()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, offset: u16) -> bool {
        self.offsets.contains(&offset)
    }

    pub(crate) fn retain_common(&mut self, other: &Self) {
        self.offsets.retain(|o| other.offsets.contains(o));
    }

    pub(crate) fn docids(&self, bucket: u64) -> impl Iterator<Item = u64> + '_ {
        let base = bucket << BUCKET_BITS;
        self.offsets.iter().map(move |&o| base + u64::from(o))
    }
}

pub(crate) fn bucket_of(docid: u64) -> u64 {
    docid >> BUCKET_BITS
}

pub(crate) fn first_docid_of(bucket: u64) -> u64 {
    bucket << BUCKET_BITS
}

pub(crate) fn offset_of(docid: u64) -> u16 {
    (docid & 0xFFFF) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Timestamp;
    use crate::identity::types::UserStatus;
    use proptest::prelude::*;

    fn user(email: &str, name: &str) -> User {
        User::new(
            UserId::generate(),
            email.to_string(),
            name.to_string(),
            String::new(),
            String::new(),
            UserStatus::Active,
            Vec::new(),
            Timestamp::from_micros(1),
            Timestamp::from_micros(1),
        )
    }

    fn tri(s: &str) -> Trigram {
        let c: Vec<char> = s.chars().collect();
        [c[0], c[1], c[2]]
    }

    #[test]
    fn trigrams_are_the_lowercased_windows_of_three_characters() {
        let got: Vec<Trigram> = trigrams_of("AbcD").into_iter().collect();
        assert_eq!(got, vec![tri("abc"), tri("bcd")]);
        assert!(trigrams_of("ab").is_empty());
        assert_eq!(
            trigrams_of("ÉtÉ").into_iter().collect::<Vec<_>>(),
            vec![tri("été")]
        );
    }

    #[test]
    fn user_trigrams_do_not_cross_the_two_fields() {
        let got = user_trigrams(&user("ab@x.io", "Cd"));
        assert!(got.contains(&tri("ab@")));
        assert!(got.contains(&tri(".io")));
        assert!(!got.contains(&tri("ioc")) && !got.contains(&tri("ocd")));
        assert_eq!(got.len(), trigrams_of("ab@x.io").len());
    }

    #[test]
    fn a_trigram_key_round_trips_and_has_a_fixed_length() {
        let t = tri("a€z");
        let bytes = encode_trigram(&t);
        assert_eq!(bytes.len(), TRIGRAM_LEN);
        assert_eq!(decode_trigram(&bytes), Some(t));
        assert_eq!(decode_trigram(&[0xFF; TRIGRAM_LEN]), None);
    }

    #[test]
    fn posting_keys_sort_by_trigram_then_bucket() {
        let t = tri("abc");
        let a = posting_key(&t, 5);
        let b = posting_key(&t, 70_000);
        assert!(a.starts_with(&posting_prefix(&t)));
        assert!(a.starts_with(POSTING_PREFIX));
        assert!(a < b);
        assert_eq!(posting_bucket(&posting_prefix(&t), &a), Some(0));
        assert_eq!(posting_bucket(&posting_prefix(&t), &b), Some(1));
        assert_eq!(a, posting_key(&t, 65_535));
        assert!(posting_key(&tri("abd"), 0) > b);
    }

    #[test]
    fn outbox_keys_are_unique_and_name_the_user() {
        let id = UserId::generate();
        let a = new_outbox_key(&id);
        let b = new_outbox_key(&id);
        assert_ne!(a, b);
        assert!(a.starts_with(OUTBOX_PREFIX));
        assert_eq!(outbox_user(&a), Some(id));
        assert_eq!(outbox_user(b"usr:srch:ob:short"), None);
    }

    #[test]
    fn only_a_change_of_the_indexed_text_writes_the_outbox() {
        let a = user("a@x.io", "Ann");
        assert!(outbox_write(None, Some(&a)).is_some(), "create");
        assert!(outbox_write(Some(&a), None).is_some(), "delete");
        assert!(outbox_write(Some(&a), Some(&a)).is_none(), "no change");
        let mut renamed = a.clone();
        renamed.set_display_name("Anna".to_string());
        assert!(outbox_write(Some(&a), Some(&renamed)).is_some(), "rename");
        let mut recased = a.clone();
        recased.set_display_name("ANN".to_string());
        assert!(
            outbox_write(Some(&a), Some(&recased)).is_none(),
            "the index is lowercased"
        );
        let put = outbox_write(None, Some(&a)).unwrap_or_default();
        assert_eq!(outbox_user(&put.0).as_ref(), Some(a.id()));
        assert_eq!(put.1, Vec::<u8>::new());
    }

    #[test]
    fn a_forward_entry_round_trips() {
        let t = trigrams_of("hello@x.io");
        let bytes = encode_forward(77, &t);
        assert_eq!(decode_forward(&bytes), Some((77, t)));
        assert_eq!(decode_forward(&[1, 2]), None);
    }

    #[test]
    fn docids_split_into_bucket_and_offset() {
        assert_eq!((bucket_of(0), offset_of(0)), (0, 0));
        assert_eq!((bucket_of(65_535), offset_of(65_535)), (0, 65_535));
        assert_eq!((bucket_of(65_536), offset_of(65_536)), (1, 0));
        assert!(doc_key(1) < doc_key(256));
    }

    #[test]
    fn a_small_block_is_a_list_and_a_large_block_is_a_bitmap() {
        let mut block = PostingBlock::default();
        assert!(block.is_empty());
        block.insert(3);
        block.insert(1);
        block.insert(3);
        assert_eq!(block.len(), 2);
        assert_eq!(block.encode(), vec![0, 0, 1, 0, 3]);
        let mut big = PostingBlock::default();
        for i in 0..5_000u16 {
            big.insert(i * 13);
        }
        let bytes = big.encode();
        assert_eq!(bytes.len(), 1 + 8_192);
        assert_eq!(bytes[0], 1);
        assert_eq!(PostingBlock::decode(&bytes), Some(big));
        assert_eq!(PostingBlock::decode(&[9]), None);
        assert_eq!(PostingBlock::decode(&[0, 1]), None);
    }

    #[test]
    fn block_docids_add_the_bucket_base() {
        let mut block = PostingBlock::default();
        block.insert(2);
        block.insert(7);
        assert_eq!(
            block.docids(3).collect::<Vec<_>>(),
            vec![3 * 65_536 + 2, 3 * 65_536 + 7]
        );
        block.remove(2);
        assert!(!block.contains(2));
        assert!(block.contains(7));
    }

    proptest! {
        #[test]
        fn a_block_round_trips(offsets in proptest::collection::btree_set(any::<u16>(), 0..6_000)) {
            let mut block = PostingBlock::default();
            for o in &offsets {
                block.insert(*o);
            }
            let bytes = block.encode();
            prop_assert!(bytes.len() <= 1 + 8_192);
            prop_assert_eq!(PostingBlock::decode(&bytes), Some(block.clone()));
            prop_assert_eq!(block.len(), offsets.len());
        }

        #[test]
        fn a_substring_holds_every_trigram_of_the_query(text in "[a-zé@. ]{0,24}", start in 0usize..24, len in 3usize..10) {
            let chars: Vec<char> = text.chars().collect();
            prop_assume!(start + len <= chars.len());
            let query: String = chars[start..start + len].iter().collect();
            let field = trigrams_of(&text);
            for t in trigrams_of(&query) {
                prop_assert!(field.contains(&t));
            }
        }
    }
}
