use std::fmt;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entries(pub usize);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(EntriesVisitor)
    }
}

struct EntriesVisitor;

impl<'de> Visitor<'de> for EntriesVisitor {
    type Value = Entries;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any value")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Entries, A::Error> {
        let mut count = 0;
        while seq.next_element::<IgnoredAny>()?.is_some() {
            count += 1;
        }
        Ok(Entries(count))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries, A::Error> {
        let mut count = 0;
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
            count += 1;
        }
        Ok(Entries(count))
    }

    fn visit_unit<E>(self) -> Result<Entries, E> {
        Ok(Entries(0))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Entries, E> {
        Ok(Entries(usize::from(value)))
    }

    fn visit_u64<E>(self, _: u64) -> Result<Entries, E> {
        Ok(Entries(1))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Entries, E> {
        Ok(Entries(1))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Entries, E> {
        Ok(Entries(1))
    }

    fn visit_str<E>(self, value: &str) -> Result<Entries, E> {
        Ok(Entries(usize::from(!value.is_empty())))
    }
}

pub(super) fn total<'a>(entries: impl IntoIterator<Item = &'a Entries>) -> usize {
    entries.into_iter().map(|entries| entries.0).sum()
}

pub(super) fn left_out_notes(families: &[(&str, usize)]) -> Vec<String> {
    families
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(family, count)| format!("not imported: {family} ({count} in the export)"))
        .collect()
}
