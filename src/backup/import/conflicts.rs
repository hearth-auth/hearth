use std::collections::BTreeMap;

const LISTED_CONFLICTS: u64 = 1_000;

#[derive(Clone, Debug)]
pub struct Conflict {
    pub entity_type: String,
    pub identifier: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct Conflicts {
    listed: Vec<Conflict>,
    counts: BTreeMap<(bool, String), u64>,
}

impl Conflicts {
    pub(super) fn push(&mut self, conflict: Conflict) {
        self.add(conflict, false);
    }

    pub(super) fn push_kept(&mut self, conflict: Conflict) {
        self.add(conflict, true);
    }

    fn add(&mut self, conflict: Conflict, kept: bool) {
        let kind = (kept, conflict.entity_type.clone());
        let count = self.counts.entry(kind).or_default();
        *count += 1;
        if *count <= LISTED_CONFLICTS {
            self.listed.push(conflict);
        }
    }

    pub(super) fn append(&mut self, other: Conflicts) {
        for conflict in other.listed {
            self.push(conflict);
        }
        for (kind, count) in other.counts {
            if count > LISTED_CONFLICTS {
                *self.counts.entry(kind).or_default() += count - LISTED_CONFLICTS;
            }
        }
    }

    pub fn total(&self) -> u64 {
        self.counts.values().sum()
    }

    pub fn not_listed(&self) -> BTreeMap<&str, u64> {
        let mut more = BTreeMap::new();
        for ((_, entity_type), count) in &self.counts {
            if *count > LISTED_CONFLICTS {
                *more.entry(entity_type.as_str()).or_default() += count - LISTED_CONFLICTS;
            }
        }
        more
    }
}

impl std::ops::Deref for Conflicts {
    type Target = [Conflict];

    fn deref(&self) -> &[Conflict] {
        &self.listed
    }
}

impl<'a> IntoIterator for &'a Conflicts {
    type Item = &'a Conflict;
    type IntoIter = std::slice::Iter<'a, Conflict>;

    fn into_iter(self) -> Self::IntoIter {
        self.listed.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_that_were_kept_do_not_push_a_refused_one_off_the_list() {
        let conflict = |reason: &str| Conflict {
            entity_type: "user".to_string(),
            identifier: "someone".to_string(),
            reason: reason.to_string(),
        };
        let mut conflicts = Conflicts::default();
        for _ in 0..LISTED_CONFLICTS + 5 {
            conflicts.push_kept(conflict("already there"));
        }

        conflicts.push(conflict("refused"));

        assert_eq!(conflicts.last().expect("listed").reason, "refused");
        assert_eq!(conflicts.total(), LISTED_CONFLICTS + 6);
        assert_eq!(conflicts.not_listed(), BTreeMap::from([("user", 5)]));
    }
}
