#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Precondition {
    pub key: Vec<u8>,
    pub expected: Option<Vec<u8>>,
}

impl Precondition {
    #[must_use]
    pub fn absent(key: Vec<u8>) -> Self {
        Self {
            key,
            expected: None,
        }
    }

    #[must_use]
    pub fn unchanged(key: Vec<u8>, value: Vec<u8>) -> Self {
        Self {
            key,
            expected: Some(value),
        }
    }

    #[must_use]
    pub fn holds(&self, stored: Option<&[u8]>) -> bool {
        self.expected.as_deref() == stored
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RowWrite<'a> {
    pub conditions: &'a [Precondition],
    pub puts: &'a [(Vec<u8>, Vec<u8>)],
    pub deletes: &'a [Vec<u8>],
}

impl RowWrite<'_> {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.conditions.is_empty() && self.puts.is_empty() && self.deletes.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InTimeWrite {
    Written,
    ConditionUnmet,
    TooLate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaderChain {
    NoCluster,
    ThisNode,
    Written(Vec<u8>),
    ConditionUnmet,
}

pub(crate) fn existing_or_created<T, E>(
    find: impl Fn() -> Result<Option<T>, E>,
    create: impl FnOnce() -> Result<T, E>,
) -> Result<(T, bool), E> {
    if let Some(existing) = find()? {
        return Ok((existing, false));
    }
    match create() {
        Ok(created) => Ok((created, true)),
        Err(refused) => find()?.map(|existing| (existing, false)).ok_or(refused),
    }
}
