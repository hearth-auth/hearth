use uuid::Uuid;

use crate::storage::Precondition;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorTurn(Precondition);

impl OperatorTurn {
    pub(crate) fn seen(row: Precondition) -> Self {
        Self(row)
    }

    pub(crate) fn row(&self) -> &Precondition {
        &self.0
    }

    pub(crate) fn next_row(&self) -> (Vec<u8>, Vec<u8>) {
        let mark = Uuid::new_v4().as_bytes().to_vec();
        (self.0.key.clone(), mark)
    }
}
