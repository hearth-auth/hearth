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
