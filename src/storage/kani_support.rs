use crate::storage::error::StorageError;

pub(crate) fn format(_args: std::fmt::Arguments<'_>) -> String {
    String::new()
}

pub(crate) fn discard<T>(result: Result<T, StorageError>) {
    std::mem::forget(result);
}

pub(crate) fn ok<T>(result: Result<T, StorageError>) -> T {
    match result {
        Ok(value) => value,
        Err(err) => {
            std::mem::forget(err);
            panic!("the codec returned an error")
        }
    }
}

pub(crate) fn is_err<T>(result: Result<T, StorageError>) -> bool {
    let failed = result.is_err();
    std::mem::forget(result);
    failed
}

pub(crate) fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && (0..a.len()).all(|i| a[i] == b[i])
}

pub(crate) fn any_bytes<const N: usize>(len: usize) -> Vec<u8> {
    kani::any::<[u8; N]>()[..len].to_vec()
}
