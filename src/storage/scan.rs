#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

pub fn prefix_scan_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while end.last() == Some(&u8::MAX) {
        end.pop();
    }
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::prefix_scan_end;

    #[test]
    fn the_end_follows_every_key_with_the_prefix() {
        for (prefix, end) in [
            (&b"usr:"[..], &b"usr;"[..]),
            (b"a\xff", b"b"),
            (b"a\xff\xff", b"b"),
            (b"a\xfe", b"a\xff"),
            (b"", b""),
        ] {
            assert_eq!(prefix_scan_end(prefix), end, "{prefix:?}");
            let last = [prefix, &[u8::MAX; 9]].concat();
            assert!(prefix.is_empty() || last.as_slice() < end, "{prefix:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn a_key_lies_in_the_range_only_if_it_has_the_prefix(
            prefix in key(),
            other in key(),
            rest in key(),
        ) {
            let end = prefix_scan_end(&prefix);
            let with_prefix = [&prefix[..], &rest].concat();
            for key in [with_prefix, other, end.clone()] {
                let in_range = prefix <= key && key < end;
                let expected = key.starts_with(&prefix) && prefix.iter().any(|b| *b != u8::MAX);
                proptest::prop_assert_eq!(in_range, expected, "{:?}", key);
            }
        }
    }

    fn key() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        proptest::collection::vec(proptest::sample::select(vec![0, 1, 0xFE, 0xFF]), 0..5)
    }
}
