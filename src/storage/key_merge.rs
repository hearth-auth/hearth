use std::ops::ControlFlow;

use crate::storage::StorageError;

pub type EntryVisitor<'a> = dyn FnMut(&[u8], &[u8]) -> ControlFlow<()> + 'a;

#[derive(Default)]
pub(crate) struct Walk {
    pub(crate) finished: bool,
    pub(crate) dead: u64,
    pub(crate) oldest_live_source: Option<usize>,
}

pub(crate) trait KeyCursor {
    fn current(&self) -> Option<(&[u8], bool)>;

    fn value(&self) -> Option<&[u8]>;

    fn advance(&mut self) -> Result<(), StorageError>;
}

#[cfg(test)]
thread_local! {
    pub(crate) static DEAD_KEYS_PASSED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn visit_merged(
    cursors: &mut [Box<dyn KeyCursor + '_>],
    visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
) -> Result<Walk, StorageError> {
    visit_merged_entries(cursors, &mut |key, _| visit(key))
}

pub(crate) fn visit_merged_entries(
    cursors: &mut [Box<dyn KeyCursor + '_>],
    visit: &mut EntryVisitor<'_>,
) -> Result<Walk, StorageError> {
    let mut walk = Walk::default();
    loop {
        let mut winner: Option<usize> = None;
        for (i, cursor) in cursors.iter().enumerate() {
            let Some((key, _)) = cursor.current() else {
                continue;
            };
            let smaller = match winner {
                None => true,
                Some(w) => cursors[w].current().is_some_and(|(best, _)| key < best),
            };
            if smaller {
                winner = Some(i);
            }
        }
        let Some(w) = winner else {
            walk.finished = true;
            return Ok(walk);
        };

        let [newest, older @ ..] = &mut cursors[w..] else {
            return Ok(walk);
        };
        let Some((key, alive)) = newest.current() else {
            return Ok(walk);
        };
        let mut oldest = w;
        for (source, cursor) in (w + 1..).zip(older.iter_mut()) {
            if cursor.current().is_some_and(|(k, _)| k == key) {
                oldest = source;
                cursor.advance()?;
            }
        }
        if alive {
            walk.oldest_live_source = walk.oldest_live_source.max(Some(oldest));
            if let Some(value) = newest.value() {
                if visit(key, value).is_break() {
                    return Ok(walk);
                }
            }
        } else {
            walk.dead += 1;
            #[cfg(test)]
            DEAD_KEYS_PASSED.set(DEAD_KEYS_PASSED.get() + 1);
        }
        newest.advance()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct VecCursor {
        keys: Vec<(&'static [u8], bool)>,
        tag: &'static [u8],
        pos: usize,
    }

    impl VecCursor {
        fn boxed(keys: &[(&'static [u8], bool)]) -> Box<dyn KeyCursor> {
            Self::tagged(keys, b"")
        }

        fn tagged(keys: &[(&'static [u8], bool)], tag: &'static [u8]) -> Box<dyn KeyCursor> {
            Box::new(Self {
                keys: keys.to_vec(),
                tag,
                pos: 0,
            })
        }
    }

    impl KeyCursor for VecCursor {
        fn current(&self) -> Option<(&[u8], bool)> {
            self.keys.get(self.pos).copied()
        }

        fn value(&self) -> Option<&[u8]> {
            let (_, alive) = self.keys.get(self.pos)?;
            alive.then_some(self.tag)
        }

        fn advance(&mut self) -> Result<(), StorageError> {
            self.pos += 1;
            Ok(())
        }
    }

    fn merged(cursors: &mut [Box<dyn KeyCursor + '_>]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        visit_merged(cursors, &mut |key| {
            out.push(key.to_vec());
            ControlFlow::Continue(())
        })
        .expect("merge");
        out
    }

    #[test]
    fn the_newest_source_decides_whether_a_key_is_live() {
        let mut cursors = [
            VecCursor::boxed(&[(b"b", false), (b"c", true)]),
            VecCursor::boxed(&[(b"d", true), (b"e", false)]),
            VecCursor::boxed(&[(b"a", true), (b"b", true), (b"d", false), (b"e", true)]),
        ];
        assert_eq!(
            merged(&mut cursors),
            vec![b"a".to_vec(), b"c".to_vec(), b"d".to_vec()]
        );
    }

    #[test]
    fn a_key_in_every_source_is_visited_once() {
        let mut cursors = [
            VecCursor::boxed(&[(b"k", true), (b"z", true)]),
            VecCursor::boxed(&[(b"k", true)]),
            VecCursor::boxed(&[(b"a", true), (b"k", true)]),
        ];
        assert_eq!(
            merged(&mut cursors),
            vec![b"a".to_vec(), b"k".to_vec(), b"z".to_vec()]
        );
    }

    #[test]
    fn a_break_stops_the_walk() {
        let mut cursors = [VecCursor::boxed(&[
            (b"a", true),
            (b"b", true),
            (b"c", true),
        ])];
        let mut seen = Vec::new();
        visit_merged(&mut cursors, &mut |key| {
            seen.push(key.to_vec());
            if seen.len() == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .expect("merge");
        assert_eq!(seen, vec![b"a".to_vec(), b"b".to_vec()]);
    }

    #[test]
    fn each_entry_carries_the_value_of_the_newest_source_holding_it() {
        let mut cursors = [
            VecCursor::tagged(&[(b"b", true), (b"c", false)], b"new"),
            VecCursor::tagged(&[(b"a", true), (b"b", true), (b"c", true)], b"old"),
        ];
        let mut seen = Vec::new();
        visit_merged_entries(&mut cursors, &mut |key, value| {
            seen.push((key.to_vec(), value.to_vec()));
            ControlFlow::Continue(())
        })
        .expect("merge");
        assert_eq!(
            seen,
            vec![
                (b"a".to_vec(), b"old".to_vec()),
                (b"b".to_vec(), b"new".to_vec()),
            ]
        );
    }

    #[test]
    fn no_sources_visit_nothing() {
        assert_eq!(merged(&mut []), Vec::<Vec<u8>>::new());
    }
}
