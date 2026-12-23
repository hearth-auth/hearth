use std::collections::HashSet;
use std::hash::Hash;

pub(crate) fn chain_levels<T: Eq + Hash, E>(
    first: HashSet<T>,
    limit: usize,
    next: impl Fn(&T) -> Result<Vec<T>, E>,
) -> Result<Vec<HashSet<T>>, E> {
    let mut levels = Vec::new();
    let mut level = first;
    while !level.is_empty() && levels.len() <= limit {
        let mut after = HashSet::new();
        for id in &level {
            after.extend(next(id)?);
        }
        levels.push(std::mem::replace(&mut level, after));
    }
    Ok(levels)
}
