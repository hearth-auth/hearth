use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::ControlFlow;

use crate::core::{PageRequest, PagedResult, RealmId, UserId, MAX_PAGE_LIMIT};
use crate::identity::error::IdentityError;
use crate::identity::search::{GlobSegment, SearchQuery, SortDir, UserSortField};
use crate::identity::search_index::{self as si, PostingBlock, Trigram};
use crate::identity::{keys, user_index, User};

use super::EmbeddedIdentityEngine;

pub(super) const IN_MEMORY_SORT_MAX: usize = 10_000;

const MAX_QUERY_TRIGRAMS: usize = 16;

const WALK_STEP: usize = 256;

enum Plan {
    EmailPrefix(String),
    Trigrams(BTreeSet<Trigram>),
    FieldPrefix(String),
    FieldExact(String),
}

fn plan_of(query: &str, matcher: &SearchQuery) -> Result<Option<Plan>, IdentityError> {
    let q = query.trim();
    let chars = q.chars().count();
    let quoted = chars >= 2 && q.starts_with('"') && q.ends_with('"');
    if (1..=2).contains(&chars) && !quoted && !q.contains(['*', '?']) {
        return Ok(Some(Plan::EmailPrefix(q.to_lowercase())));
    }
    Ok(Some(match matcher {
        SearchQuery::MatchAll => return Ok(None),
        SearchQuery::Substring(text) => Plan::Trigrams(si::trigrams_of(text)),
        SearchQuery::Exact(text) if text.chars().count() >= 3 => {
            Plan::Trigrams(si::trigrams_of(text))
        }
        SearchQuery::Exact(text) => Plan::FieldExact(text.clone()),
        SearchQuery::Glob(segments) if segments.iter().all(|s| *s == GlobSegment::Star) => {
            return Ok(None);
        }
        SearchQuery::Glob(segments) => {
            let mut trigrams = BTreeSet::new();
            for segment in segments {
                if let GlobSegment::Literal(text) = segment {
                    trigrams.extend(si::trigrams_of(text));
                }
            }
            if !trigrams.is_empty() {
                Plan::Trigrams(trigrams)
            } else if let Some(GlobSegment::Literal(start)) = segments.first() {
                Plan::FieldPrefix(start.clone())
            } else {
                return Err(IdentityError::InvalidInput {
                    reason: "the search pattern is too broad: give at least 3 characters in \
                             a row, or start the pattern with a character that is not a wildcard"
                        .to_string(),
                });
            }
        }
    }))
}

type Keyed = (Vec<u8>, User);

impl EmbeddedIdentityEngine {
    pub(super) fn search_users_indexed(
        &self,
        realm_id: &RealmId,
        query: &str,
        page: &PageRequest,
        field: UserSortField,
        dir: SortDir,
        sort_max: usize,
    ) -> Result<Option<PagedResult<User>>, IdentityError> {
        let matcher = SearchQuery::compile(query);
        let Some(plan) = plan_of(query, &matcher)? else {
            return Ok(None);
        };
        let limit = page.limit.clamp(1, MAX_PAGE_LIMIT);
        let offset = usize::try_from(page.offset).unwrap_or(usize::MAX);
        let take = limit as usize;

        if let Plan::EmailPrefix(prefix) = &plan {
            let items_total =
                self.email_prefix_page(realm_id, prefix, offset, take, field, dir, sort_max)?;
            return Ok(Some(PagedResult::new(
                items_total.0,
                items_total.1,
                page.offset,
                limit,
            )));
        }

        let candidates = self.candidates(realm_id, &plan)?;
        let is_match = |user: &User| matcher.matches_any(&[user.email(), user.display_name()]);
        let mut total = 0_u64;
        let mut kept: Vec<Keyed> = Vec::new();
        let mut overflow = false;
        for id in candidates {
            let Some(user) = self.read_user(realm_id, &id)? else {
                continue;
            };
            if !is_match(&user) {
                continue;
            }
            total += 1;
            if !overflow {
                kept.push((user_index::index_key(&user, field, dir), user));
                if kept.len() > sort_max {
                    overflow = true;
                    kept = Vec::new();
                }
            }
        }
        let items = if overflow {
            self.walk_sort_index_matching(realm_id, field, dir, offset, take, &is_match)?
        } else {
            page_of_sorted(kept, offset, take)
        };
        Ok(Some(PagedResult::new(items, total, page.offset, limit)))
    }

    #[allow(clippy::too_many_arguments)]
    fn email_prefix_page(
        &self,
        realm_id: &RealmId,
        prefix: &str,
        offset: usize,
        take: usize,
        field: UserSortField,
        dir: SortDir,
        sort_max: usize,
    ) -> Result<(Vec<User>, u64), IdentityError> {
        let ids = self.email_prefix_ids(realm_id, prefix)?;
        let total = ids.len() as u64;
        if (field, dir) == (UserSortField::Email, SortDir::Asc) {
            let mut items = Vec::new();
            for id in ids.iter().skip(offset).take(take) {
                if let Some(user) = self.read_user(realm_id, id)? {
                    items.push(user);
                }
            }
            return Ok((items, total));
        }
        let is_match = |user: &User| user.email().starts_with(prefix);
        if ids.len() > sort_max {
            let items =
                self.walk_sort_index_matching(realm_id, field, dir, offset, take, &is_match)?;
            return Ok((items, total));
        }
        let mut kept: Vec<Keyed> = Vec::new();
        for id in &ids {
            if let Some(user) = self.read_user(realm_id, id)? {
                if is_match(&user) {
                    kept.push((user_index::index_key(&user, field, dir), user));
                }
            }
        }
        Ok((page_of_sorted(kept, offset, take), total))
    }

    fn candidates(&self, realm_id: &RealmId, plan: &Plan) -> Result<Vec<UserId>, IdentityError> {
        match plan {
            Plan::EmailPrefix(prefix) => self.email_prefix_ids(realm_id, prefix),
            Plan::Trigrams(trigrams) => self.trigram_candidates(realm_id, trigrams),
            Plan::FieldPrefix(prefix) => {
                let mut ids = self.email_prefix_ids(realm_id, prefix)?;
                let mut name = user_index::index_prefix(UserSortField::Name, SortDir::Asc);
                name.extend_from_slice(prefix.as_bytes());
                ids.extend(self.name_index_ids(realm_id, &name)?);
                Ok(unique(ids))
            }
            Plan::FieldExact(text) => {
                let mut ids: Vec<UserId> = self
                    .storage
                    .get(realm_id, &keys::encode_user_email(text))
                    .map_err(Self::storage_err)?
                    .and_then(|value| keys::decode_user_id_value(&value))
                    .into_iter()
                    .collect();
                let mut name = user_index::index_prefix(UserSortField::Name, SortDir::Asc);
                name.extend_from_slice(text.as_bytes());
                name.push(0x00);
                ids.extend(self.name_index_ids(realm_id, &name)?);
                Ok(unique(ids))
            }
        }
    }

    fn trigram_candidates(
        &self,
        realm_id: &RealmId,
        trigrams: &BTreeSet<Trigram>,
    ) -> Result<Vec<UserId>, IdentityError> {
        let pending: BTreeSet<UserId> = self.pending_search_users(realm_id)?;

        let mut lists: Vec<BTreeMap<u64, PostingBlock>> = Vec::new();
        for trigram in spread(trigrams, MAX_QUERY_TRIGRAMS) {
            let list = self.posting_list(realm_id, &trigram)?;
            if list.is_empty() {
                lists.clear();
                break;
            }
            lists.push(list);
        }
        lists.sort_by_key(|list| list.values().map(PostingBlock::len).sum::<usize>());
        let mut lists = lists.into_iter();
        let mut matched = lists.next().unwrap_or_default();
        for list in lists {
            matched.retain(|bucket, block| {
                list.get(bucket).is_some_and(|other| {
                    block.retain_common(other);
                    !block.is_empty()
                })
            });
            if matched.is_empty() {
                break;
            }
        }

        let mut ids = Vec::new();
        for (bucket, block) in &matched {
            for docid in block.docids(*bucket) {
                let Some(value) = self
                    .storage
                    .get(realm_id, &si::doc_key(docid))
                    .map_err(Self::storage_err)?
                else {
                    continue;
                };
                let Ok(raw) = <[u8; 16]>::try_from(value.as_slice()) else {
                    continue;
                };
                let id = UserId::new(uuid::Uuid::from_bytes(raw));
                if !pending.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids.extend(pending);
        Ok(ids)
    }

    fn pending_search_users(&self, realm_id: &RealmId) -> Result<BTreeSet<UserId>, IdentityError> {
        let end = keys::prefix_end(si::OUTBOX_PREFIX);
        let mut users = BTreeSet::new();
        self.storage
            .visit_keys(realm_id, si::OUTBOX_PREFIX, &end, &mut |key| {
                if let Some(id) = si::outbox_user(key) {
                    users.insert(id);
                }
                ControlFlow::Continue(())
            })
            .map_err(Self::storage_err)?;
        Ok(users)
    }

    fn posting_list(
        &self,
        realm_id: &RealmId,
        trigram: &Trigram,
    ) -> Result<BTreeMap<u64, PostingBlock>, IdentityError> {
        let prefix = si::posting_prefix(trigram);
        let end = keys::prefix_end(&prefix);
        let mut list = BTreeMap::new();
        self.storage
            .visit_entries(realm_id, &prefix, &end, &mut |key, value| {
                if let (Some(bucket), Some(block)) = (
                    si::posting_bucket(&prefix, key),
                    PostingBlock::decode(value),
                ) {
                    list.insert(bucket, block);
                }
                ControlFlow::Continue(())
            })
            .map_err(Self::storage_err)?;
        Ok(list)
    }

    fn email_prefix_ids(
        &self,
        realm_id: &RealmId,
        prefix: &str,
    ) -> Result<Vec<UserId>, IdentityError> {
        let start = keys::encode_user_email(prefix);
        let end = keys::prefix_end(&start);
        let mut ids = Vec::new();
        self.storage
            .visit_entries(realm_id, &start, &end, &mut |_, value| {
                if let Some(id) = keys::decode_user_id_value(value) {
                    ids.push(id);
                }
                ControlFlow::Continue(())
            })
            .map_err(Self::storage_err)?;
        Ok(ids)
    }

    fn name_index_ids(
        &self,
        realm_id: &RealmId,
        start: &[u8],
    ) -> Result<Vec<UserId>, IdentityError> {
        let end = keys::prefix_end(start);
        let mut ids = Vec::new();
        self.storage
            .visit_entries(realm_id, start, &end, &mut |key, value| {
                if let Some(id) =
                    user_index::entry_user_id(UserSortField::Name, SortDir::Asc, key, value)
                {
                    ids.push(id);
                }
                ControlFlow::Continue(())
            })
            .map_err(Self::storage_err)?;
        Ok(ids)
    }

    fn read_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<User>, IdentityError> {
        self.storage
            .get(realm_id, &keys::encode_user_id(user_id))
            .map_err(Self::storage_err)?
            .map(|bytes| Self::deserialize_user(&bytes))
            .transpose()
    }

    fn walk_sort_index_matching(
        &self,
        realm_id: &RealmId,
        field: UserSortField,
        dir: SortDir,
        skip: usize,
        take: usize,
        is_match: &dyn Fn(&User) -> bool,
    ) -> Result<Vec<User>, IdentityError> {
        let prefix = user_index::index_prefix(field, dir);
        let end = keys::prefix_end(&prefix);
        let mut start = prefix;
        let mut skipped = 0_usize;
        let mut users = Vec::new();
        loop {
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            self.storage
                .visit_entries(realm_id, &start, &end, &mut |key, value| {
                    entries.push((key.to_vec(), value.to_vec()));
                    if entries.len() >= WALK_STEP {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                })
                .map_err(Self::storage_err)?;
            for (key, value) in &entries {
                let Some(id) = user_index::entry_user_id(field, dir, key, value) else {
                    continue;
                };
                let Some(user) = self.read_user(realm_id, &id)? else {
                    continue;
                };
                if user_index::index_key(&user, field, dir) != *key || !is_match(&user) {
                    continue;
                }
                if skipped < skip {
                    skipped += 1;
                    continue;
                }
                users.push(user);
                if users.len() >= take {
                    return Ok(users);
                }
            }
            match entries.last() {
                Some((last, _)) if entries.len() >= WALK_STEP => {
                    start = last.clone();
                    start.push(0);
                }
                _ => return Ok(users),
            }
        }
    }
}

fn page_of_sorted(mut kept: Vec<Keyed>, offset: usize, take: usize) -> Vec<User> {
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    kept.into_iter()
        .skip(offset)
        .take(take)
        .map(|(_, user)| user)
        .collect()
}

fn unique(ids: Vec<UserId>) -> Vec<UserId> {
    let mut seen = HashSet::new();
    ids.into_iter()
        .filter(|id| seen.insert(id.clone()))
        .collect()
}

fn spread(trigrams: &BTreeSet<Trigram>, max: usize) -> Vec<Trigram> {
    let all: Vec<Trigram> = trigrams.iter().copied().collect();
    if all.len() <= max {
        return all;
    }
    (0..max).map(|i| all[i * all.len() / max]).collect()
}
