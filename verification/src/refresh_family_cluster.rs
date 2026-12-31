use stateright::{Model, Property};

use crate::refresh_family::RevocationPath;

const NODES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defence {
    ConditionsDecidedInLogOrder,
    WriterAwaitsItsOwnApply,
    RotationClaimsPresentedToken,
    RotationNamesSessionRow,
    LostClaimCountsAsReuse,
    RevocationNamesFamilyRow,
    RevocationClaimsCurrentToken,
    RevocationWritesTombstone,
    SessionEndRevokesFamily,
    ConsentRevocationRevokesFamily,
}

impl Defence {
    const fn bit(self) -> u16 {
        1 << self as u16
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guarantee {
    RevocationIsPermanent,
    NoRotationOfRevokedFamily,
    NoRotationOfRevokedSession,
    AcknowledgedRevocationHolds,
    ReuseRevokesFamilyAndSession,
    NewestTokenIsNotReuse,
    SingleUse,
    AtMostOneLiveToken,
}

impl Guarantee {
    const EVERY: [Self; 8] = [
        Self::RevocationIsPermanent,
        Self::NoRotationOfRevokedFamily,
        Self::NoRotationOfRevokedSession,
        Self::AcknowledgedRevocationHolds,
        Self::ReuseRevokesFamilyAndSession,
        Self::NewestTokenIsNotReuse,
        Self::SingleUse,
        Self::AtMostOneLiveToken,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RevocationIsPermanent => "a revoked family stays revoked",
            Self::NoRotationOfRevokedFamily => "no rotation of a revoked family",
            Self::NoRotationOfRevokedSession => "no rotation of a revoked session",
            Self::AcknowledgedRevocationHolds => {
                "a revocation that returned has revoked the family and the session"
            }
            Self::ReuseRevokesFamilyAndSession => {
                "reuse has revoked the family and the session when every request has ended"
            }
            Self::NewestTokenIsNotReuse => {
                "a token that is not spent is not taken for a reused one"
            }
            Self::SingleUse => "each refresh token rotates at most once",
            Self::AtMostOneLiveToken => "at most one live refresh token",
        }
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }

    fn property(self) -> Property<RefreshFamilyCluster> {
        let holds: fn(&RefreshFamilyCluster, &State) -> bool = match self {
            Self::RevocationIsPermanent => |_, s| s.kept(Self::RevocationIsPermanent),
            Self::NoRotationOfRevokedFamily => |_, s| s.kept(Self::NoRotationOfRevokedFamily),
            Self::NoRotationOfRevokedSession => |_, s| s.kept(Self::NoRotationOfRevokedSession),
            Self::AcknowledgedRevocationHolds => {
                |m, s| s.procs[m.revoker()].pc != Pc::Done || s.newest().ends_family_and_session()
            }
            Self::ReuseRevokesFamilyAndSession => {
                |_, s| !s.reused || !s.is_quiet() || s.newest().ends_family_and_session()
            }
            Self::NewestTokenIsNotReuse => |_, s| s.kept(Self::NewestTokenIsNotReuse),
            Self::SingleUse => |_, s| s.kept(Self::SingleUse),
            Self::AtMostOneLiveToken => {
                |_, s| s.newest().family_revoked() || (s.issued() & !s.spent).count_ones() <= 1
            }
        };
        Property::always(self.name(), holds)
    }
}

fn reachable_races() -> [Property<RefreshFamilyCluster>; 5] {
    [
        Property::<RefreshFamilyCluster>::sometimes(
            "a node that is behind sees the newest token as a reused one",
            |m, s| {
                m.clients().any(|c| {
                    let p = s.procs[c];
                    p.pc == Pc::RevokeFamily && p.via == Via::Replay && p.token == s.last_issued
                })
            },
        ),
        Property::<RefreshFamilyCluster>::sometimes(
            "a node that is behind sees a spent token as the current one",
            |m, s| {
                m.clients().any(|c| {
                    let p = s.procs[c];
                    p.pc == Pc::Commit && s.spent & token_bit(p.token) != 0
                })
            },
        ),
        Property::<RefreshFamilyCluster>::sometimes(
            "a rotation waits to write after the other node revoked the family",
            |m, s| {
                s.newest().family_revoked()
                    && m.clients()
                        .any(|c| s.procs[c].pc == Pc::Commit && s.procs[c].node != REVOKER_NODE)
            },
        ),
        Property::<RefreshFamilyCluster>::sometimes(
            "a revocation returns before the other node has applied it",
            |m, s| s.procs[m.revoker()].pc == Pc::Done && !s.seen_on(OTHER_NODE).family_revoked(),
        ),
        Property::<RefreshFamilyCluster>::sometimes(
            "a rotation writes again after another request changed the session row",
            |m, s| {
                m.clients()
                    .any(|c| s.procs[c].pc == Pc::Commit && s.procs[c].refused.is_some())
            },
        ),
    ]
}

const REVOKER_NODE: u8 = 0;
const OTHER_NODE: u8 = 1;

pub struct RefreshFamilyCluster {
    presentations: Vec<u8>,
    session_uses: u8,
    paths: Vec<RevocationPath>,
    defences: u16,
}

impl RefreshFamilyCluster {
    #[must_use]
    pub fn current_design(presentations_of_each_client: &[u8]) -> Self {
        assert!(
            presentations_of_each_client.iter().sum::<u8>() < 31,
            "every token must fit in a 32-bit token set"
        );
        Self {
            presentations: presentations_of_each_client.to_vec(),
            session_uses: 1,
            paths: vec![
                RevocationPath::Session,
                RevocationPath::RevokeEndpoint,
                RevocationPath::Consent,
            ],
            defences: u16::MAX,
        }
    }

    #[must_use]
    pub fn revoked_only_through(mut self, path: RevocationPath) -> Self {
        self.paths = vec![path];
        self
    }

    #[must_use]
    pub fn never_revoked(mut self) -> Self {
        self.paths.clear();
        self
    }

    #[must_use]
    pub fn without(mut self, defence: Defence) -> Self {
        self.defences &= !defence.bit();
        self
    }

    fn has(&self, defence: Defence) -> bool {
        self.defences & defence.bit() != 0
    }

    fn clients(&self) -> impl Iterator<Item = usize> {
        0..self.revoker()
    }

    fn revoker(&self) -> usize {
        self.presentations.len()
    }

    fn write(
        &self,
        s: &mut State,
        proc: usize,
        holds: impl Fn(&Storage) -> bool,
        change: impl Fn(&mut Storage),
    ) -> bool {
        let newest = s.newest();
        let judged = if self.has(Defence::ConditionsDecidedInLogOrder) {
            newest
        } else {
            s.seen_on(s.procs[proc].node)
        };
        let written = holds(&judged);
        if written {
            let mut next = newest;
            change(&mut next);
            if next != newest {
                s.log.push(next);
            }
        }
        if self.has(Defence::WriterAwaitsItsOwnApply) {
            s.procs[proc].awaits = s.log.len() - 1;
        }
        written
    }

    fn present(s: &mut State, client: usize, node: u8, token: u8) {
        s.reused |= s.spent & token_bit(token) != 0 && !s.newest().family_revoked();
        let proc = &mut s.procs[client];
        proc.presentations_left -= 1;
        proc.node = node;
        proc.token = token;
        Self::read_presented_family(s, client);
    }

    fn read_presented_family(s: &mut State, client: usize) {
        let seen = s.seen_on(s.procs[client].node);
        if seen.family_revoked() {
            s.finish(client, Pc::Idle);
            return;
        }
        let proc = &mut s.procs[client];
        proc.read_row = seen.family;
        if seen.family.current == proc.token {
            proc.pc = Pc::ReadConsent;
        } else {
            proc.pc = Pc::RevokeFamily;
            proc.via = Via::Replay;
        }
    }

    fn read_consent(s: &mut State, client: usize) {
        if s.seen_on(s.procs[client].node).consent_held {
            s.procs[client].pc = Pc::ReadSession;
        } else {
            s.finish(client, Pc::Idle);
        }
    }

    fn read_session(&self, s: &mut State, client: usize) {
        let seen = s.seen_on(s.procs[client].node);
        let claim_lost = s.procs[client].refused == Some(seen.session);
        if !seen.session.live || (claim_lost && seen.tombstone) {
            s.finish(client, Pc::Idle);
        } else if !claim_lost {
            s.procs[client].read_session = seen.session;
            s.procs[client].pc = Pc::Commit;
        } else if self.has(Defence::LostClaimCountsAsReuse) {
            s.procs[client].via = Via::LostClaim;
            s.procs[client].pc = Pc::ReadFamily;
        } else {
            s.finish(client, Pc::Idle);
        }
    }

    fn commit(&self, s: &mut State, client: usize) {
        let proc = s.procs[client];
        let token = token_bit(proc.token);
        let next = s.last_issued + 1;
        let claims = self.has(Defence::RotationClaimsPresentedToken);
        let names_session = self.has(Defence::RotationNamesSessionRow);
        let written = self.write(
            s,
            client,
            |rows| {
                (!claims || rows.claimed & token == 0)
                    && (!names_session || rows.session == proc.read_session)
            },
            |rows| {
                rows.family = Row {
                    current: next,
                    ..proc.read_row
                };
                rows.claimed |= token;
                rows.session = proc.read_session.used();
            },
        );
        if written {
            if s.spent & token != 0 {
                s.broken |= Guarantee::SingleUse.bit();
            }
            s.spent |= token;
            s.last_issued = next;
            s.finish(client, Pc::Idle);
        } else {
            s.procs[client].refused = Some(proc.read_session);
            s.procs[client].pc = Pc::ReadSession;
        }
    }

    fn start_revocation(&self, s: &mut State, path: RevocationPath) {
        let revoker = self.revoker();
        match path {
            RevocationPath::Session => s.procs[revoker].pc = Pc::EndSession,
            RevocationPath::RevokeEndpoint => {
                s.procs[revoker].pc = Pc::ReadFamily;
                s.procs[revoker].via = Via::RevokeEndpoint;
            }
            RevocationPath::Consent => {
                self.write(s, revoker, |_| true, |rows| rows.consent_held = false);
                if self.has(Defence::ConsentRevocationRevokesFamily) {
                    s.procs[revoker].pc = Pc::ReadFamily;
                    s.procs[revoker].via = Via::Consent;
                } else {
                    s.finish(revoker, Pc::Done);
                }
            }
        }
    }

    fn read_family(&self, s: &mut State, proc: usize) {
        let row = s.seen_on(s.procs[proc].node).family;
        if row.revoked {
            self.after_family_revoked(s, proc);
        } else {
            s.procs[proc].read_row = row;
            s.procs[proc].pc = Pc::RevokeFamily;
        }
    }

    fn revoke_family(&self, s: &mut State, proc: usize) {
        let row = s.procs[proc].read_row;
        let names_row = self.has(Defence::RevocationNamesFamilyRow);
        let claims = self.has(Defence::RevocationClaimsCurrentToken);
        let writes_tombstone = self.has(Defence::RevocationWritesTombstone);
        let written = self.write(
            s,
            proc,
            |rows| !names_row || rows.family == row,
            |rows| {
                rows.family = Row {
                    revoked: true,
                    ..row
                };
                rows.tombstone |= writes_tombstone;
                if claims {
                    rows.claimed |= token_bit(row.current);
                }
            },
        );
        if written {
            self.after_family_revoked(s, proc);
        } else if s.procs[proc].via == Via::Replay {
            s.procs[proc].pc = Pc::ReadPresentedFamily;
        } else {
            s.procs[proc].pc = Pc::ReadFamily;
        }
    }

    fn after_family_revoked(&self, s: &mut State, proc: usize) {
        if s.procs[proc].via == Via::Cascade {
            s.finish(proc, self.end_of(proc));
        } else {
            s.procs[proc].pc = Pc::EndSession;
        }
    }

    fn end_session(&self, s: &mut State, proc: usize) {
        let Proc { via, token, .. } = s.procs[proc];
        if matches!(via, Via::Replay | Via::LostClaim) && s.spent & token_bit(token) == 0 {
            s.broken |= Guarantee::NewestTokenIsNotReuse.bit();
        }
        self.write(s, proc, |_| true, |rows| rows.session.live = false);
        if self.has(Defence::SessionEndRevokesFamily) {
            s.procs[proc].via = Via::Cascade;
            s.procs[proc].pc = Pc::ReadFamily;
        } else {
            s.finish(proc, self.end_of(proc));
        }
    }

    fn end_of(&self, proc: usize) -> Pc {
        if proc == self.revoker() {
            Pc::Done
        } else {
            Pc::Idle
        }
    }

    fn read(&self, s: &mut State, proc: usize) {
        match s.procs[proc].pc {
            Pc::ReadPresentedFamily => Self::read_presented_family(s, proc),
            Pc::ReadConsent => Self::read_consent(s, proc),
            Pc::ReadSession => self.read_session(s, proc),
            Pc::ReadFamily => self.read_family(s, proc),
            pc => unreachable!("{pc:?} does not read"),
        }
    }

    fn write_rows(&self, s: &mut State, proc: usize) {
        match s.procs[proc].pc {
            Pc::Commit => self.commit(s, proc),
            Pc::RevokeFamily => self.revoke_family(s, proc),
            Pc::EndSession => self.end_session(s, proc),
            pc => unreachable!("{pc:?} does not write"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Present {
        client: usize,
        token: u8,
        node: u8,
        applied: usize,
    },
    Revoke(RevocationPath),
    Read {
        proc: usize,
        applied: usize,
    },
    Write {
        proc: usize,
    },
    UseSession,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Row {
    current: u8,
    revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Session {
    live: bool,
    uses: u8,
}

impl Session {
    fn used(self) -> Self {
        Self {
            uses: self.uses + 1,
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Storage {
    family: Row,
    tombstone: bool,
    claimed: u32,
    session: Session,
    consent_held: bool,
}

impl Storage {
    fn family_revoked(&self) -> bool {
        self.family.revoked || self.tombstone
    }

    fn ends_family_and_session(&self) -> bool {
        self.family_revoked() && !self.session.live
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Pc {
    Idle,
    ReadPresentedFamily,
    ReadConsent,
    ReadSession,
    Commit,
    ReadFamily,
    RevokeFamily,
    EndSession,
    Done,
}

impl Pc {
    fn is_read(self) -> bool {
        matches!(
            self,
            Self::ReadPresentedFamily | Self::ReadConsent | Self::ReadSession | Self::ReadFamily
        )
    }

    fn is_write(self) -> bool {
        matches!(self, Self::Commit | Self::RevokeFamily | Self::EndSession)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Via {
    Cascade,
    RevokeEndpoint,
    Consent,
    Replay,
    LostClaim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Proc {
    pc: Pc,
    via: Via,
    node: u8,
    token: u8,
    read_row: Row,
    read_session: Session,
    refused: Option<Session>,
    awaits: usize,
    presentations_left: u8,
}

const FIRST_ROW: Row = Row {
    current: 1,
    revoked: false,
};
const FIRST_SESSION: Session = Session {
    live: true,
    uses: 0,
};

impl Proc {
    fn ended(pc: Pc, presentations_left: u8) -> Self {
        Self {
            pc,
            via: Via::Cascade,
            node: REVOKER_NODE,
            token: 0,
            read_row: FIRST_ROW,
            read_session: FIRST_SESSION,
            refused: None,
            awaits: 0,
            presentations_left,
        }
    }

    fn forget_reads_it_does_not_use(&mut self) {
        if !matches!(
            self.pc,
            Pc::ReadConsent | Pc::ReadSession | Pc::Commit | Pc::RevokeFamily
        ) {
            self.read_row = FIRST_ROW;
        }
        if self.pc != Pc::Commit {
            self.read_session = FIRST_SESSION;
        }
        if !matches!(self.pc, Pc::ReadSession | Pc::Commit) {
            self.refused = None;
        }
        if self.via == Via::Cascade && matches!(self.pc, Pc::ReadFamily | Pc::RevokeFamily) {
            self.token = 0;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    log: Vec<Storage>,
    applied: [usize; NODES],
    procs: Vec<Proc>,
    last_issued: u8,
    spent: u32,
    reused: bool,
    session_uses_left: u8,
    broken: u8,
}

fn token_bit(token: u8) -> u32 {
    1 << token
}

impl State {
    fn newest(&self) -> Storage {
        self.log[self.log.len() - 1]
    }

    fn seen_on(&self, node: u8) -> Storage {
        self.log[self.applied[usize::from(node)]]
    }

    fn issued(&self) -> u32 {
        (1..=self.last_issued).fold(0, |set, t| set | token_bit(t))
    }

    fn is_quiet(&self) -> bool {
        self.procs
            .iter()
            .all(|p| matches!(p.pc, Pc::Idle | Pc::Done))
    }

    fn kept(&self, guarantee: Guarantee) -> bool {
        self.broken & guarantee.bit() == 0
    }

    fn finish(&mut self, proc: usize, pc: Pc) {
        self.procs[proc] = Proc::ended(pc, self.procs[proc].presentations_left);
    }

    fn views_on(&self, node: u8, at_least: usize) -> std::ops::Range<usize> {
        self.applied[usize::from(node)].max(at_least)..self.log.len()
    }

    fn record_transition_guarantees(&mut self, last: &State) {
        let before = last.newest();
        if before.family_revoked() && !self.newest().family_revoked() {
            self.broken |= Guarantee::RevocationIsPermanent.bit();
        }
        if self.last_issued != last.last_issued {
            if before.family_revoked() {
                self.broken |= Guarantee::NoRotationOfRevokedFamily.bit();
            }
            if !before.session.live {
                self.broken |= Guarantee::NoRotationOfRevokedSession.bit();
            }
        }
    }

    fn forget_what_no_step_can_tell_apart(&mut self, clients: usize) {
        let applied = self.applied;
        let on_every_node = applied[0].min(applied[1]);
        self.log.drain(..on_every_node);
        self.applied = applied.map(|index| index - on_every_node);
        for proc in &mut self.procs {
            proc.awaits = if proc.awaits <= applied[usize::from(proc.node)] {
                0
            } else {
                proc.awaits - on_every_node
            };
            proc.forget_reads_it_does_not_use();
        }
        self.procs[..clients].sort_unstable();
    }
}

impl Model for RefreshFamilyCluster {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        let mut presentations = self.presentations.clone();
        presentations.sort_unstable();
        presentations.push(0);
        let procs = presentations
            .into_iter()
            .map(|left| Proc::ended(Pc::Idle, left))
            .collect();
        vec![State {
            log: vec![Storage {
                family: FIRST_ROW,
                tombstone: false,
                claimed: 0,
                session: FIRST_SESSION,
                consent_held: true,
            }],
            applied: [0; NODES],
            procs,
            last_issued: 1,
            spent: 0,
            reused: false,
            session_uses_left: self.session_uses,
            broken: 0,
        }]
    }

    fn actions(&self, s: &State, actions: &mut Vec<Action>) {
        for client in self.clients() {
            if s.procs[client].pc != Pc::Idle || s.procs[client].presentations_left == 0 {
                continue;
            }
            for (node, token) in [REVOKER_NODE, OTHER_NODE]
                .into_iter()
                .flat_map(|node| (1..=s.last_issued).map(move |token| (node, token)))
            {
                actions.extend(s.views_on(node, 0).map(|applied| Action::Present {
                    client,
                    token,
                    node,
                    applied,
                }));
            }
        }
        if s.procs[self.revoker()].pc == Pc::Idle {
            actions.extend(self.paths.iter().copied().map(Action::Revoke));
        }
        if s.session_uses_left > 0 && s.newest().session.live {
            actions.push(Action::UseSession);
        }
        for (proc, now) in s.procs.iter().enumerate() {
            if now.pc.is_read() {
                let views = s.views_on(now.node, now.awaits);
                actions.extend(views.map(|applied| Action::Read { proc, applied }));
            } else if now.pc.is_write() {
                actions.push(Action::Write { proc });
            }
        }
    }

    fn next_state(&self, last: &State, action: Action) -> Option<State> {
        let mut next = last.clone();
        match action {
            Action::Present {
                client,
                token,
                node,
                applied,
            } => {
                next.applied[usize::from(node)] = applied;
                Self::present(&mut next, client, node, token);
            }
            Action::Revoke(path) => self.start_revocation(&mut next, path),
            Action::Read { proc, applied } => {
                next.applied[usize::from(last.procs[proc].node)] = applied;
                self.read(&mut next, proc);
            }
            Action::Write { proc } => self.write_rows(&mut next, proc),
            Action::UseSession => {
                let mut rows = last.newest();
                rows.session = rows.session.used();
                next.log.push(rows);
                next.session_uses_left -= 1;
            }
        }
        next.record_transition_guarantees(last);
        next.forget_what_no_step_can_tell_apart(self.revoker());
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        Guarantee::EVERY
            .into_iter()
            .map(Guarantee::property)
            .chain(reachable_races())
            .collect()
    }
}
