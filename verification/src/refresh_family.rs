use stateright::{Model, Property};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RevocationPath {
    Session,
    RevokeEndpoint,
    Consent,
}

const EVERY_PATH: [RevocationPath; 3] = [
    RevocationPath::Session,
    RevocationPath::RevokeEndpoint,
    RevocationPath::Consent,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defence {
    RotationLocksFamily,
    RotationClaimsPresentedToken,
    CommitRechecksSession,
    SessionCascadeLocksFamily,
    RevokeEndpointLocksFamily,
    RevocationWritesTombstoneAndClaim,
    ConsentRevocationRevokesFamilies,
    RefreshRequiresConsentRow,
}

impl Defence {
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guarantee {
    RevocationIsPermanent,
    NoRotationOfRevokedFamily,
    NoRotationOfRevokedSession,
    AcknowledgedRevocationHolds,
    ReuseRevokesFamilyAndSession,
    SingleUse,
    AtMostOneLiveToken,
}

impl Guarantee {
    const EVERY: [Self; 7] = [
        Self::RevocationIsPermanent,
        Self::NoRotationOfRevokedFamily,
        Self::NoRotationOfRevokedSession,
        Self::AcknowledgedRevocationHolds,
        Self::ReuseRevokesFamilyAndSession,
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
                "a revocation that returned has revoked the family"
            }
            Self::ReuseRevokesFamilyAndSession => "reuse revokes the family and the session",
            Self::SingleUse => "each refresh token rotates at most once",
            Self::AtMostOneLiveToken => "at most one live refresh token",
        }
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }

    fn property(self) -> Property<RefreshFamily> {
        let holds: fn(&RefreshFamily, &State) -> bool = match self {
            Self::RevocationIsPermanent => |_, s| s.kept(Self::RevocationIsPermanent),
            Self::NoRotationOfRevokedFamily => |_, s| s.kept(Self::NoRotationOfRevokedFamily),
            Self::NoRotationOfRevokedSession => |_, s| s.kept(Self::NoRotationOfRevokedSession),
            Self::AcknowledgedRevocationHolds => |_, s| !s.acknowledged || s.family_revoked(),
            Self::ReuseRevokesFamilyAndSession => |m, s| {
                m.actors().all(|a| {
                    !(s.pc[a] == Pc::Idle && s.reuse_on_live_family[a])
                        || (s.family_revoked() && !s.storage.session_live)
                })
            },
            Self::SingleUse => |_, s| {
                let mut seen = 0u64;
                (2..=s.last_issued).all(|t| {
                    let from = token_bit(s.minted_from[usize::from(t)]);
                    let fresh = seen & from == 0;
                    seen |= from;
                    fresh
                })
            },
            Self::AtMostOneLiveToken => |_, s| s.live_tokens().count_ones() <= 1,
        };
        Property::always(self.name(), holds)
    }
}

fn reachable_races() -> [Property<RefreshFamily>; 4] {
    [
        Property::<RefreshFamily>::sometimes(
            "a rotation is between its read and its write during a revocation",
            |m, s| {
                let revoking = matches!(
                    s.pc[m.revoker()],
                    Pc::RevokeSession | Pc::RevokeFamilyRead | Pc::RevokeFamilyWrite
                );
                revoking && m.actors().any(|a| s.pc[a] == Pc::Commit)
            },
        ),
        Property::<RefreshFamily>::sometimes("reuse of a spent token is detected", |m, s| {
            m.actors().any(|a| s.via[a] == Via::Theft)
        }),
        Property::<RefreshFamily>::sometimes(
            "a rotation waits to write after its session is revoked",
            |m, s| !s.storage.session_live && m.actors().any(|a| s.pc[a] == Pc::Commit),
        ),
        Property::<RefreshFamily>::sometimes("a revocation returns after two rotations", |_, s| {
            s.acknowledged && s.last_issued >= 3
        }),
    ]
}

pub struct RefreshFamily {
    actor_count: u8,
    presentations: u8,
    paths: Vec<RevocationPath>,
    defences: u8,
}

impl RefreshFamily {
    #[must_use]
    pub fn current_design(actor_count: u8, presentations: u8) -> Self {
        assert!(
            u16::from(actor_count) * u16::from(presentations) < 63,
            "every token must fit in a 64-bit token set"
        );
        Self {
            actor_count,
            presentations,
            paths: EVERY_PATH.to_vec(),
            defences: u8::MAX,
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
    pub fn without(mut self, defences: &[Defence]) -> Self {
        for defence in defences {
            self.defences &= !defence.bit();
        }
        self
    }

    fn has(&self, defence: Defence) -> bool {
        self.defences & defence.bit() != 0
    }

    fn actors(&self) -> impl Iterator<Item = usize> {
        0..usize::from(self.actor_count)
    }

    fn revoker(&self) -> usize {
        usize::from(self.actor_count)
    }

    fn max_token(&self) -> u8 {
        1 + self.actor_count * self.presentations
    }

    fn locks_family(&self, via: Via) -> bool {
        match via {
            Via::Cascade => self.has(Defence::SessionCascadeLocksFamily),
            Via::RevokeEndpoint => self.has(Defence::RevokeEndpointLocksFamily),
            Via::Consent => true,
            Via::Rotation | Via::Theft => unreachable!("only a revocation reads the family"),
        }
    }

    fn skips_revoked_family(state: &State, via: Via) -> bool {
        match via {
            Via::Cascade => state.storage.family_row.revoked,
            Via::Consent => state.family_revoked(),
            Via::RevokeEndpoint => false,
            Via::Rotation | Via::Theft => unreachable!("only a revocation reads the family"),
        }
    }

    fn present(&self, s: &State, actor: usize, token: u8) -> Option<State> {
        if s.pc[actor] != Pc::Idle
            || s.presentations_left[actor] == 0
            || token == 0
            || token > s.last_issued
            || (self.has(Defence::RotationLocksFamily) && s.lock_holder.is_some())
        {
            return None;
        }
        let row = s.storage.family_row;
        let current = row.hash == token;
        let refused = s.family_revoked()
            || (current && !s.storage.session_live)
            || (current && self.has(Defence::RefreshRequiresConsentRow) && !s.storage.consent_held);
        let mut n = s.clone();
        n.presented[actor] = token;
        n.presentations_left[actor] -= 1;
        n.reuse_on_live_family[actor] = s.spent() & token_bit(token) != 0 && !s.family_revoked();
        n.read_row[actor] = row;
        if !refused {
            n.acquire(actor, self.has(Defence::RotationLocksFamily));
            if current {
                n.pc[actor] = Pc::Commit;
                n.via[actor] = Via::Rotation;
            } else {
                n.pc[actor] = Pc::RevokeFamilyWrite;
                n.via[actor] = Via::Theft;
            }
        }
        Some(n)
    }

    fn commit(&self, s: &State, actor: usize) -> Option<State> {
        if s.pc[actor] != Pc::Commit {
            return None;
        }
        let token = s.presented[actor];
        let claim_lost = self.has(Defence::RotationClaimsPresentedToken)
            && s.storage.consumed & token_bit(token) != 0;
        let mut n = s.clone();
        if (self.has(Defence::CommitRechecksSession) && !s.storage.session_live)
            || (claim_lost && (s.read_row[actor].revoked || s.storage.tombstone))
        {
            n.release(actor);
            n.pc[actor] = Pc::Idle;
        } else if claim_lost {
            n.pc[actor] = Pc::RevokeFamilyWrite;
            n.via[actor] = Via::Theft;
        } else {
            let next = s.last_issued + 1;
            n.storage.family_row = Row {
                hash: next,
                revoked: s.read_row[actor].revoked,
            };
            if self.has(Defence::RotationClaimsPresentedToken) {
                n.storage.consumed |= token_bit(token);
            }
            n.last_issued = next;
            n.minted_from[usize::from(next)] = token;
            n.release(actor);
            n.pc[actor] = Pc::Idle;
        }
        Some(n)
    }

    fn start_revocation(&self, s: &State, path: RevocationPath) -> Option<State> {
        let revoker = self.revoker();
        if s.pc[revoker] != Pc::Idle {
            return None;
        }
        let mut n = s.clone();
        match path {
            RevocationPath::Session => n.pc[revoker] = Pc::RevokeSession,
            RevocationPath::RevokeEndpoint => {
                n.pc[revoker] = Pc::RevokeFamilyRead;
                n.via[revoker] = Via::RevokeEndpoint;
            }
            RevocationPath::Consent => {
                n.storage.consent_held = false;
                if self.has(Defence::ConsentRevocationRevokesFamilies) {
                    n.pc[revoker] = Pc::RevokeFamilyRead;
                    n.via[revoker] = Via::Consent;
                } else {
                    self.finish(&mut n, revoker);
                }
            }
        }
        Some(n)
    }

    fn revoke_session(s: &State, proc: usize) -> Option<State> {
        if s.pc[proc] != Pc::RevokeSession {
            return None;
        }
        let mut n = s.clone();
        n.storage.session_live = false;
        n.via[proc] = Via::Cascade;
        n.pc[proc] = Pc::RevokeFamilyRead;
        Some(n)
    }

    fn revoke_family_read(&self, s: &State, proc: usize) -> Option<State> {
        if s.pc[proc] != Pc::RevokeFamilyRead {
            return None;
        }
        let locks = self.locks_family(s.via[proc]);
        if locks && s.lock_holder.is_some() {
            return None;
        }
        let mut n = s.clone();
        n.read_row[proc] = s.storage.family_row;
        if Self::skips_revoked_family(s, s.via[proc]) {
            self.finish(&mut n, proc);
        } else {
            n.acquire(proc, locks);
            n.pc[proc] = Pc::RevokeFamilyWrite;
        }
        Some(n)
    }

    fn revoke_family_write(&self, s: &State, proc: usize) -> Option<State> {
        if s.pc[proc] != Pc::RevokeFamilyWrite {
            return None;
        }
        let read = s.read_row[proc];
        let mut n = s.clone();
        if self.has(Defence::RevocationWritesTombstoneAndClaim) {
            n.storage.tombstone = true;
            n.storage.consumed |= token_bit(read.hash);
        }
        n.storage.family_row = Row {
            hash: read.hash,
            revoked: true,
        };
        n.release(proc);
        if matches!(s.via[proc], Via::RevokeEndpoint | Via::Theft) {
            n.pc[proc] = Pc::RevokeSession;
        } else {
            self.finish(&mut n, proc);
        }
        Some(n)
    }

    fn finish(&self, n: &mut State, proc: usize) {
        n.pc[proc] = if proc == self.revoker() {
            Pc::Done
        } else {
            Pc::Idle
        };
        n.acknowledged = true;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Present { actor: u8, token: u8 },
    Commit { actor: u8 },
    StartRevocation(RevocationPath),
    RevokeSession { proc: u8 },
    RevokeFamilyRead { proc: u8 },
    RevokeFamilyWrite { proc: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Row {
    hash: u8,
    revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Storage {
    family_row: Row,
    tombstone: bool,
    consumed: u64,
    session_live: bool,
    consent_held: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Pc {
    Idle,
    Commit,
    RevokeSession,
    RevokeFamilyRead,
    RevokeFamilyWrite,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Via {
    Rotation,
    Cascade,
    RevokeEndpoint,
    Consent,
    Theft,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    storage: Storage,
    lock_holder: Option<usize>,
    last_issued: u8,
    minted_from: Vec<u8>,
    acknowledged: bool,
    pc: Vec<Pc>,
    via: Vec<Via>,
    read_row: Vec<Row>,
    presented: Vec<u8>,
    presentations_left: Vec<u8>,
    reuse_on_live_family: Vec<bool>,
    broken: u8,
}

fn token_bit(token: u8) -> u64 {
    1 << token
}

impl State {
    fn family_revoked(&self) -> bool {
        self.storage.family_row.revoked || self.storage.tombstone
    }

    fn spent(&self) -> u64 {
        (2..=self.last_issued).fold(0, |set, t| {
            set | token_bit(self.minted_from[usize::from(t)])
        })
    }

    fn live_tokens(&self) -> u64 {
        if self.family_revoked() {
            return 0;
        }
        let issued = (1..=self.last_issued).fold(0, |set, t| set | token_bit(t));
        issued & !self.spent()
    }

    fn kept(&self, guarantee: Guarantee) -> bool {
        self.broken & guarantee.bit() == 0
    }

    fn acquire(&mut self, proc: usize, locks: bool) {
        if locks {
            self.lock_holder = Some(proc);
        }
    }

    fn release(&mut self, proc: usize) {
        if self.lock_holder == Some(proc) {
            self.lock_holder = None;
        }
    }

    fn record_transition_guarantees(&mut self, last: &State) {
        if last.family_revoked() && !self.family_revoked() {
            self.broken |= Guarantee::RevocationIsPermanent.bit();
        }
        if self.last_issued != last.last_issued {
            if last.family_revoked() {
                self.broken |= Guarantee::NoRotationOfRevokedFamily.bit();
            }
            if !last.storage.session_live {
                self.broken |= Guarantee::NoRotationOfRevokedSession.bit();
            }
        }
    }
}

impl Model for RefreshFamily {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        let procs = usize::from(self.actor_count) + 1;
        let actors = usize::from(self.actor_count);
        let first_row = Row {
            hash: 1,
            revoked: false,
        };
        vec![State {
            storage: Storage {
                family_row: first_row,
                tombstone: false,
                consumed: 0,
                session_live: true,
                consent_held: true,
            },
            lock_holder: None,
            last_issued: 1,
            minted_from: vec![0; usize::from(self.max_token()) + 1],
            acknowledged: false,
            pc: vec![Pc::Idle; procs],
            via: vec![Via::Rotation; procs],
            read_row: vec![first_row; procs],
            presented: vec![0; actors],
            presentations_left: vec![self.presentations; actors],
            reuse_on_live_family: vec![false; actors],
            broken: 0,
        }]
    }

    fn actions(&self, state: &State, actions: &mut Vec<Action>) {
        for actor in 0..self.actor_count {
            for token in 1..=state.last_issued {
                actions.push(Action::Present { actor, token });
            }
            actions.push(Action::Commit { actor });
        }
        for &path in &self.paths {
            actions.push(Action::StartRevocation(path));
        }
        for proc in 0..=self.actor_count {
            actions.push(Action::RevokeSession { proc });
            actions.push(Action::RevokeFamilyRead { proc });
            actions.push(Action::RevokeFamilyWrite { proc });
        }
    }

    fn next_state(&self, last: &State, action: Action) -> Option<State> {
        let mut next = match action {
            Action::Present { actor, token } => self.present(last, usize::from(actor), token),
            Action::Commit { actor } => self.commit(last, usize::from(actor)),
            Action::StartRevocation(path) => self.start_revocation(last, path),
            Action::RevokeSession { proc } => Self::revoke_session(last, usize::from(proc)),
            Action::RevokeFamilyRead { proc } => self.revoke_family_read(last, usize::from(proc)),
            Action::RevokeFamilyWrite { proc } => self.revoke_family_write(last, usize::from(proc)),
        }?;
        next.record_transition_guarantees(last);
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
