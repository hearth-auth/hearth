use std::collections::VecDeque;
use std::sync::{mpsc, Arc, Mutex};

use tokio::sync::oneshot;

use crate::core::LockUnpoisoned;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfClass {
    Trusted,
    Untrusted,
}

enum Waiter {
    Task(oneshot::Sender<Slot>),
    Thread(mpsc::Sender<Slot>),
}

impl Waiter {
    fn hand_over(self, slot: Slot) -> Result<(), Slot> {
        match self {
            Self::Task(waiter) => waiter.send(slot),
            Self::Thread(waiter) => waiter.send(slot).map_err(|refused| refused.0),
        }
    }

    fn gave_up(&self) -> bool {
        matches!(self, Self::Task(waiter) if waiter.is_closed())
    }
}

struct Queues {
    free: usize,
    trusted: VecDeque<Waiter>,
    untrusted: VecDeque<Waiter>,
}

pub(super) struct Slots {
    queues: Mutex<Queues>,
    in_flight: &'static prometheus::Gauge,
}

pub(super) struct Slot {
    slots: Option<Arc<Slots>>,
}

impl Slots {
    pub(super) fn new(count: usize, in_flight: &'static prometheus::Gauge) -> Arc<Self> {
        Arc::new(Self {
            queues: Mutex::new(Queues {
                free: count,
                trusted: VecDeque::new(),
                untrusted: VecDeque::new(),
            }),
            in_flight,
        })
    }

    pub(super) fn free(&self) -> usize {
        self.queues.lock_unpoisoned().free
    }

    #[cfg(test)]
    pub(super) fn queued(&self) -> (usize, usize) {
        let queues = self.queues.lock_unpoisoned();
        (queues.trusted.len(), queues.untrusted.len())
    }

    pub(super) fn try_take(self: &Arc<Self>) -> Option<Slot> {
        let mut queues = self.queues.lock_unpoisoned();
        queues.free = queues.free.checked_sub(1)?;
        drop(queues);
        Some(self.taken())
    }

    pub(super) fn wait_as_task(self: &Arc<Self>, class: KdfClass) -> oneshot::Receiver<Slot> {
        let (sender, receiver) = oneshot::channel();
        self.join(class, Waiter::Task(sender));
        receiver
    }

    pub(super) fn wait_as_thread(self: &Arc<Self>, class: KdfClass) -> mpsc::Receiver<Slot> {
        let (sender, receiver) = mpsc::channel();
        self.join(class, Waiter::Thread(sender));
        receiver
    }

    fn join(self: &Arc<Self>, class: KdfClass, waiter: Waiter) {
        let mut queues = self.queues.lock_unpoisoned();
        if queues.free == 0 {
            let queue = match class {
                KdfClass::Trusted => &mut queues.trusted,
                KdfClass::Untrusted => &mut queues.untrusted,
            };
            while queue.front().is_some_and(Waiter::gave_up) {
                queue.pop_front();
            }
            queue.push_back(waiter);
            return;
        }
        queues.free -= 1;
        drop(queues);
        drop(waiter.hand_over(self.taken()));
    }

    fn taken(self: &Arc<Self>) -> Slot {
        self.in_flight.inc();
        Slot {
            slots: Some(Arc::clone(self)),
        }
    }

    fn next_waiter(&self) -> Option<Waiter> {
        let mut queues = self.queues.lock_unpoisoned();
        let next = queues
            .trusted
            .pop_front()
            .or_else(|| queues.untrusted.pop_front());
        if next.is_none() {
            queues.free += 1;
        }
        next
    }

    fn pass_on(self: Arc<Self>) {
        let mut slot = Slot {
            slots: Some(Arc::clone(&self)),
        };
        while let Some(waiter) = self.next_waiter() {
            match waiter.hand_over(slot) {
                Ok(()) => return,
                Err(refused) => slot = refused,
            }
        }
        slot.slots = None;
        self.in_flight.dec();
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(slots) = self.slots.take() {
            slots.pass_on();
        }
    }
}
