use std::net::TcpListener;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::LazyLock;

const LOWEST_TEST_PORT: u16 = 20_000;
const PORTS_PER_PROCESS: u16 = 100;

struct Block {
    first: u16,
    used: AtomicU16,
    _held_by_this_process: TcpListener,
}

impl Block {
    fn take() -> Self {
        let blocks = ephemeral_low().saturating_sub(LOWEST_TEST_PORT) / PORTS_PER_PROCESS;
        assert!(
            blocks >= 10,
            "fewer than 1,000 ports below the ephemeral range"
        );
        let start = u16::try_from(std::process::id() % u32::from(blocks)).expect("a block number");
        (0..blocks)
            .map(|n| LOWEST_TEST_PORT + (start + n) % blocks * PORTS_PER_PROCESS)
            .find_map(|first| {
                Some(Self {
                    first,
                    used: AtomicU16::new(1),
                    _held_by_this_process: listen(first)?,
                })
            })
            .expect("every block of test ports belongs to another process")
    }

    fn next(&self, count: u16) -> u16 {
        let used = self.used.fetch_add(count, Ordering::Relaxed);
        assert!(
            used + count <= PORTS_PER_PROCESS,
            "this test needs more than its {PORTS_PER_PROCESS} ports: split it"
        );
        self.first + used
    }
}

static BLOCK: LazyLock<Block> = LazyLock::new(Block::take);

fn listen(port: u16) -> Option<TcpListener> {
    TcpListener::bind(("127.0.0.1", port)).ok()
}

fn ephemeral_low() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse().ok())
        .unwrap_or(32_768)
}

pub fn free_port() -> u16 {
    loop {
        let port = BLOCK.next(1);
        if listen(port).is_some() {
            return port;
        }
    }
}

pub fn free_port_pair() -> u16 {
    loop {
        let redirect = BLOCK.next(2);
        if listen(redirect).is_some() && listen(redirect + 1).is_some() {
            return redirect + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_processes_never_hold_the_same_block() {
        let blocks: Vec<Block> = (0..5).map(|_| Block::take()).collect();
        let mut first: Vec<u16> = blocks.iter().map(|block| block.first).collect();
        first.sort_unstable();
        for pair in first.windows(2) {
            assert!(pair[1] - pair[0] >= PORTS_PER_PROCESS, "{first:?}");
        }
    }

    #[test]
    fn ports_are_distinct_and_below_the_ephemeral_range() {
        let mut ports = Vec::new();
        for _ in 0..3 {
            let port = free_port_pair();
            ports.extend([port - 1, port, free_port()]);
        }
        ports.sort_unstable();
        assert!(ports.windows(2).all(|pair| pair[0] < pair[1]), "{ports:?}");
        assert!(*ports.last().expect("ports") < ephemeral_low(), "{ports:?}");
    }
}
