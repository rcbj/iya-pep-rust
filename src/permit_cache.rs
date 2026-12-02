// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The `central` Permit cache: a bounded LRU with a time to live.
//!
//! - **`get`** answers a live entry and makes it the most recently used; an
//!   expired one is dropped there and then. O(1).
//! - **`put`** inserts (or refreshes) an entry as the most recently used,
//!   and past `max` evicts the least recently used. O(1).
//! - **`sweep`** drops every expired entry; the PEP's worker runs it, so
//!   entries nobody asks for again do not sit in memory until evicted.
//! - **`clear`** drops everything (a policy event, a failed call).
//!
//! It is not synchronised itself: the PEP holds it behind one mutex, and
//! the epoch it reads under that mutex is what keeps an answer in flight
//! across a clear out of it.
//!
//! The list is intrusive over a slab (`Vec` of nodes, linked by index,
//! freed slots reused), so no node is allocated per operation once the slab
//! has grown.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::decision::Decision;

struct Node {
    key: String,
    at: Instant,
    decision: Decision,
    /// Toward the most recently used.
    prev: Option<usize>,
    /// Toward the least recently used.
    next: Option<usize>,
}

pub(crate) struct PermitCache {
    index: HashMap<String, usize>,
    nodes: Vec<Option<Node>>,
    free: Vec<usize>,
    /// The most recently used.
    head: Option<usize>,
    /// The least recently used: evicted first.
    tail: Option<usize>,
    max: usize,
    ttl: Duration,
}

impl PermitCache {
    pub(crate) fn new(max: usize, ttl: Duration) -> Self {
        Self { index: HashMap::new(), nodes: Vec::new(), free: Vec::new(), head: None, tail: None, max: max.max(1), ttl }
    }

    pub(crate) fn len(&self) -> usize {
        self.index.len()
    }

    fn node(&self, slot: usize) -> &Node {
        self.nodes[slot].as_ref().expect("a linked slot holds a node")
    }

    fn node_mut(&mut self, slot: usize) -> &mut Node {
        self.nodes[slot].as_mut().expect("a linked slot holds a node")
    }

    fn unlink(&mut self, slot: usize) {
        let (prev, next) = {
            let n = self.node(slot);
            (n.prev, n.next)
        };
        match prev {
            Some(p) => self.node_mut(p).next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.node_mut(n).prev = prev,
            None => self.tail = prev,
        }
        let n = self.node_mut(slot);
        n.prev = None;
        n.next = None;
    }

    fn push_front(&mut self, slot: usize) {
        let old = self.head;
        {
            let n = self.node_mut(slot);
            n.prev = None;
            n.next = old;
        }
        if let Some(h) = old {
            self.node_mut(h).prev = Some(slot);
        }
        self.head = Some(slot);
        if self.tail.is_none() {
            self.tail = Some(slot);
        }
    }

    fn remove_slot(&mut self, slot: usize) {
        self.unlink(slot);
        if let Some(node) = self.nodes[slot].take() {
            self.index.remove(&node.key);
        }
        self.free.push(slot);
    }

    fn live(&self, at: Instant, now: Instant) -> bool {
        now.saturating_duration_since(at) < self.ttl
    }

    /// The live Permit for `key`, now the most recently used.
    pub(crate) fn get(&mut self, key: &str) -> Option<Decision> {
        let slot = *self.index.get(key)?;
        if !self.live(self.node(slot).at, Instant::now()) {
            self.remove_slot(slot);
            return None;
        }
        self.unlink(slot);
        self.push_front(slot);
        Some(self.node(slot).decision.clone())
    }

    /// Caches `decision` for `key` as the most recently used, evicting the
    /// least recently used past the bound.
    pub(crate) fn put(&mut self, key: String, decision: Decision) {
        let now = Instant::now();
        if let Some(&slot) = self.index.get(&key) {
            {
                let n = self.node_mut(slot);
                n.at = now;
                n.decision = decision;
            }
            self.unlink(slot);
            self.push_front(slot);
            return;
        }
        // Full: the least recently used goes (expired entries are already
        // dropped on read and by the worker's sweep).
        while self.index.len() >= self.max {
            let Some(lru) = self.tail else { break };
            self.remove_slot(lru);
        }
        let node = Node { key: key.clone(), at: now, decision, prev: None, next: None };
        let slot = match self.free.pop() {
            Some(slot) => {
                self.nodes[slot] = Some(node);
                slot
            }
            None => {
                self.nodes.push(Some(node));
                self.nodes.len() - 1
            }
        };
        self.index.insert(key, slot);
        self.push_front(slot);
    }

    /// Drops every expired entry. Returns how many went.
    pub(crate) fn sweep(&mut self) -> usize {
        let now = Instant::now();
        let expired: Vec<usize> = self.index.values().copied().filter(|&slot| !self.live(self.node(slot).at, now)).collect();
        for slot in &expired {
            self.remove_slot(*slot);
        }
        expired.len()
    }

    pub(crate) fn clear(&mut self) {
        self.index.clear();
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }

    #[cfg(test)]
    fn order(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = self.head;
        while let Some(slot) = at {
            out.push(self.node(slot).key.clone());
            at = self.node(slot).next;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier, Mutex};

    fn permit() -> Decision {
        Decision::Permit { obligations: vec![], advice: vec![] }
    }

    #[test]
    fn concurrency_lru_order_is_kept_and_the_least_recently_used_goes() {
        let mut c = PermitCache::new(3, Duration::from_secs(60));
        for k in ["a", "b", "c"] {
            c.put(k.into(), permit());
        }
        assert_eq!(c.order(), ["c", "b", "a"]);
        assert!(c.get("a").is_some(), "a hit");
        assert_eq!(c.order(), ["a", "c", "b"], "a hit is the most recently used");
        c.put("d".into(), permit());
        assert_eq!(c.order(), ["d", "a", "c"], "b, the least recently used, went");
        assert!(c.get("b").is_none());
        c.put("c".into(), permit());
        assert_eq!(c.order(), ["c", "d", "a"], "a refresh is a use, and evicts nothing");
        assert_eq!(c.len(), 3);
        c.clear();
        assert_eq!(c.len(), 0);
        assert!(c.order().is_empty());
        c.put("e".into(), permit());
        assert_eq!(c.order(), ["e"]);
    }

    #[test]
    fn concurrency_an_expired_entry_is_dropped_on_read_and_by_the_sweep() {
        let mut c = PermitCache::new(10, Duration::from_millis(40));
        c.put("old".into(), permit());
        c.put("older".into(), permit());
        std::thread::sleep(Duration::from_millis(60));
        c.put("new".into(), permit());
        assert!(c.get("old").is_none(), "expired on read");
        assert_eq!(c.len(), 2, "and dropped there");
        assert_eq!(c.sweep(), 1, "the sweep drops the rest of the expired");
        assert_eq!(c.order(), ["new"]);
        assert!(c.get("new").is_some());
    }

    #[test]
    fn concurrency_the_bound_holds_under_concurrent_inserts() {
        let cache = Arc::new(Mutex::new(PermitCache::new(64, Duration::from_secs(60))));
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|t| {
                let (cache, barrier) = (cache.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    for i in 0..2_000 {
                        let mut c = cache.lock().unwrap();
                        c.put(format!("t{t}-{i}"), permit());
                        assert!(c.len() <= 64, "over the bound: {}", c.len());
                        if i % 3 == 0 {
                            let _ = c.get(&format!("t{t}-{}", i / 2));
                        }
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let c = cache.lock().unwrap();
        assert_eq!(c.len(), 64);
        assert_eq!(c.order().len(), 64, "the list and the index agree");
        assert!(c.nodes.len() <= 64, "freed slots are reused: the slab never outgrows the bound");
    }
}
