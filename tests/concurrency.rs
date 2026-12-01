// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The concurrency suite: one `Pep` shared by many request threads, with
//! the background work running, against a stub that serves several
//! requests at once.
//!
//! - parallel decides for different subjects each get their own answer
//! - a Permit in flight when the policy changes is not cached past the event
//! - an event during a storm of decides leaves no stale Permit
//! - a token granted for the old key is not kept after `reload_key`
//! - two pulls at once never install the older policy set (`local`), and
//!   two pulls answered revisions N and N-1 in either order end on N,
//!   and K pulls at once against a restored service adopt its lower set
//! - `start` and `stop` from many threads leave a PEP whose `running`
//!   matches a live worker, and `status` is not blocked by a slow `start`
//!
//! Threads start together on a barrier, and the races are repeated over
//! rounds so a regression shows reliably; each test takes a few seconds.

mod support;

use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use iya_pep::{jwk_thumbprint, Access, Decision, Mode, Pep, PepConfig, Subject};
use serde_json::{json, Map};
use support::{key_file, write_key, Stub, APP, NAME};

fn central(stub: &Stub, tag: &str, cache_ms: u64) -> PepConfig {
    let mut c = PepConfig::new(NAME, Mode::Central, &key_file(tag), &stub.base, APP);
    c.permit_cache_ms = cache_ms;
    c.heartbeat_interval_ms = 60_000;
    c
}

fn user(id: &str) -> Subject {
    Subject::user(id, Map::new())
}

#[test]
fn concurrency_a_pep_is_send_and_sync() {
    fn shareable<T: Send + Sync>() {}
    shareable::<Pep>();
}

#[test]
fn concurrency_parallel_decides_get_their_own_subjects_answer() {
    let stub = Stub::start();
    stub.script.lock().unwrap().permit_subject_prefix = Some("allow-".into());
    let pep = Arc::new(Pep::new(central(&stub, "conc-subjects", 30_000)).unwrap());
    const USERS: usize = 16;
    const ROUNDS: usize = 25;
    let barrier = Arc::new(Barrier::new(USERS));
    let workers: Vec<_> = (0..USERS)
        .map(|i| {
            let (pep, barrier) = (pep.clone(), barrier.clone());
            thread::spawn(move || {
                let id = if i % 2 == 0 { format!("allow-{i}") } else { format!("deny-{i}") };
                barrier.wait();
                for round in 0..ROUNDS {
                    // The same resource for everyone, so only the subject
                    // tells two cache keys apart.
                    let d = pep.decide(&user(&id), &Access::new("read", "order", format!("{}", round % 3)));
                    match (&d, i % 2 == 0) {
                        (Decision::Permit { .. }, true) => {}
                        (Decision::Deny { why }, false) => assert!(why.contains(&id), "{id} got another subject's Deny: {why}"),
                        _ => panic!("{id} got {d:?}"),
                    }
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    let status = pep.status();
    assert!(status.permit_cache_hits > 0, "the cache was used");
    assert_eq!(status.decisions as usize, USERS * ROUNDS);
}

#[test]
fn concurrency_the_permit_cache_holds_its_bound_under_parallel_decides() {
    let stub = Stub::start();
    let mut c = central(&stub, "conc-bound", 30_000);
    c.permit_cache_max_entries = 8;
    let pep = Arc::new(Pep::new(c).unwrap());
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|t| {
            let (pep, barrier) = (pep.clone(), barrier.clone());
            thread::spawn(move || {
                barrier.wait();
                for i in 0..30 {
                    assert!(pep.decide(&user(&format!("u{t}")), &Access::new("read", "order", format!("{i}"))).is_permit());
                    assert!(pep.status().permit_cache_entries <= 8);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(pep.status().permit_cache_entries, 8, "full, and never over");
}

/// The review's probe: a Permit answered by the service after a
/// policy-change event cleared the cache must not be cached.
#[test]
fn concurrency_a_permit_in_flight_across_a_policy_event_is_not_cached() {
    let stub = Stub::start();
    let pep = Arc::new(Pep::new(central(&stub, "conc-inflight", 30_000)).unwrap());
    let alice = user("alice");
    // Warm the token so the next decide is one evaluation call.
    assert!(pep.decide(&alice, &Access::new("write", "order", "1")).is_permit());
    let guard = stub.script.lock().unwrap(); // the service is slow to answer
    let (p, a) = (pep.clone(), alice.clone());
    let inflight = thread::spawn(move || p.decide(&a, &Access::new("read", "order", "42")).is_permit());
    assert!(stub_waits_for(&stub, "/access/v1/evaluation", 2));
    // The policy changes; the event arrives while the old answer is in flight.
    assert!(pep.on_policy_event(&json!({"pep": NAME, "changed": ["policies"]})));
    drop(guard); // the old (Permit) answer is delivered after the event
    assert!(inflight.join().unwrap(), "the in-flight answer itself is still the service's Permit");
    stub.script.lock().unwrap().evaluation_default = (200, json!({"decision": false})); // new policy: Deny
    let before = stub.count("/access/v1/evaluation");
    let after = pep.decide(&alice, &Access::new("read", "order", "42"));
    assert!(!after.is_permit(), "a Permit from before the event was served after it: {after:?}");
    assert_eq!(stub.count("/access/v1/evaluation") - before, 1, "the service was asked again");
}

/// Waits until the stub has *seen* `count` requests to `path` (seen is
/// recorded before the script is locked, so this works while a test holds it).
fn stub_waits_for(stub: &Stub, path: &str, count: usize) -> bool {
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        if stub.count(path) >= count {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn concurrency_an_event_during_central_decides_leaves_no_stale_permit() {
    for round in 0..15 {
        let stub = Stub::start();
        let pep = Arc::new(Pep::new(central(&stub, &format!("conc-storm-{round}"), 30_000)).unwrap());
        const THREADS: usize = 8;
        let barrier = Arc::new(Barrier::new(THREADS + 1));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let workers: Vec<_> = (0..THREADS)
            .map(|i| {
                let (pep, barrier, stop) = (pep.clone(), barrier.clone(), stop.clone());
                thread::spawn(move || {
                    barrier.wait();
                    let mut n = 0;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        pep.decide(&user(&format!("u{i}")), &Access::new("read", "order", format!("{}", n % 4)));
                        n += 1;
                    }
                })
            })
            .collect();
        barrier.wait();
        thread::sleep(Duration::from_millis(30));
        // The policy changes: from now on the service denies, and the event
        // says so. The script changes first, as on the service.
        stub.script.lock().unwrap().evaluation_default = (200, json!({"decision": false}));
        pep.on_policy_event(&json!({"pep": NAME}));
        thread::sleep(Duration::from_millis(30));
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for w in workers {
            w.join().unwrap();
        }
        for i in 0..THREADS {
            for r in 0..4 {
                let d = pep.decide(&user(&format!("u{i}")), &Access::new("read", "order", format!("{r}")));
                assert!(!d.is_permit(), "round {round}: a Permit from before the event survived it for u{i}/{r}");
            }
        }
    }
}

#[test]
fn concurrency_a_token_granted_for_the_old_key_is_not_kept_after_reload_key() {
    let stub = Stub::start();
    let key = key_file("conc-reload");
    let mut c = PepConfig::new(NAME, Mode::Central, &key, &stub.base, APP);
    c.heartbeat_interval_ms = 60_000;
    let pep = Arc::new(Pep::new(c).unwrap());
    let old = pep.key_thumbprint();

    // The token grant is in flight (the stub is held) when the key changes.
    let guard = stub.script.lock().unwrap();
    let p = pep.clone();
    let inflight = thread::spawn(move || p.decide(&user("alice"), &Access::new("read", "order", "1")));
    assert!(stub_waits_for(&stub, "/oauth2/token", 1));
    // A new key in the same file, with a later modification time.
    thread::sleep(Duration::from_millis(20));
    write_key(&key, 7);
    assert!(pep.reload_key().unwrap(), "the key changed");
    assert_ne!(pep.key_thumbprint(), old);
    drop(guard);
    inflight.join().unwrap();
    pep.decide(&user("alice"), &Access::new("read", "order", "2"));

    // Every evaluation carries a token granted to the key that signs its
    // proof: never one granted to the key replaced while it was asked for.
    let grants = stub.seen("/oauth2/token");
    for evaluation in stub.seen("/access/v1/evaluation") {
        let token = evaluation.header("Authorization").unwrap().trim_start_matches("DPoP ").to_string();
        let n: usize = token.rsplit('-').next().unwrap().parse().unwrap();
        let granted_to = jwk_thumbprint(&grants[n - 1].proof_header()["jwk"]).unwrap();
        let proved_by = jwk_thumbprint(&evaluation.proof_header()["jwk"]).unwrap();
        assert_eq!(granted_to, proved_by, "{token} was granted to one key and presented with another");
    }
    assert_eq!(jwk_thumbprint(&grants.last().unwrap().proof_header()["jwk"]).unwrap(), pep.key_thumbprint());
}

#[test]
fn concurrency_start_and_stop_from_many_threads_leave_a_consistent_pep() {
    let stub = Arc::new(Stub::start());
    let pep = Arc::new(Pep::new(central(&stub, "conc-lifecycle", 0)).unwrap());
    // A lost stop flag makes `stop` wait for a worker that never stops, so
    // the rounds run on a thread of their own and a hang is a failure.
    let (tx, rx) = mpsc::channel();
    let (p, st) = (pep.clone(), stub.clone());
    thread::spawn(move || {
        for round in 0..30 {
            let barrier = Arc::new(Barrier::new(4));
            let workers: Vec<_> = (0..4)
                .map(|i| {
                    let (pep, barrier) = (p.clone(), barrier.clone());
                    thread::spawn(move || {
                        barrier.wait();
                        if (i + round) % 2 == 0 {
                            pep.start().unwrap();
                        } else {
                            pep.stop();
                        }
                    })
                })
                .collect();
            for w in workers {
                w.join().unwrap();
            }
            if p.status().running {
                // A running PEP has a live worker: an event makes it pull.
                let before = st.count("/xacml/pep/authzen-catalogue");
                p.on_policy_event(&json!({"pep": NAME}));
                if !st.wait(Duration::from_secs(3), |s| s.count("/xacml/pep/authzen-catalogue") > before) {
                    let _ = tx.send(Err(format!("round {round}: status says running, but no worker answered the event")));
                    return;
                }
            }
        }
        p.stop();
        let _ = tx.send(if p.status().running { Err("running after stop".to_string()) } else { Ok(()) });
    });
    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(result) => result.unwrap(),
        Err(_) => panic!("start/stop hung: a stop waited for a worker whose stop flag a racing start had reset"),
    }
}

#[test]
fn concurrency_status_is_not_blocked_by_a_slow_start() {
    let stub = Stub::start();
    let pep = Arc::new(Pep::new(central(&stub, "conc-status", 0)).unwrap());
    let guard = stub.script.lock().unwrap(); // the registration hangs
    let p = pep.clone();
    let starting = thread::spawn(move || p.start());
    assert!(stub_waits_for(&stub, "/oauth2/token", 1));
    let (tx, rx) = mpsc::channel();
    let p = pep.clone();
    thread::spawn(move || {
        let _ = tx.send(p.status().running);
    });
    let answered = rx.recv_timeout(Duration::from_secs(2));
    drop(guard);
    starting.join().unwrap().unwrap();
    assert!(answered.is_ok(), "status() waited for start()'s network calls");
    pep.stop();
}

#[cfg(feature = "local")]
mod local {
    use super::*;
    use serde_json::Value;

    const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
    const ACTION: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";

    fn permit_read(allowed: bool) -> Value {
        let rule = if allowed {
            format!(
                r#"<Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="{STRING}">read</AttributeValue><AttributeDesignator Category="{ACTION}" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="{STRING}" MustBePresent="false"/></Match></AllOf></AnyOf></Target></Rule>"#
            )
        } else {
            String::new()
        };
        let document = format!(
            r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>{rule}</Policy>"#
        );
        json!({"name": "orders", "policyId": "orders", "kind": "Policy", "version": "1.0",
               "combiningAlgId": "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit",
               "isRoot": true, "description": "", "document": document})
    }

    #[test]
    fn concurrency_two_pulls_at_once_never_install_the_older_set() {
        let stub = Stub::start();
        {
            let mut s = stub.script.lock().unwrap();
            s.policies = vec![permit_read(true)];
            s.policy_token = "p1".into();
            // The first pull is slow: it has the policies, and its
            // catalogue answer is held back.
            s.catalogue_delay_once_ms = 800;
        }
        let mut c = PepConfig::new(NAME, Mode::Local, &key_file("conc-pulls"), &stub.base, APP);
        c.heartbeat_interval_ms = 60_000;
        let pep = Arc::new(Pep::new(c).unwrap());
        let p = pep.clone();
        let slow = thread::spawn(move || p.pull_now());
        assert!(stub_waits_for(&stub, "/xacml/pep/authzen-catalogue", 1));
        // Meanwhile the policy changes, and a second pull fetches it.
        {
            let mut s = stub.script.lock().unwrap();
            s.policies = vec![permit_read(false)];
            s.policy_token = "p2".into();
        }
        let p = pep.clone();
        let fast = thread::spawn(move || p.pull_now());
        slow.join().unwrap().unwrap();
        fast.join().unwrap().unwrap();
        assert_eq!(pep.status().sync_token, "p2", "the slower pull installed the older set over the newer one");
        assert!(!pep.decide(&user("alice"), &Access::new("read", "order", "1")).is_permit());
    }

    /// Two pulls started together on a barrier (a poll and an event's
    /// pull), answered revisions N and N-1 in either order, always end on
    /// N: the revision check and the install are one step.
    #[test]
    fn concurrency_pulls_answered_revisions_n_and_n_minus_1_end_on_n() {
        let stub = Stub::start();
        {
            let mut s = stub.script.lock().unwrap();
            let mut row = permit_read(true);
            row["revision"] = json!(1);
            s.policies = vec![row];
            s.policy_token = "r1".into();
            s.policy_revision = Some(1);
        }
        let mut c = PepConfig::new(NAME, Mode::Local, &key_file("conc-revisions"), &stub.base, APP);
        c.heartbeat_interval_ms = 60_000;
        let pep = Arc::new(Pep::new(c).unwrap());
        pep.pull_now().unwrap();
        let set = |n: u64| {
            let mut row = permit_read(n.is_multiple_of(2));
            row["revision"] = json!(n);
            let token = format!("r{n}");
            (200, json!({"syncToken": token, "revision": n, "root": "orders", "policies": [row], "withheld": [], "note": ""}), vec![("ETag".to_string(), format!("\"{token}\""))])
        };
        for round in 1..=40u64 {
            let n = 2 * round + 1;
            {
                let mut s = stub.script.lock().unwrap();
                // Whichever pull reaches the stub first is answered first:
                // the newer set first on even rounds, the older first on odd.
                if round % 2 == 0 {
                    s.policy_answers.extend([set(n), set(n - 1)]);
                } else {
                    s.policy_answers.extend([set(n - 1), set(n)]);
                }
            }
            let barrier = Arc::new(Barrier::new(2));
            let pulls: Vec<_> = (0..2)
                .map(|_| {
                    let (pep, barrier) = (pep.clone(), barrier.clone());
                    thread::spawn(move || {
                        barrier.wait();
                        pep.pull_now()
                    })
                })
                .collect();
            for p in pulls {
                p.join().unwrap().unwrap();
            }
            let status = pep.status();
            assert_eq!(status.sync_token, format!("r{n}"), "round {round}: the older set was installed last");
            // n is odd: its set denies read, n-1's permits it.
            assert!(!pep.decide(&user("alice"), &Access::new("read", "order", "1")).is_permit(), "round {round}");
        }
    }

    /// A service whose repository went back answers every pull the same
    /// lower revision. `LOWERED_AGREEMENT` pulls started together on a
    /// barrier are counted one at a time under the pull gate, so the last
    /// of them adopts the restored set, whatever order they run in; and
    /// then a newer set is installed as usual, round after round.
    #[test]
    fn concurrency_pulls_at_once_against_a_restored_service_adopt_it() {
        use iya_pep::local::LOWERED_AGREEMENT;
        let at = |n: u64, allowed: bool, stub: &Stub| {
            let mut row = permit_read(allowed);
            row["revision"] = json!(n);
            let mut s = stub.script.lock().unwrap();
            s.policies = vec![row];
            s.policy_token = format!("r{n}");
            s.policy_revision = Some(n);
        };
        let stub = Stub::start();
        at(1000, true, &stub);
        let mut c = PepConfig::new(NAME, Mode::Local, &key_file("conc-restored"), &stub.base, APP);
        c.heartbeat_interval_ms = 60_000;
        let pep = Arc::new(Pep::new(c).unwrap());
        pep.pull_now().unwrap();
        for round in 1..=20u64 {
            // Restored to a lower revision, under which read is denied.
            let restored = round;
            at(restored, false, &stub);
            let barrier = Arc::new(Barrier::new(LOWERED_AGREEMENT as usize));
            let pulls: Vec<_> = (0..LOWERED_AGREEMENT)
                .map(|_| {
                    let (pep, barrier) = (pep.clone(), barrier.clone());
                    thread::spawn(move || {
                        barrier.wait();
                        pep.pull_now()
                    })
                })
                .collect();
            for p in pulls {
                p.join().unwrap().unwrap();
            }
            let status = pep.status();
            assert_eq!((status.sync_token.clone(), status.policy_revision), (format!("r{restored}"), Some(restored)), "round {round}");
            assert!(!pep.decide(&user("alice"), &Access::new("read", "order", "1")).is_permit(), "round {round}");
            // The service moves on from there; the next change is newer.
            at(1000 + round, true, &stub);
            pep.pull_now().unwrap();
            assert_eq!(pep.status().policy_revision, Some(1000 + round), "round {round}");
        }
    }
}
