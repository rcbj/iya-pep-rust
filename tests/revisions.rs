// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Policy revisions in `local` mode (iya-sts#2352), against the stub PDP:
//! an older set is never installed (an equal one under a new token is), a
//! document never goes backwards, a `304` raises the revision held and never
//! lowers it, the heartbeat reports it, a `503 temporarily_unavailable` keeps
//! the set held, and a service that sends no revisions is followed by its
//! token as before. A service whose repository went back (restored from a
//! backup, or a memory store restarted) is followed after
//! `LOWERED_AGREEMENT` agreeing answers, and a single stale answer is still
//! refused. (Two pulls racing on revisions N and N-1, and on a restored
//! service, are in `tests/concurrency.rs`.)

#![cfg(feature = "local")]

mod support;

use std::sync::{Mutex, Once};
use std::time::Duration;

use iya_pep::local::LOWERED_AGREEMENT;
use iya_pep::{Access, EventStream, Mode, Pep, PepConfig, Subject};
use serde_json::{json, Map, Value};
use support::{key_file, Stub, APP, NAME};

const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const ACTION: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";

/// The bound application's one policy, at `revision`: `read` is permitted
/// when `read_allowed`, and nothing else.
fn orders(read_allowed: bool, revision: Option<u64>) -> Value {
    let rule = if read_allowed {
        format!(
            r#"<Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="{STRING}">read</AttributeValue><AttributeDesignator Category="{ACTION}" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="{STRING}" MustBePresent="false"/></Match></AllOf></AnyOf></Target></Rule>"#
        )
    } else {
        String::new()
    };
    let document = format!(
        r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>{rule}</Policy>"#
    );
    let mut row = json!({"name": "orders", "policyId": "orders", "kind": "Policy", "version": "1.0",
                         "combiningAlgId": "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit",
                         "isRoot": true, "description": "", "document": document});
    if let Some(revision) = revision {
        row["revision"] = json!(revision);
    }
    row
}

/// A scripted `200` for the policy pull: the set, its token and revision.
fn set(token: &str, revision: u64, row: Value) -> (u16, Value, Vec<(String, String)>) {
    (
        200,
        json!({"syncToken": token, "revision": revision, "root": "orders", "policies": [row], "withheld": [], "note": ""}),
        vec![("ETag".into(), format!("\"{token}\"")), ("Policy-Revision".into(), revision.to_string())],
    )
}

/// A stub at revision 5, holding `read` permitted under token `p5`.
fn stub_at_5() -> Stub {
    let stub = Stub::start();
    {
        let mut s = stub.script.lock().unwrap();
        s.policies = vec![orders(true, Some(5))];
        s.policy_token = "p5".into();
        s.policy_revision = Some(5);
    }
    stub
}

fn config(stub: &Stub, tag: &str) -> PepConfig {
    let mut c = PepConfig::new(NAME, Mode::Local, &key_file(tag), &stub.base, APP);
    c.heartbeat_interval_ms = 60_000;
    c
}

fn read_permitted(pep: &Pep) -> bool {
    pep.decide(&Subject::user("alice", Map::new()), &Access::new("read", "order", "1")).is_permit()
}

#[test]
fn an_older_revision_after_a_newer_one_is_refused_and_the_held_set_kept() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-older")).unwrap();
    pep.pull_now().unwrap();
    assert_eq!(pep.status().sync_token, "p5");

    // A node a moment behind answers revision 4: discarded, not an error.
    stub.script.lock().unwrap().policy_answers.push_back(set("p4", 4, orders(false, Some(4))));
    pep.pull_now().unwrap();
    assert_eq!(pep.status().sync_token, "p5", "the older set was installed");
    assert!(read_permitted(&pep), "the older set decides");
    assert_eq!(pep.status().last_error, "", "an older set is expected, not a problem");
}

#[test]
fn an_older_revision_leaves_the_revision_held_and_is_counted() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-older-count")).unwrap();
    pep.pull_now().unwrap();
    assert_eq!(pep.status().policy_revision, Some(5));
    stub.script.lock().unwrap().policy_answers.push_back(set("p4", 4, orders(false, Some(4))));
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.policy_revision, s.pulls_refused, s.pulls_changed), (Some(5), 1, 1));
}

#[test]
fn the_same_revision_under_another_token_is_installed() {
    // A change that decides nothing (a description, an orphan mark) moves
    // the token and not the revision: the PEP adopts the new token, or it
    // would never be current again.
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-same")).unwrap();
    pep.pull_now().unwrap();
    stub.script.lock().unwrap().policy_answers.push_back(set("p5-described", 5, orders(false, Some(5))));
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.sync_token.as_str(), s.policy_revision, s.pulls_refused), ("p5-described", Some(5), 0));
    assert!(!read_permitted(&pep), "the set installed at the same revision decides");
    assert_eq!(s.last_error, "");
}

#[test]
fn a_document_never_goes_backwards() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-doc")).unwrap();
    pep.pull_now().unwrap();
    // A newer repository revision, but the policy held at 5 is sent at 3.
    stub.script.lock().unwrap().policy_answers.push_back(set("p7", 7, orders(false, Some(3))));
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.sync_token.as_str(), s.policy_revision), ("p5", Some(5)));
    assert!(read_permitted(&pep));
    assert!(s.last_error.contains("policy orders is at revision 3"), "{}", s.last_error);
}

#[test]
fn a_304_raises_the_revision_held_and_one_lower_does_not_lower_it() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-304")).unwrap();
    pep.pull_now().unwrap();
    // A change outside the application's policies: the scope's token is
    // unchanged (304), and the repository's revision rose.
    stub.script.lock().unwrap().policy_revision = Some(8);
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.sync_token.as_str(), s.policy_revision), ("p5", Some(8)));
    assert_eq!(s.pulls_changed, 1, "a raised revision is not a new set");
    // A node behind answers 304 at 6, once: the revision held stays 8.
    stub.script.lock().unwrap().policy_revision = Some(6);
    pep.pull_now().unwrap();
    assert_eq!(pep.status().policy_revision, Some(8));
    // And a set at 7 is now older than the one held.
    stub.script.lock().unwrap().policy_answers.push_back(set("p7", 7, orders(false, Some(7))));
    pep.pull_now().unwrap();
    assert_eq!(pep.status().sync_token, "p5");
    assert!(read_permitted(&pep));
}

#[test]
fn the_heartbeat_reports_the_revision_held() {
    let stub = stub_at_5();
    let mut c = config(&stub, "rev-beat");
    c.heartbeat_interval_ms = 1000;
    let pep = Pep::new(c).unwrap();
    pep.start().unwrap();
    assert!(stub.wait(Duration::from_secs(5), |s| s.count("/xacml/pep/heartbeat") >= 1));
    let beat = stub.seen("/xacml/pep/heartbeat")[0].json();
    assert_eq!((beat["syncToken"].clone(), beat["policyRevision"].clone()), (json!("p5"), json!(5)));
    stub.script.lock().unwrap().policy_revision = Some(9);
    pep.pull_now().unwrap();
    assert!(stub.wait(Duration::from_secs(5), |s| s.seen("/xacml/pep/heartbeat").last().unwrap().json()["policyRevision"] == 9));
    pep.stop();
}

#[test]
fn a_service_without_revisions_is_followed_by_its_token_as_before() {
    let stub = Stub::start();
    {
        let mut s = stub.script.lock().unwrap();
        s.policies = vec![orders(true, None)];
        s.policy_token = "p1".into();
    }
    let mut c = config(&stub, "rev-none");
    c.heartbeat_interval_ms = 1000;
    let pep = Pep::new(c).unwrap();
    pep.start().unwrap();
    assert!(read_permitted(&pep));
    assert_eq!(pep.status().policy_revision, None);
    assert!(stub.wait(Duration::from_secs(5), |s| s.count("/xacml/pep/heartbeat") >= 1));
    let beat = stub.seen("/xacml/pep/heartbeat")[0].json();
    assert_eq!(beat["syncToken"], "p1");
    assert!(beat["policyRevision"].is_null(), "no revision is held: {beat}");
    {
        let mut s = stub.script.lock().unwrap();
        s.policies = vec![orders(false, None)];
        s.policy_token = "p2".into();
    }
    pep.pull_now().unwrap();
    assert_eq!(pep.status().sync_token, "p2");
    assert!(!read_permitted(&pep));
    pep.stop();
}

#[test]
fn a_set_without_a_revision_after_one_with_is_installed_by_its_token() {
    // A cluster being upgraded: a node from before revisions answers. The
    // PEP follows its token, as it always has, and holds no revision, so a
    // node with revisions is followed again from there.
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-mixed")).unwrap();
    pep.pull_now().unwrap();
    stub.script.lock().unwrap().policy_answers.push_back((
        200,
        json!({"syncToken": "old-node", "root": "orders", "policies": [orders(false, None)], "withheld": [], "note": ""}),
        vec![("ETag".into(), "\"old-node\"".into())],
    ));
    pep.pull_now().unwrap();
    assert_eq!((pep.status().sync_token.as_str(), pep.status().policy_revision), ("old-node", None));
    stub.script.lock().unwrap().policy_answers.push_back(set("p5", 5, orders(true, Some(5))));
    pep.pull_now().unwrap();
    assert_eq!((pep.status().sync_token.as_str(), pep.status().policy_revision), ("p5", Some(5)));
}

fn temporarily_unavailable(after: &str) -> (u16, Value, Vec<(String, String)>) {
    (
        503,
        json!({"error": "temporarily_unavailable", "error_description": "the policy revision is being assigned"}),
        vec![("Retry-After".into(), after.into())],
    )
}

#[test]
fn a_503_with_retry_after_keeps_the_held_set_and_is_not_an_error() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-503")).unwrap();
    pep.pull_now().unwrap();
    stub.script.lock().unwrap().policy_answers.push_back(temporarily_unavailable("1"));
    pep.pull_now().unwrap();
    assert_eq!(pep.status().sync_token, "p5");
    assert!(read_permitted(&pep));
    assert_eq!(pep.status().last_error, "");
}

#[test]
fn a_503_is_counted_as_deferred_not_failed() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-503-count")).unwrap();
    pep.pull_now().unwrap();
    stub.script.lock().unwrap().policy_answers.push_back(temporarily_unavailable("1"));
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.pulls, s.pulls_deferred, s.pull_failures, s.policy_revision), (1, 1, 0, Some(5)));
}

#[test]
fn after_a_503_the_worker_pulls_again_at_retry_after() {
    let stub = stub_at_5();
    let mut c = config(&stub, "rev-503-retry");
    c.signals = true;
    let pep = Pep::new(c).unwrap();
    // The fallback poll is five minutes away: only Retry-After can bring
    // the next pull this soon.
    pep.set_event_stream(EventStream::Requested);
    pep.start().unwrap();
    {
        let mut s = stub.script.lock().unwrap();
        s.policy_answers.push_back(temporarily_unavailable("1"));
        s.policies = vec![orders(false, Some(6))];
        s.policy_token = "p6".into();
        s.policy_revision = Some(6);
    }
    let before = stub.count("/xacml/pep/policies");
    assert!(pep.on_policy_event(&json!({"pep": NAME})));
    assert!(stub.wait(Duration::from_secs(6), |_| pep.status().sync_token == "p6"), "the pull was not made again after Retry-After");
    assert_eq!(stub.count("/xacml/pep/policies"), before + 2, "the event's pull (503) and the retry");
    assert!(!read_permitted(&pep));
    pep.stop();
}

// ---------------------------------------------------------------------------
// A SERVICE WHOSE REPOSITORY WENT BACK: restored from a backup, or a memory
// store restarted. Its lower revision is adopted after `LOWERED_AGREEMENT`
// agreeing answers; a single stale answer is still refused; the run is
// logged once when it begins and once when it is adopted.
// ---------------------------------------------------------------------------

/// Every warning logged in this test binary. The crate logs through the
/// `log` facade; this is the host's logger, installed once. Tests run in
/// parallel, so each one reads only the lines naming its own tokens.
struct Warnings;

static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

impl log::Log for Warnings {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            WARNINGS.lock().unwrap().push(record.args().to_string());
        }
    }
    fn flush(&self) {}
}

fn warnings_naming(token: &str) -> usize {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        log::set_logger(&Warnings).unwrap();
        log::set_max_level(log::LevelFilter::Warn);
    });
    WARNINGS.lock().unwrap().iter().filter(|w| w.contains(token)).count()
}

/// The stub's repository went back to `revision`: the set it holds now, its
/// token and revision, answered on every pull from here on.
fn restore(stub: &Stub, token: &str, revision: u64, read_allowed: bool) {
    let mut s = stub.script.lock().unwrap();
    s.policies = vec![orders(read_allowed, Some(revision))];
    s.policy_token = token.into();
    s.policy_revision = Some(revision);
}

#[test]
fn a_restored_service_is_refused_then_adopted_after_k_agreeing_answers() {
    warnings_naming("");
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-restored")).unwrap();
    pep.pull_now().unwrap();
    // Restored from a backup taken at revision 2, under which read is
    // denied.
    restore(&stub, "restored-p2", 2, false);
    for answer in 1..LOWERED_AGREEMENT {
        pep.pull_now().unwrap();
        let s = pep.status();
        assert_eq!((s.sync_token.as_str(), s.policy_revision), ("p5", Some(5)), "adopted after {answer} answer(s)");
        assert!(read_permitted(&pep));
        assert_eq!(warnings_naming("restored-p2"), 1, "the refusal is logged once, when the run begins");
    }
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.sync_token.as_str(), s.policy_revision), ("restored-p2", Some(2)), "the restored set was not adopted");
    assert!(!read_permitted(&pep), "the restored set does not decide");
    assert_eq!(s.pulls_refused, u64::from(LOWERED_AGREEMENT - 1));
    assert_eq!(s.last_error, "");
    assert_eq!(warnings_naming("restored-p2"), 2, "the adoption is logged once");
    // From here the service is followed as usual: a 304 at 2 is current, and
    // the next change, at 3, is installed at once.
    pep.pull_now().unwrap();
    assert_eq!(pep.status().policy_revision, Some(2));
    restore(&stub, "restored-p3", 3, true);
    pep.pull_now().unwrap();
    assert_eq!((pep.status().sync_token, pep.status().policy_revision), ("restored-p3".to_string(), Some(3)));
    assert!(read_permitted(&pep));
    assert_eq!(warnings_naming("restored-p2"), 2);
}

#[test]
fn lower_answers_that_disagree_on_the_token_are_not_adopted() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-disagree")).unwrap();
    pep.pull_now().unwrap();
    // Revision 2 under two tokens, alternately: no two consecutive answers
    // agree, so none is adopted however many arrive.
    let row = || orders(false, Some(2));
    stub.script.lock().unwrap().policy_answers.extend([set("dis-a", 2, row()), set("dis-b", 2, row()), set("dis-a", 2, row()), set("dis-b", 2, row())]);
    for _ in 0..4 {
        pep.pull_now().unwrap();
    }
    assert_eq!((pep.status().sync_token.as_str(), pep.status().policy_revision), ("p5", Some(5)));
    // Then the same answer, agreeing: adopted on the K-th.
    for _ in 0..LOWERED_AGREEMENT {
        stub.script.lock().unwrap().policy_answers.push_back(set("dis-a", 2, row()));
    }
    for _ in 1..LOWERED_AGREEMENT {
        pep.pull_now().unwrap();
        assert_eq!(pep.status().sync_token, "p5");
    }
    pep.pull_now().unwrap();
    assert_eq!((pep.status().sync_token.as_str(), pep.status().policy_revision), ("dis-a", Some(2)));
}

#[test]
fn a_stale_answer_between_current_ones_is_still_refused() {
    // The race guard: a node a moment behind answers revision 4 now and
    // then, between answers at the revision held. However many stale
    // answers there are, no K of them are consecutive, so none is adopted.
    warnings_naming("");
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-stale")).unwrap();
    pep.pull_now().unwrap();
    for _ in 0..4 {
        {
            let mut s = stub.script.lock().unwrap();
            for _ in 1..LOWERED_AGREEMENT {
                s.policy_answers.push_back(set("stale-p4", 4, orders(false, Some(4))));
            }
        }
        for _ in 1..LOWERED_AGREEMENT {
            pep.pull_now().unwrap();
        }
        // The current node: a 304 at 5, which ends the run.
        pep.pull_now().unwrap();
    }
    let s = pep.status();
    assert_eq!((s.sync_token.as_str(), s.policy_revision), ("p5", Some(5)));
    assert!(read_permitted(&pep));
    assert_eq!(s.pulls_refused, 4 * u64::from(LOWERED_AGREEMENT - 1));
    // A run of stale answers is logged when it begins, so once per run.
    assert_eq!(warnings_naming("stale-p4"), 4);
}

#[test]
fn a_304_with_a_lower_revision_lowers_the_revision_held_only_after_k() {
    // A memory store restarted with the same policies: the token is the
    // same, so every pull is a 304, naming revision 2.
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-304-lower")).unwrap();
    pep.pull_now().unwrap();
    stub.script.lock().unwrap().policy_revision = Some(2);
    for answer in 1..LOWERED_AGREEMENT {
        pep.pull_now().unwrap();
        assert_eq!(pep.status().policy_revision, Some(5), "lowered after {answer} answer(s)");
    }
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.sync_token.as_str(), s.policy_revision, s.pulls_changed), ("p5", Some(2), 1));
    assert!(read_permitted(&pep), "the set held is kept");
    // The document held at 5 was numbered by the history the service lost,
    // so the next change, which numbers it 3, is installed at once.
    restore(&stub, "p3", 3, false);
    pep.pull_now().unwrap();
    assert_eq!((pep.status().sync_token.as_str(), pep.status().policy_revision), ("p3", Some(3)));
    assert!(!read_permitted(&pep));
}

#[test]
fn the_document_check_runs_without_a_top_level_revision() {
    let stub = stub_at_5();
    let pep = Pep::new(config(&stub, "rev-doc-only")).unwrap();
    pep.pull_now().unwrap();
    // No top-level revision and no `Policy-Revision`, but the policy held at
    // 5 is sent at 3.
    stub.script.lock().unwrap().policy_answers.push_back((
        200,
        json!({"syncToken": "doc-only", "root": "orders", "policies": [orders(false, Some(3))], "withheld": [], "note": ""}),
        vec![("ETag".into(), "\"doc-only\"".into())],
    ));
    pep.pull_now().unwrap();
    let s = pep.status();
    assert_eq!((s.sync_token.as_str(), s.policy_revision), ("p5", Some(5)));
    assert!(read_permitted(&pep));
    assert!(s.last_error.contains("policy orders is at revision 3"), "{}", s.last_error);
}

#[test]
fn a_first_pull_is_full_and_installs_a_lower_revision_at_once() {
    // The only full pull the crate makes is its first (it sends no token):
    // a PEP started against a restored service holds its set at once.
    let stub = stub_at_5();
    restore(&stub, "fresh-p2", 2, false);
    let pep = Pep::new(config(&stub, "rev-full")).unwrap();
    pep.pull_now().unwrap();
    assert_eq!((pep.status().sync_token.as_str(), pep.status().policy_revision), ("fresh-p2", Some(2)));
    assert!(!read_permitted(&pep));
}
