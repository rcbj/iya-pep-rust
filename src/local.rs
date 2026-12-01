// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! `local` mode (D3 (b)): the bound application's policies, pulled and
//! compiled, and the decision made in process.
//!
//! - **The pull** is `GET /xacml/pep/policies?scope=bound-application`
//!   (iya-sts#2027): the application's own policy and its reference
//!   closure, or the realm root when it has none. The realm's AuthZEN
//!   attribute catalogue is pulled beside it, because an evaluation reaches
//!   the policy only through the catalogue's rows. Each pull sends its
//!   token as `If-None-Match`, and `304` keeps what is held.
//! - **A set that doesn't compile keeps the one held**, and the error is on
//!   the PEP's status. Before the first good pull, every decision is
//!   `Unavailable`.
//! - **The PIP:** before evaluating, every access-subject designator the
//!   policy could ask for that the request doesn't carry is fetched in one
//!   `POST /xacml/pip`. A failure there is an empty bag, never an error,
//!   as in the container PEP.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::Value;

use crate::authzen::{self, Catalogue, Trusted};
use crate::credential::{Audience, Credential};
use crate::decision::{obligation_from, Decision, Obligation};
use crate::engine::{self, AttributeValue, Designator, PolicyDocument, Policies, Resolver, ACCESS_SUBJECT};
use crate::error::PepError;
use crate::http::Body;

const PIP_NS: &str = "urn:sts:xacml:pip:1.0";
const XACML_NS: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
const SUBJECT_ID: &str = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
const SUBJECT_KIND: &str = "urn:sts:xacml:subject-kind";
/// The service refuses more designators than this in one PIP query.
pub const MAX_DESIGNATORS: usize = 50;

/// What a `local` PEP holds.
pub struct Held {
    pub policies: Arc<Policies>,
    pub catalogue: Catalogue,
    pub policy_token: String,
    pub catalogue_token: String,
    pub subject_designators: Vec<Designator>,
    /// The repository revision of the set held (iya-sts#2352): the one it
    /// was installed at, or a higher one a `304` named since. `None` from a
    /// service that sends no revisions, which is then followed by its token
    /// alone, as before.
    pub revision: Option<u64>,
    /// Each held document's revision, by its name in the repository.
    pub documents: HashMap<String, u64>,
}

/// What one pull did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pulled {
    /// Both answered `304`.
    Unchanged,
    /// A new set (or catalogue) is held.
    Changed,
    /// Nothing new is held, but a `304` named a higher revision, which the
    /// set held is at from now on.
    Raised,
    /// Nothing new is held, but `LOWERED_AGREEMENT` consecutive `304`s named
    /// the same LOWER revision for the set held: the service's repository
    /// went back (a restore, a memory store restarted) with the same
    /// policies, and the set held is at that revision from now on.
    Lowered,
    /// The service is still numbering a change (`503
    /// temporarily_unavailable`): the held set is kept, and the service asks
    /// for the pull again after `Retry-After`, when it said.
    Deferred(Option<Duration>),
}

/// Why a policy set the service answered was not installed. The set held is
/// kept either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Its revision is lower than the one held: a node a moment behind
    /// answered. Expected, and not an error.
    Older { held: u64, offered: u64 },
    /// One of its documents is older than the copy held.
    OlderDocument { name: String, held: u64, offered: u64 },
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Older { held, offered } => write!(f, "a policy set at revision {offered} was not installed over revision {held}"),
            Refused::OlderDocument { name, held, offered } => {
                write!(f, "a policy set was not installed: its policy {name} is at revision {offered}, older than the {held} held")
            }
        }
    }
}

/// HOW MANY CONSECUTIVE ANSWERS MUST NAME THE SAME LOWER REVISION, under the
/// same token, before the PEP believes the service's repository went back.
///
/// Two real events lower the revision legitimately: the service's store is
/// restored from a backup (the counter goes back with the policies), or a
/// service on a memory store restarts and numbers from 1 again. Refusing
/// every lower answer forever would leave the PEP enforcing the policies of
/// before the restore, or reading "not current" on every heartbeat, until
/// the process restarts. But two pulls answered by two nodes a moment apart
/// give at most ONE stale answer: the next answer from either node is at
/// least as new as what was installed, and any such answer, or any install,
/// ends the run. A service that went back gives the same lower answer on
/// every poll. Three is the smallest count that a single stale answer, and
/// a lagging node's second, cannot reach, and it costs a restored service
/// three poll intervals. (The same constant as the iya-sts container PEP's,
/// rcbj/iya-sts#2360.)
pub const LOWERED_AGREEMENT: u32 = 3;

/// Which kind of answer a run of lower revisions is made of: a `200` whose
/// set was refused, or a `304` whose `Policy-Revision` is below the one
/// held. The two never count towards one another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LowerKind {
    Set,
    Unchanged,
}

/// The run of consecutive answers that named the same lower revision under
/// the same token. `Pep` keeps one, and reads and writes it only while it
/// holds its pull gate, so the counting and the adopting are made in the
/// same step as the revision check and the install.
#[derive(Debug, Default)]
pub struct LowerRun {
    /// The kind, the answer's top-level revision (`None` for a set that sent
    /// none and was refused on a document), its token (for a `304`, the one
    /// held, which it was asked about), and how many have agreed.
    run: Option<(LowerKind, Option<u64>, String, u32)>,
}

impl LowerRun {
    /// Counts an answer naming a lower revision, and answers how many
    /// consecutive answers have now agreed on it. A new run is logged ONCE,
    /// at warn, when it begins; not on every poll.
    fn note(&mut self, kind: LowerKind, revision: Option<u64>, token: &str, why: &str) -> u32 {
        if let Some((k, r, t, count)) = self.run.as_mut() {
            if *k == kind && *r == revision && t == token {
                *count += 1;
                return *count;
            }
        }
        self.run = Some((kind, revision, token.to_string(), 1));
        log::warn!(
            "{why}; the set held is kept. A node a moment behind answers this once, while a service whose repository went back \
             (restored from a backup, or a memory store restarted) answers it every time, so after {LOWERED_AGREEMENT} agreeing \
             answers it is adopted."
        );
        1
    }

    /// An answer that does not agree, or an install, ends the run.
    fn clear(&mut self) {
        self.run = None;
    }
}

/// What one pull brought.
pub struct Pull {
    pub pulled: Pulled,
    /// What to hold from now on, when it changed (a new set, a new
    /// catalogue, or a raised revision).
    pub fresh: Option<Held>,
    /// The policy set the service answered and the PEP refused, if any.
    pub refused: Option<Refused>,
}

fn quoted(token: &str) -> String {
    format!("\"{token}\"")
}

fn unquote(etag: &str) -> String {
    etag.trim().trim_start_matches("W/").trim_matches('"').to_string()
}

/// A revision: a non-negative integer, in a JSON number or a header.
fn revision_of(value: &Value) -> Option<u64> {
    value.as_u64()
}

fn header_revision(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

/// `Retry-After` in seconds. An HTTP date, or nothing, is no hint: the PEP
/// polls again at its next scheduled pull.
fn retry_after(text: &str) -> Option<Duration> {
    text.trim().parse::<u64>().ok().map(Duration::from_secs)
}

/// Whether a set at `revision`, with these document revisions, may replace
/// `held`. Only a STRICTLY LOWER revision is refused: the service changes
/// the token without raising the revision for a change that decides nothing
/// (a description, an orphan mark), so a set at the revision held under a
/// new token is installed and its token adopted. A service that sends no
/// revision, or a set held without one, is followed by its token alone, as
/// before revisions. The document check is made whenever the set sends
/// document revisions, even with no top-level one.
///
/// Two answers at the same revision under different tokens can't be told
/// apart by when the service issued them, so the one installed later is
/// kept; if that is the older token, the next pull sends it as
/// `If-None-Match` and the service answers the current set, which is
/// installed at the same revision.
pub fn admit(held: Option<&Held>, revision: Option<u64>, documents: &HashMap<String, u64>) -> Result<(), Refused> {
    let Some(held) = held else { return Ok(()) };
    if let (Some(current), Some(offered)) = (held.revision, revision) {
        if offered < current {
            return Err(Refused::Older { held: current, offered });
        }
    }
    for (name, offered) in documents {
        if let Some(&kept) = held.documents.get(name) {
            if *offered < kept {
                return Err(Refused::OlderDocument { name: name.clone(), held: kept, offered: *offered });
            }
        }
    }
    Ok(())
}

/// Pulls the policies and the catalogue, and compiles. `held` is what is
/// held now, whose tokens are sent and whose parts are kept on `304`.
///
/// The revision check is made here against `held`, so the caller must hold
/// what it passes until it has installed what comes back: `Pep`'s pull gate
/// is held across the whole pull and the install, so a pull finishing
/// later can never install a set older than the one an earlier pull did.
/// `run` is counted under the same gate (`LowerRun`).
///
/// **A full pull is authoritative.** The first pull, sent with no token,
/// installs whatever the service answers, at its revision. **A service
/// whose repository went back** (restored from a backup, or a memory store
/// restarted) is followed after `LOWERED_AGREEMENT` consecutive answers
/// agree on the same lower revision and token: its set is installed and
/// its revisions REPLACE those held, or for a `304` the revision held is
/// lowered to the one it names. Until then, and for any single stale
/// answer, the set held is kept.
pub fn pull(credential: &Credential, base: &str, name: &str, held: Option<&Arc<Held>>, run: &mut LowerRun) -> Result<Pull, PepError> {
    let policies_url = format!("{base}/xacml/pep/policies?scope=bound-application&pep={}", url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>());
    let catalogue_url = format!("{base}/xacml/pep/authzen-catalogue");
    let etag = |token: Option<&str>| token.filter(|t| !t.is_empty()).map(|t| vec![("If-None-Match", quoted(t))]).unwrap_or_default();
    let held_revision = held.and_then(|h| h.revision);

    let answer = credential.call(Audience::Pep, "GET", &policies_url, "application/json", &etag(held.map(|h| h.policy_token.as_str())), None)?;
    let told = header_revision(&answer.policy_revision);
    let mut refused = None;
    // A `304` naming a higher revision than the one held: the same set,
    // now known to be current at that revision. Raised at once.
    let mut raised = None;
    // A `304` naming a LOWER revision, on the `LOWERED_AGREEMENT`th
    // consecutive answer to do so: the same set, and the service went back.
    let mut lowered = None;
    // A set refused for a lower revision, installed all the same because
    // enough answers agreed on it: what it was refused for, for the log.
    let mut adopted = None;
    let policies = match (answer.status, held) {
        (304, Some(h)) => {
            match (told, held_revision) {
                (Some(told), Some(current)) if told < current => {
                    let why = format!(
                        "the service answered 304 for the policy set held at revision {current} (token {}) and named revision {told}, lower than the one held",
                        h.policy_token
                    );
                    if run.note(LowerKind::Unchanged, Some(told), &h.policy_token, &why) >= LOWERED_AGREEMENT {
                        lowered = Some(told);
                    }
                }
                (Some(told), current) => {
                    run.clear();
                    raised = Some(told).filter(|told| current.is_none_or(|current| *told > current));
                }
                (None, _) => run.clear(),
            }
            None
        }
        (200, _) => {
            let json = answer.json().ok_or_else(|| PepError::new("policy", "the policy pull is not JSON"))?;
            let token = json["syncToken"].as_str().map(str::to_string).unwrap_or_else(|| unquote(&answer.etag));
            let revision = revision_of(&json["revision"]).or(told);
            let documents = document_revisions(&json);
            match admit(held.map(|h| h.as_ref()), revision, &documents) {
                Ok(()) => {
                    run.clear();
                    Some((rows(&json)?, token, revision, documents))
                }
                Err(why) => {
                    let agreed = run.note(LowerKind::Set, revision, &token, &format!("{why} (token {token})"));
                    if agreed >= LOWERED_AGREEMENT {
                        adopted = Some(why);
                        Some((rows(&json)?, token, revision, documents))
                    } else {
                        refused = Some(why);
                        None
                    }
                }
            }
        }
        (503, _) if answer.json().is_some_and(|j| j["error"] == "temporarily_unavailable") => {
            // Not an answer about revisions: a run of lower ones is neither
            // continued nor ended by it.
            return Ok(Pull { pulled: Pulled::Deferred(retry_after(&answer.retry_after)), fresh: None, refused: None });
        }
        (status, _) => return Err(refusal("the policy pull", status, &answer.body)),
    };

    let answer = credential.call(Audience::Pep, "GET", &catalogue_url, "application/json", &etag(held.map(|h| h.catalogue_token.as_str())), None)?;
    let catalogue = match answer.status {
        304 if held.is_some() => None,
        200 => {
            let json = answer.json().ok_or_else(|| PepError::new("policy", "the catalogue pull is not JSON"))?;
            let token = json["syncToken"].as_str().map(str::to_string).unwrap_or_else(|| unquote(&answer.etag));
            let catalogue = Catalogue::from_pull(&json).map_err(|r| PepError::new("policy", format!("the catalogue was refused: {} {}", r.code, r.message)))?;
            Some((catalogue, token))
        }
        status => return Err(refusal("the catalogue pull", status, &answer.body)),
    };

    // The documents of a set kept at a lowered revision: one held above it
    // was numbered by the history the service lost.
    let kept_documents = |h: &Held| match lowered {
        Some(floor) => h.documents.iter().filter(|(_, r)| **r <= floor).map(|(n, r)| (n.clone(), *r)).collect(),
        None => h.documents.clone(),
    };

    if policies.is_none() && catalogue.is_none() {
        let fresh = match (raised.or(lowered), held) {
            (Some(revision), Some(h)) => Some(Held {
                policies: h.policies.clone(),
                catalogue: h.catalogue.clone(),
                policy_token: h.policy_token.clone(),
                catalogue_token: h.catalogue_token.clone(),
                subject_designators: h.subject_designators.clone(),
                revision: Some(revision),
                documents: kept_documents(h),
            }),
            _ => None,
        };
        let pulled = match (&fresh, lowered) {
            (None, _) => Pulled::Unchanged,
            (Some(_), Some(_)) => Pulled::Lowered,
            (Some(_), None) => Pulled::Raised,
        };
        if let (Some(_), Some(revision)) = (&fresh, lowered) {
            adopted_lowered(run, held_revision, Some(revision), held.map(|h| h.policy_token.as_str()).unwrap_or(""));
        }
        return Ok(Pull { pulled, fresh, refused });
    }
    let (compiled, policy_token, revision, documents) = match policies {
        Some((rows, token, revision, documents)) => {
            (Arc::new(Policies::compile(&rows).map_err(|e| PepError::new("policy", format!("the pulled set does not compile: {e}")))?), token, revision, documents)
        }
        // Only the catalogue changed: the compiled set is kept as it is,
        // at its revision or the one a `304` named.
        None => {
            let h = held.expect("a 304 or a refusal only with a held set");
            (h.policies.clone(), h.policy_token.clone(), raised.or(lowered).or(h.revision), kept_documents(h))
        }
    };
    let (catalogue, catalogue_token) = match catalogue {
        Some(pair) => pair,
        None => {
            let h = held.expect("a 304 only with a held set");
            (h.catalogue.clone(), h.catalogue_token.clone())
        }
    };
    if let Some(why) = &adopted {
        log::warn!("{why}, but {LOWERED_AGREEMENT} consecutive answers agreed on it, so it was installed (token {policy_token}): the service's policy repository went back (a restore from a backup, or a memory store restarted)");
        run.clear();
    } else if lowered.is_some() {
        adopted_lowered(run, held_revision, revision, &policy_token);
    }
    let subject_designators = compiled.designators(ACCESS_SUBJECT);
    Ok(Pull { pulled: Pulled::Changed, fresh: Some(Held { policies: compiled, catalogue, policy_token, catalogue_token, subject_designators, revision, documents }), refused })
}

/// A `304`'s lower revision adopted: said once, at warn, and the run ended.
fn adopted_lowered(run: &mut LowerRun, from: Option<u64>, to: Option<u64>, token: &str) {
    let (from, to) = (from.map(|r| r.to_string()).unwrap_or_default(), to.map(|r| r.to_string()).unwrap_or_default());
    log::warn!(
        "{LOWERED_AGREEMENT} consecutive 304 answers named revision {to} for the policy set held at revision {from} (token {token}): the service's policy repository went back (a restore from a backup, or a memory store restarted), and the set held is at revision {to} from now on"
    );
    run.clear();
}

/// Each row's revision, by its name in the repository (the policy id when a
/// row has no name). A row the service has not numbered yet is left out.
fn document_revisions(json: &Value) -> HashMap<String, u64> {
    json["policies"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|row| {
                    let name = row["name"].as_str().or(row["policyId"].as_str())?;
                    Some((name.to_string(), revision_of(&row["revision"])?))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn refusal(what: &str, status: u16, body: &str) -> PepError {
    let json: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let error = json["error"].as_str().unwrap_or("");
    let description = json["error_description"].as_str().unwrap_or("");
    PepError::new("refused", format!("{what} answered {status} {error} {description}").trim_end().to_string())
}

fn rows(json: &Value) -> Result<Vec<PolicyDocument>, PepError> {
    let list = json["policies"].as_array().ok_or_else(|| PepError::new("policy", "the policy pull has no policies array"))?;
    let rows: Vec<PolicyDocument> = list
        .iter()
        .map(|row| PolicyDocument {
            policy_id: row["policyId"].as_str().unwrap_or("").to_string(),
            kind: row["kind"].as_str().unwrap_or("").to_string(),
            version: row["version"].as_str().unwrap_or("").to_string(),
            is_root: row["isRoot"].as_bool().unwrap_or(false),
            document: row["document"].as_str().unwrap_or("").to_string(),
        })
        .collect();
    if rows.iter().filter(|r| r.is_root).count() != 1 {
        let note = json["rootNote"].as_str().unwrap_or("");
        return Err(PepError::new("policy", format!("the pulled set has no single root policy {note}").trim_end().to_string()));
    }
    Ok(rows)
}

/// What the PIP answered, by (category, attribute id, datatype).
#[derive(Default)]
pub struct PipAnswers {
    answers: HashMap<(String, String, String), Vec<AttributeValue>>,
}

impl Resolver for PipAnswers {
    fn resolve(&self, d: &Designator) -> Option<Vec<AttributeValue>> {
        self.answers.get(&(d.category.clone(), d.attribute_id.clone(), d.data_type.clone())).cloned()
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The PIP query: the subject, and what to resolve for it.
pub fn pip_query(subject_id: &str, application_subject: bool, designators: &[Designator]) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<PIPRequest xmlns=\"{PIP_NS}\">\n  <Request xmlns=\"{XACML_NS}\" CombinedDecision=\"false\" ReturnPolicyIdList=\"false\">\n    <Attributes Category=\"{ACCESS_SUBJECT}\">\n      <Attribute AttributeId=\"{SUBJECT_ID}\" IncludeInResult=\"true\">\n        <AttributeValue DataType=\"{}\">{}</AttributeValue>\n      </Attribute>\n",
        engine::STRING,
        escape(subject_id)
    );
    if application_subject {
        out.push_str(&format!("      <Attribute AttributeId=\"{SUBJECT_KIND}\" IncludeInResult=\"false\">\n        <AttributeValue DataType=\"{}\">application</AttributeValue>\n      </Attribute>\n", engine::STRING));
    }
    out.push_str("    </Attributes>\n  </Request>\n");
    for d in designators {
        out.push_str(&format!(
            "  <AttributeDesignator xmlns=\"{XACML_NS}\" Category=\"{}\" AttributeId=\"{}\" DataType=\"{}\" MustBePresent=\"false\"/>\n",
            escape(&d.category),
            escape(&d.attribute_id),
            escape(&d.data_type)
        ));
    }
    out.push_str("</PIPRequest>\n");
    out
}

/// Reads a `<PIPResponse>`. An answer that can't be read is no answers.
pub fn read_pip_answer(text: &str) -> PipAnswers {
    let mut out = PipAnswers::default();
    let Ok(doc) = roxmltree::Document::parse(text) else { return out };
    let root = doc.root_element();
    if root.tag_name().name() != "PIPResponse" {
        return out;
    }
    for attributes in root.descendants().filter(|n| n.is_element() && n.tag_name().name() == "Attributes") {
        let category = attributes.attribute("Category").unwrap_or("").to_string();
        for attribute in attributes.children().filter(|n| n.is_element() && n.tag_name().name() == "Attribute") {
            let id = attribute.attribute("AttributeId").unwrap_or("").to_string();
            for value in attribute.children().filter(|n| n.is_element() && n.tag_name().name() == "AttributeValue") {
                let data_type = value.attribute("DataType").unwrap_or(engine::STRING).to_string();
                let lexical: String = value.descendants().filter(|t| t.is_text()).filter_map(|t| t.text()).collect();
                out.answers
                    .entry((category.clone(), id.clone(), data_type.clone()))
                    .or_default()
                    .push(AttributeValue { data_type, value: lexical.trim().to_string() });
            }
        }
    }
    out
}

/// Asks the PIP for every subject designator the request doesn't carry.
fn resolve_subject(credential: &Credential, base: &str, held: &Held, request: &engine::Request, subject_id: &str, application_subject: bool) -> PipAnswers {
    let carried: Vec<(&str, &str)> = request
        .categories
        .iter()
        .filter(|c| c.category == ACCESS_SUBJECT)
        .flat_map(|c| c.attributes.iter().map(|a| (c.category.as_str(), a.attribute_id.as_str())))
        .collect();
    let wanted: Vec<Designator> = held
        .subject_designators
        .iter()
        .filter(|d| !carried.contains(&(d.category.as_str(), d.attribute_id.as_str())))
        .take(MAX_DESIGNATORS)
        .cloned()
        .collect();
    if wanted.is_empty() || subject_id.is_empty() {
        return PipAnswers::default();
    }
    let url = format!("{base}/xacml/pip");
    let query = pip_query(subject_id, application_subject, &wanted);
    match credential.call(Audience::Pep, "POST", &url, "application/xml", &[], Some(&Body::Xml(&query))) {
        Ok(answer) if answer.status == 200 => read_pip_answer(&answer.body),
        _ => PipAnswers::default(),
    }
}

/// What one local decision was, for the record.
pub struct Made {
    pub decision: Decision,
    pub outcome: Option<authzen::Outcome>,
}

/// Decides one evaluation body in process.
#[allow(clippy::too_many_arguments)]
pub fn decide(credential: &Credential, base: &str, held: &Held, body: &Value, trusted: &Trusted, subject_id: &str, application_subject: bool, now: SystemTime) -> Made {
    let mapped = match authzen::map_evaluation(body, &held.catalogue, trusted) {
        Ok(mapped) => mapped,
        Err(refusal) => {
            return Made { decision: Decision::Deny { why: format!("the evaluation was refused ({}): {}", refusal.code, refusal.message) }, outcome: None };
        }
    };
    let pip = resolve_subject(credential, base, held, &mapped.request, subject_id, application_subject);
    let response = held.policies.evaluate(&mapped.request, now, &pip);
    let outcome = authzen::outcome(&response, mapped.supported_obligations.as_deref(), held.catalogue.obligations_profile);
    let decision = if outcome.fault {
        Decision::Unavailable { why: outcome.why.clone() }
    } else if outcome.decision {
        Decision::Permit {
            obligations: outcome.handed.iter().filter_map(|h| obligation_from(&h.obligation)).collect(),
            advice: response.advice.iter().map(advice).collect(),
        }
    } else {
        Decision::Deny { why: outcome.why.clone() }
    };
    Made { decision, outcome: Some(outcome) }
}

fn advice(a: &engine::Obligation) -> Obligation {
    let mut properties = serde_json::Map::new();
    for assignment in &a.assignments {
        match properties.get_mut(&assignment.attribute_id) {
            Some(Value::Array(values)) => values.push(Value::String(assignment.value.clone())),
            Some(existing) => *existing = Value::Array(vec![existing.clone(), Value::String(assignment.value.clone())]),
            None => {
                properties.insert(assignment.attribute_id.clone(), Value::String(assignment.value.clone()));
            }
        }
    }
    Obligation { id: a.id.clone(), kind: a.id.clone(), properties }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pip_query_escapes_and_names_each_designator() {
        let d = Designator { category: ACCESS_SUBJECT.into(), attribute_id: "dept".into(), data_type: engine::STRING.into(), issuer: None };
        let q = pip_query("a<b", true, &[d]);
        assert!(q.contains("a&lt;b"));
        assert!(q.contains("subject-kind"));
        assert!(q.contains("AttributeId=\"dept\""));
        roxmltree::Document::parse(&q).unwrap();
    }

    #[test]
    fn a_pip_answer_is_read_by_designator_and_garbage_is_nothing() {
        let text = format!(
            "<PIPResponse xmlns=\"{PIP_NS}\"><Attributes xmlns=\"{XACML_NS}\" Category=\"{ACCESS_SUBJECT}\"><Attribute AttributeId=\"dept\" IncludeInResult=\"false\"><AttributeValue DataType=\"{}\">eng</AttributeValue><AttributeValue DataType=\"{}\">ops</AttributeValue></Attribute></Attributes></PIPResponse>",
            engine::STRING,
            engine::STRING
        );
        let a = read_pip_answer(&text);
        let d = Designator { category: ACCESS_SUBJECT.into(), attribute_id: "dept".into(), data_type: engine::STRING.into(), issuer: None };
        assert_eq!(a.resolve(&d).unwrap().len(), 2);
        assert!(read_pip_answer("<nope").resolve(&d).is_none());
    }
}
