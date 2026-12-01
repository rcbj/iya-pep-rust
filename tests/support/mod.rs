// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! A stub PDP: the service's token endpoint, control plane, PIP, AuthZEN
//! evaluation and decision-record door, on a real socket, recording every
//! request it is sent. Each behaviour the tests need is a switch.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};

pub const REALM: &str = "r1";
pub const NAME: &str = "pep-orders";
/// The DN the stub's registration answer names as the PEP's entry.
pub const IDENTITY: &str = "cn=pep-orders,ou=users,dc=example,dc=com";
pub const APP: &str = "orders";

/// One request the stub was sent.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    pub fn form(&self, key: &str) -> Option<String> {
        url::form_urlencoded::parse(self.body.as_bytes()).find(|(k, _)| k == key).map(|(_, v)| v.into_owned())
    }

    /// The claims of the DPoP proof.
    pub fn proof(&self) -> Value {
        claims(self.header("DPoP").unwrap_or(""))
    }

    pub fn proof_header(&self) -> Value {
        part(self.header("DPoP").unwrap_or(""), 0)
    }
}

fn part(jws: &str, index: usize) -> Value {
    jws.split('.').nth(index).and_then(|p| URL_SAFE_NO_PAD.decode(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// The claims of a compact JWS.
pub fn claims(jws: &str) -> Value {
    part(jws, 1)
}

/// A scripted answer: the status, the body and extra headers.
pub type Scripted = (u16, Value, Vec<(String, String)>);

/// What the stub answers; tests change it while the PEP runs.
pub struct Script {
    /// The token endpoint asks for a nonce on the first grant.
    pub token_nonce_first: bool,
    /// The token endpoint refuses every grant.
    pub token_refused: bool,
    /// Answers for `POST /access/v1/evaluation`, taken in order; when empty,
    /// `evaluation_default`.
    pub evaluations: VecDeque<Scripted>,
    pub evaluation_default: (u16, Value),
    /// The heartbeat's status and `current`.
    pub heartbeat_status: u16,
    pub heartbeat_current: bool,
    /// The policy set and its token.
    pub policies: Vec<Value>,
    pub policy_token: String,
    /// The repository revision (iya-sts#2352): the body's `revision` and the
    /// `Policy-Revision` header, on the 200 and the 304. `None` is a service
    /// from before revisions, which sends neither.
    pub policy_revision: Option<u64>,
    /// Answers for `GET /xacml/pep/policies`, taken in order whatever the
    /// request sent; when empty, the set above.
    pub policy_answers: VecDeque<Scripted>,
    pub catalogue_rows: Vec<Value>,
    pub catalogue_token: String,
    pub obligations_profile: bool,
    /// The PIP's answer body.
    pub pip_answer: String,
    pub register_status: u16,
    /// The next catalogue answer is held back this long, with the script
    /// unlocked, so another request can be served meanwhile (a slow pull).
    pub catalogue_delay_once_ms: u64,
    /// When set (and no scripted answer is queued), the evaluation permits
    /// exactly the subjects whose id starts with this, and says whose
    /// request it answered in `context.subject`.
    pub permit_subject_prefix: Option<String>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            token_nonce_first: false,
            token_refused: false,
            evaluations: VecDeque::new(),
            evaluation_default: (200, json!({"decision": true})),
            heartbeat_status: 200,
            heartbeat_current: true,
            policies: Vec::new(),
            policy_token: "p1".into(),
            policy_revision: None,
            policy_answers: VecDeque::new(),
            catalogue_rows: Vec::new(),
            catalogue_token: "c1".into(),
            obligations_profile: false,
            pip_answer: String::new(),
            register_status: 201,
            catalogue_delay_once_ms: 0,
            permit_subject_prefix: None,
        }
    }
}

pub struct Stub {
    pub base: String,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub script: Arc<Mutex<Script>>,
    server: Arc<tiny_http::Server>,
}

/// How many requests the stub serves at once. More than one, so the
/// concurrency tests can have a request held while another is answered.
const STUB_THREADS: usize = 8;

impl Drop for Stub {
    fn drop(&mut self) {
        for _ in 0..STUB_THREADS {
            self.server.unblock();
        }
    }
}

impl Stub {
    pub fn start() -> Stub {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").expect("the stub binds"));
        let port = server.server_addr().to_ip().expect("an IP address").port();
        let base = format!("http://127.0.0.1:{port}/realm/{REALM}");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(Script::default()));
        let counters = Arc::new(Mutex::new((0u32, false)));
        for _ in 0..STUB_THREADS {
            let (s, sc, srv, b, counters) = (seen.clone(), script.clone(), server.clone(), base.clone(), counters.clone());
            thread::spawn(move || {
                while let Ok(mut request) = srv.recv() {
                    let mut body = String::new();
                    let _ = request.as_reader().read_to_string(&mut body);
                    let url = request.url().to_string();
                    let (path, query) = match url.split_once('?') {
                        Some((p, q)) => (p.to_string(), q.to_string()),
                        None => (url.clone(), String::new()),
                    };
                    let one = Seen {
                        method: request.method().to_string(),
                        path: path.clone(),
                        query,
                        headers: request.headers().iter().map(|h| (h.field.to_string(), h.value.to_string())).collect(),
                        body,
                    };
                    s.lock().unwrap().push(one.clone());
                    let (status, out, headers, delay) = {
                        let mut script = sc.lock().unwrap();
                        let mut c = counters.lock().unwrap();
                        let (tokens, nonce_asked) = &mut *c;
                        let (status, out, headers) = answer(&b, &one, &mut script, tokens, nonce_asked);
                        let delay = if one.path.ends_with("/xacml/pep/authzen-catalogue") { std::mem::take(&mut script.catalogue_delay_once_ms) } else { 0 };
                        (status, out, headers, delay)
                    };
                    if delay > 0 {
                        thread::sleep(Duration::from_millis(delay));
                    }
                    let mut response = tiny_http::Response::from_string(out).with_status_code(status);
                    for (name, value) in headers {
                        response.add_header(tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap());
                    }
                    let _ = request.respond(response);
                }
            });
        }
        Stub { base, seen, script, server }
    }

    pub fn seen(&self, path_ends: &str) -> Vec<Seen> {
        self.seen.lock().unwrap().iter().filter(|s| s.path.ends_with(path_ends)).cloned().collect()
    }

    pub fn count(&self, path_ends: &str) -> usize {
        self.seen(path_ends).len()
    }

    /// Waits up to `limit` for `f` to hold.
    pub fn wait(&self, limit: Duration, mut f: impl FnMut(&Stub) -> bool) -> bool {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            if f(self) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        f(self)
    }
}

fn json_answer(status: u16, value: Value) -> (u16, String, Vec<(String, String)>) {
    (status, value.to_string(), vec![("Content-Type".into(), "application/json".into())])
}

fn answer(base: &str, r: &Seen, script: &mut Script, tokens: &mut u32, nonce_asked: &mut bool) -> (u16, String, Vec<(String, String)>) {
    let prefix = format!("/realm/{REALM}");
    let path = r.path.strip_prefix(&prefix).unwrap_or(&r.path);
    let authorized = r.header("Authorization").is_some_and(|a| a.starts_with("DPoP ")) && r.header("DPoP").is_some();
    match (r.method.as_str(), path) {
        ("POST", "/oauth2/token") => {
            if script.token_refused {
                return json_answer(400, json!({"error": "invalid_grant", "error_description": "no key is registered for the PEP"}));
            }
            if script.token_nonce_first && !*nonce_asked {
                *nonce_asked = true;
                let (s, b, mut h) = json_answer(400, json!({"error": "use_dpop_nonce"}));
                h.push(("DPoP-Nonce".into(), "n-token".into()));
                return (s, b, h);
            }
            *tokens += 1;
            let scope = r.form("scope").unwrap_or_default();
            json_answer(200, json!({"access_token": format!("tok-{scope}-{tokens}"), "token_type": "DPoP", "expires_in": 300}))
        }
        _ if !authorized => {
            let (s, b, mut h) = json_answer(401, json!({"error": "invalid_token"}));
            h.push(("WWW-Authenticate".into(), "DPoP error=\"invalid_token\"".into()));
            (s, b, h)
        }
        ("POST", "/xacml/pep/register") => json_answer(script.register_status, json!({"registered": true, "name": NAME, "created": true, "identity": IDENTITY})),
        ("POST", "/xacml/pep/heartbeat") => {
            json_answer(script.heartbeat_status, json!({"acknowledged": true, "name": NAME, "syncToken": script.policy_token, "current": script.heartbeat_current, "action": ""}))
        }
        ("GET", "/xacml/pep/policies") => {
            if let Some((status, value, extra)) = script.policy_answers.pop_front() {
                let (s, b, mut h) = json_answer(status, value);
                h.extend(extra);
                return (s, b, h);
            }
            let etag = format!("\"{}\"", script.policy_token);
            let mut h = vec![("ETag".into(), etag.clone())];
            if let Some(revision) = script.policy_revision {
                h.push(("Policy-Revision".into(), revision.to_string()));
            }
            if r.header("If-None-Match") == Some(etag.as_str()) {
                return (304, String::new(), h);
            }
            let mut body = json!({"syncToken": script.policy_token, "root": "root", "policies": script.policies, "withheld": [], "note": ""});
            if let Some(revision) = script.policy_revision {
                body["revision"] = json!(revision);
            }
            let (s, b, mut base_headers) = json_answer(200, body);
            base_headers.extend(h);
            (s, b, base_headers)
        }
        ("GET", "/xacml/pep/authzen-catalogue") => {
            let etag = format!("\"{}\"", script.catalogue_token);
            if r.header("If-None-Match") == Some(etag.as_str()) {
                return (304, String::new(), vec![("ETag".into(), etag)]);
            }
            let body = json!({
                "syncToken": script.catalogue_token, "realm": REALM, "apiObject": null, "rows": script.catalogue_rows, "leftOut": 0,
                "settings": {"enabled": true, "resolveSubjectTypes": ["user"], "batchEnabled": true, "maxEvaluations": 100, "maxBodyBytes": 65536,
                             "returnReasons": false, "obligationsProfile": script.obligations_profile, "tokenExchange": false,
                             "tokenExchangeDetailTypes": [], "tokenExchangeTokenTypes": []},
                "note": ""
            });
            let (s, b, mut h) = json_answer(200, body);
            h.push(("ETag".into(), etag));
            (s, b, h)
        }
        ("POST", "/xacml/pip") => (200, script.pip_answer.clone(), vec![("Content-Type".into(), "application/xml".into())]),
        ("POST", "/access/v1/evaluation") if script.evaluations.is_empty() && script.permit_subject_prefix.is_some() => {
            let id = r.json()["subject"]["id"].as_str().unwrap_or("").to_string();
            let allowed = id.starts_with(script.permit_subject_prefix.as_deref().unwrap_or(""));
            json_answer(200, json!({"decision": allowed, "context": {"reason_admin": format!("answered for {id}")}}))
        }
        ("POST", "/access/v1/evaluation") => {
            let (status, value, extra) = script.evaluations.pop_front().unwrap_or_else(|| (script.evaluation_default.0, script.evaluation_default.1.clone(), Vec::new()));
            let (s, b, mut h) = json_answer(status, value);
            h.extend(extra);
            (s, b, h)
        }
        ("POST", "/admin-api/pep-audit") => {
            let last = r.json()["events"].as_array().and_then(|e| e.last()).and_then(|e| e["seq"].as_u64()).unwrap_or(0);
            json_answer(200, json!({"acknowledged": last, "recorded": 1, "duplicates": 0, "ignored": 0, "recording": true}))
        }
        _ => {
            let _ = base;
            json_answer(404, json!({"error": "not_found"}))
        }
    }
}

/// A P-256 key written to a temporary file; returns its path.
pub fn key_file(tag: &str) -> String {
    let path = std::env::temp_dir().join(format!("iya-pep-test-{tag}-{}.pem", std::process::id()));
    write_key(&path.to_string_lossy(), 9);
    path.to_string_lossy().into_owned()
}

/// Writes the P-256 key whose scalar is `seed` repeated to `path`.
pub fn write_key(path: &str, seed: u8) {
    use p256::pkcs8::EncodePrivateKey;
    let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let pem = key.to_pkcs8_pem(Default::default()).unwrap().to_string();
    std::fs::write(path, pem).unwrap();
}
