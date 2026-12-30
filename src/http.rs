// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Back-channel HTTP to the service. Redirects are not followed and the
//! process proxy environment is ignored, as in the authentication libraries.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use crate::error::PepError;

/// The most a response body may be.
pub const MAX_BODY: usize = 8 * 1024 * 1024;

/// `User-Agent` on every request.
pub const USER_AGENT: &str = concat!("iya-pep-rust/", env!("CARGO_PKG_VERSION"));

/// One answer.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub status: u16,
    pub content_type: String,
    pub body: String,
    /// `DPoP-Nonce`, or empty.
    pub dpop_nonce: String,
    /// `WWW-Authenticate`, every value joined, or empty.
    pub www_authenticate: String,
    /// `ETag`, or empty.
    pub etag: String,
    /// `Policy-Revision` (the policy pull, iya-sts#2352), or empty.
    pub policy_revision: String,
    /// `Retry-After`, or empty.
    pub retry_after: String,
}

impl Answer {
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_str(&self.body).ok()
    }
}

/// A body.
pub enum Body<'a> {
    Json(&'a serde_json::Value),
    Form(&'a [(&'a str, String)]),
    Xml(&'a str),
}

/// An HTTP client with the configured trust anchors and timeout.
#[derive(Clone)]
pub struct Client {
    agent: ureq::Agent,
}

impl Client {
    /// `ca` is PEM trust anchors added to the backend's roots, or empty.
    /// Under `rustls-native-roots` (the default) and `native-tls` those are
    /// the operating system's; under `rustls`, webpki's; with both rustls
    /// features, both sets.
    pub fn new(ca: &str, timeout: Duration) -> Result<Self, PepError> {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .allow_non_standard_methods(true)
            .user_agent(USER_AGENT)
            .tls_config(tls(ca)?)
            .build();
        Ok(Self { agent: config.into() })
    }

    /// Sends one request. Any status is an `Answer`; only a transport
    /// failure is an error.
    pub fn send(&self, method: &str, url: &str, headers: &[(&str, String)], body: Option<Body<'_>>) -> Result<Answer, PepError> {
        let transport = |err: &dyn std::fmt::Display| PepError::new("transport", format!("{url}: {err}"));
        // The url crate's serialization (percent-encoded, IDNA host), which
        // is what ureq 2 dialled; http::Uri alone refuses a non-ASCII path.
        let parsed = url::Url::parse(url).map_err(|err| transport(&err))?;
        let mut req = ureq::http::Request::builder().method(method).uri(parsed.as_str());
        for (name, value) in headers {
            req = req.header(*name, value.as_str());
        }
        // The bodies ureq 2's send_string / send_form / call sent.
        let text = match body {
            Some(Body::Json(value)) => {
                req = req.header("Content-Type", "application/json");
                Some(value.to_string())
            }
            Some(Body::Form(pairs)) => {
                req = req.header("Content-Type", "application/x-www-form-urlencoded");
                Some(url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs.iter().map(|(k, v)| (*k, v.as_str()))).finish())
            }
            Some(Body::Xml(text)) => {
                req = req.header("Content-Type", "application/xml");
                Some(text.to_string())
            }
            None if method == "POST" => Some(String::new()),
            None => None,
        };
        let result = match text {
            Some(text) => req.body(text).map(|request| self.agent.run(request)),
            None => req.body(()).map(|request| self.agent.run(request)),
        };
        let response = result.map_err(|err| transport(&err))?.map_err(|err| transport(&err))?;
        let header = |name: &str| response.headers().get(name).and_then(|value| value.to_str().ok()).unwrap_or("").to_string();
        let mut answer = Answer {
            status: response.status().as_u16(),
            content_type: header("content-type"),
            dpop_nonce: header("dpop-nonce"),
            www_authenticate: response.headers().get_all("www-authenticate").iter().filter_map(|value| value.to_str().ok()).collect::<Vec<_>>().join(", "),
            etag: header("etag"),
            policy_revision: header("policy-revision"),
            retry_after: header("retry-after"),
            body: String::new(),
        };
        let mut buf = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|err| transport(&err))?;
        if buf.len() > MAX_BODY {
            return Err(PepError::new("transport", format!("{url} answered more than {MAX_BODY} bytes")));
        }
        answer.body = String::from_utf8_lossy(&buf).into_owned();
        Ok(answer)
    }
}

/// `url` without its query and fragment: a DPoP proof's `htu`.
pub fn htu(url: &str) -> &str {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    &url[..end]
}

#[cfg(not(any(feature = "rustls-native-roots", feature = "rustls", feature = "native-tls")))]
compile_error!("iya-pep needs a TLS backend: the `rustls-native-roots` feature (the default), `rustls` or `native-tls`");

type Certs = Vec<ureq::tls::Certificate<'static>>;

/// The operating system's trusted certificates (rustls-native-certs: the
/// store native-tls reads), loaded once per process.
#[cfg(any(feature = "rustls-native-roots", all(feature = "native-tls", not(feature = "rustls"))))]
fn platform_roots() -> Arc<Certs> {
    use std::sync::OnceLock;
    static ROOTS: OnceLock<Arc<Certs>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let found = rustls_native_certs::load_native_certs();
            for error in &found.errors {
                log::warn!("the operating system's trusted certificates could not all be read: {error}");
            }
            if found.certs.is_empty() {
                log::warn!("the operating system's trust store holds no certificate: only tlsCa is trusted");
            }
            Arc::new(found.certs.iter().map(|der| ureq::tls::Certificate::from_der(der.as_ref()).to_owned()).collect())
        })
        .clone()
}

/// Each certificate in `ca`, checked here so that text which is not a trust
/// anchor is refused before anything is dialled (ureq builds its connector
/// at the first connection). A certificate repeated in the file is taken
/// once.
fn configured_roots(ca: &str) -> Result<Certs, PepError> {
    use ureq::tls::PemItem;
    let refused = || PepError::new("config", "tlsCa is not a PEM trust anchor");
    let mut out: Certs = Vec::new();
    for item in ureq::tls::parse_pem(ca.as_bytes()) {
        let PemItem::Certificate(cert) = item.map_err(|_| refused())? else { continue };
        check_anchor(cert.der()).map_err(|_| refused())?;
        if !out.iter().any(|seen| seen.der() == cert.der()) {
            out.push(cert.to_owned());
        }
    }
    if out.is_empty() {
        return Err(PepError::new("config", "tlsCa holds no PEM certificate"));
    }
    Ok(out)
}

#[cfg(any(feature = "rustls-native-roots", feature = "rustls"))]
fn check_anchor(der: &[u8]) -> Result<(), ()> {
    let mut store = rustls::RootCertStore::empty();
    store.add(rustls::pki_types::CertificateDer::from(der.to_vec())).map_err(|_| ())
}

#[cfg(not(any(feature = "rustls-native-roots", feature = "rustls")))]
fn check_anchor(der: &[u8]) -> Result<(), ()> {
    native_tls::Certificate::from_der(der).map(|_| ()).map_err(|_| ())
}

/// webpki's roots (Mozilla's), as the certificates ureq 3 takes: only those
/// webpki-roots trusts without name constraints.
///
/// ureq 3 builds its rustls root store from certificates and offers no door
/// for a `TrustAnchor`, and a certificate in webpki-root-certs carries none
/// of the name constraints webpki-roots attaches to its anchor (TUBITAK's
/// root, for one, is trusted for `.tr` names only). Taken as it is, such a
/// root would become an unconstrained anchor. So a certificate is kept only
/// when its subject and key match an UNCONSTRAINED webpki-roots anchor: a
/// constrained root is not trusted at all, which is stricter than
/// webpki-roots and never wider. It is an allow-list because the two crates
/// are separate dependencies and a lockfile can hold different 1.0.x
/// releases of them: a root that a newer webpki-root-certs ships and the
/// older webpki-roots does not list, constrained or not, is left out.
#[cfg(feature = "rustls")]
fn webpki_roots() -> Arc<Certs> {
    use std::sync::OnceLock;
    static ROOTS: OnceLock<Arc<Certs>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let unconstrained: Vec<(&[u8], &[u8])> = webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .filter(|anchor| anchor.name_constraints.is_none())
                .map(|anchor| (anchor.subject.as_ref(), anchor.subject_public_key_info.as_ref()))
                .collect();
            let kept = webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .filter(|der| match webpki::anchor_from_trusted_cert(der) {
                    Ok(anchor) => unconstrained.contains(&(anchor.subject.as_ref(), anchor.subject_public_key_info.as_ref())),
                    // A root that cannot be read as an anchor is no anchor.
                    Err(_) => false,
                })
                .map(|der| ureq::tls::Certificate::from_der(der.as_ref()).to_owned())
                .collect();
            Arc::new(kept)
        })
        .clone()
}

/// rustls on this crate's aws-lc-rs provider (`tlsprovider.rs`): TLS 1.2 or
/// 1.3, X25519MLKEM768 offered first.
#[cfg(any(feature = "rustls-native-roots", feature = "rustls"))]
fn tls(ca: &str) -> Result<ureq::tls::TlsConfig, PepError> {
    let mut roots: Certs = Vec::new();
    #[cfg(feature = "rustls-native-roots")]
    roots.extend(platform_roots().iter().cloned());
    #[cfg(feature = "rustls")]
    roots.extend(webpki_roots().iter().cloned());
    if !ca.trim().is_empty() {
        roots.extend(configured_roots(ca)?);
    }
    Ok(ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crate::tlsprovider::provider())
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)))
        .build())
}

/// native-tls (OpenSSL on Linux), opt-in: the platform's own roots, and with
/// `tlsCa` the operating system's store read by rustls-native-certs plus
/// those certificates (ureq 3 cannot add to native-tls's built-in roots).
#[cfg(not(any(feature = "rustls-native-roots", feature = "rustls")))]
fn tls(ca: &str) -> Result<ureq::tls::TlsConfig, PepError> {
    let roots = if ca.trim().is_empty() {
        ureq::tls::RootCerts::PlatformVerifier
    } else {
        let mut roots = platform_roots().as_ref().clone();
        roots.extend(configured_roots(ca)?);
        ureq::tls::RootCerts::Specific(Arc::new(roots))
    };
    Ok(ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::NativeTls).root_certs(roots).build())
}

#[cfg(all(test, feature = "rustls"))]
mod tests {
    use super::webpki_roots;

    /// The subject and key of each webpki root this crate trusts.
    fn trusted() -> Vec<(Vec<u8>, Vec<u8>)> {
        webpki_roots()
            .iter()
            .map(|cert| {
                let der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
                let anchor = webpki::anchor_from_trusted_cert(&der).expect("an anchor");
                (anchor.subject.as_ref().to_vec(), anchor.subject_public_key_info.as_ref().to_vec())
            })
            .collect()
    }

    #[test]
    fn a_name_constrained_webpki_root_is_not_trusted_unconstrained() {
        let constrained: Vec<_> = webpki_roots::TLS_SERVER_ROOTS.iter().filter(|anchor| anchor.name_constraints.is_some()).collect();
        // A tripwire: TUBITAK's root (.tr only) is today the one constrained
        // root. If Mozilla drops it or lifts its constraint, this fails, and
        // the test needs another way to show a constrained root is left out
        // (a hand-built anchor, say).
        assert!(
            !constrained.is_empty(),
            "webpki-roots no longer holds a name-constrained root: Mozilla dropped or unconstrained TUBITAK's (.tr), so this test needs another way to check that a constrained root is not trusted unconstrained"
        );
        let trusted = trusted();
        let shipped: Vec<_> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|der| webpki::anchor_from_trusted_cert(der).ok())
            .map(|anchor| (anchor.subject.as_ref().to_vec(), anchor.subject_public_key_info.as_ref().to_vec()))
            .collect();
        for anchor in &constrained {
            let key = (anchor.subject.as_ref().to_vec(), anchor.subject_public_key_info.as_ref().to_vec());
            // It is in webpki-root-certs, with no constraint, so it was left out rather than never there.
            assert!(shipped.contains(&key), "webpki-root-certs ships the constrained root as a plain certificate");
            assert!(!trusted.contains(&key), "a constrained root is trusted without its constraints");
        }
    }

    #[test]
    fn only_roots_webpki_roots_trusts_unconstrained_are_kept() {
        let unconstrained: Vec<_> = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .filter(|anchor| anchor.name_constraints.is_none())
            .map(|anchor| (anchor.subject.as_ref().to_vec(), anchor.subject_public_key_info.as_ref().to_vec()))
            .collect();
        for key in trusted() {
            assert!(unconstrained.contains(&key), "a root webpki-roots does not trust unconstrained is kept");
        }
    }

    #[test]
    fn every_unconstrained_webpki_root_is_still_trusted() {
        let trusted = trusted();
        for anchor in webpki_roots::TLS_SERVER_ROOTS.iter().filter(|anchor| anchor.name_constraints.is_none()) {
            let key = (anchor.subject.as_ref().to_vec(), anchor.subject_public_key_info.as_ref().to_vec());
            assert!(trusted.contains(&key), "an unconstrained webpki root is missing");
        }
    }
}
