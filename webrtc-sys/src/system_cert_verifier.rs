// Copyright 2026 LiveKit, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! TURN/TLS chain verification against the system trust store.
//!
//! libwebrtc trusts only the roots compiled into it, and on Linux has no
//! platform verifier to fall back to. This one is consulted after the built-in
//! roots have failed, so it can only widen what is accepted. It validates the
//! chain; libwebrtc checks the host name.

use std::sync::OnceLock;

use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};

#[cxx::bridge(namespace = "livekit_ffi")]
mod ffi {
    struct DerCertificate {
        data: Vec<u8>,
    }

    extern "Rust" {
        fn verify_server_chain(chain: &[DerCertificate]) -> bool;
    }
}

/// Loaded once per process. `SSL_CERT_FILE` and `SSL_CERT_DIR` are honoured.
fn system_anchors() -> &'static [TrustAnchor<'static>] {
    static ANCHORS: OnceLock<Vec<TrustAnchor<'static>>> = OnceLock::new();
    ANCHORS.get_or_init(|| {
        let loaded = rustls_native_certs::load_native_certs();
        for error in &loaded.errors {
            log::warn!("failed to load a system root certificate: {error}");
        }
        loaded
            .certs
            .iter()
            .filter_map(|cert| webpki::anchor_from_trusted_cert(cert).ok())
            .map(|anchor| anchor.to_owned())
            .collect()
    })
}

/// Verifies a server chain, leaf first.
fn verify(
    chain: &[CertificateDer<'_>],
    anchors: &[TrustAnchor<'_>],
    now: UnixTime,
) -> Result<(), webpki::Error> {
    let (leaf, intermediates) = chain.split_first().ok_or(webpki::Error::UnknownIssuer)?;
    webpki::EndEntityCert::try_from(leaf)?.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        intermediates,
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )?;
    Ok(())
}

fn verify_server_chain(chain: &[ffi::DerCertificate]) -> bool {
    let chain: Vec<_> = chain.iter().map(|c| CertificateDer::from(c.data.as_slice())).collect();
    match verify(&chain, system_anchors(), UnixTime::now()) {
        Ok(()) => true,
        Err(error) => {
            log::warn!("TURN/TLS certificate rejected by the system trust store: {error}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair,
    };

    use super::*;

    fn ca_params() -> CertificateParams {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    /// Returns `[leaf, intermediate]` and the root.
    fn pki(
        usage: ExtendedKeyUsagePurpose,
    ) -> (Vec<CertificateDer<'static>>, CertificateDer<'static>) {
        let root = CertifiedIssuer::self_signed(ca_params(), KeyPair::generate().unwrap()).unwrap();
        let intermediate =
            CertifiedIssuer::signed_by(ca_params(), KeyPair::generate().unwrap(), &root).unwrap();
        let mut params = CertificateParams::new(vec!["turn.example.com".to_owned()]).unwrap();
        params.extended_key_usages = vec![usage];
        let key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &intermediate).unwrap();
        (vec![leaf.der().clone(), intermediate.der().clone()], root.der().clone())
    }

    fn check(
        chain: &[CertificateDer<'_>],
        root: &CertificateDer<'_>,
        now: UnixTime,
    ) -> Result<(), webpki::Error> {
        verify(chain, &[webpki::anchor_from_trusted_cert(root).unwrap()], now)
    }

    #[test]
    fn accepts_a_chain_to_a_trusted_root() {
        let (chain, root) = pki(ExtendedKeyUsagePurpose::ServerAuth);
        check(&chain, &root, UnixTime::now()).unwrap();
    }

    #[test]
    fn rejects_an_untrusted_root() {
        let (chain, _) = pki(ExtendedKeyUsagePurpose::ServerAuth);
        let (_, other_root) = pki(ExtendedKeyUsagePurpose::ServerAuth);
        assert!(check(&chain, &other_root, UnixTime::now()).is_err());
    }

    #[test]
    fn rejects_a_missing_intermediate() {
        let (chain, root) = pki(ExtendedKeyUsagePurpose::ServerAuth);
        assert!(check(&chain[..1], &root, UnixTime::now()).is_err());
    }

    #[test]
    fn rejects_an_expired_certificate() {
        let (chain, root) = pki(ExtendedKeyUsagePurpose::ServerAuth);
        // rcgen certificates are valid until the year 4096.
        let after = UnixTime::since_unix_epoch(Duration::from_secs(100_000_000_000));
        assert!(matches!(check(&chain, &root, after), Err(webpki::Error::CertExpired { .. })));
    }

    #[test]
    fn rejects_a_client_certificate() {
        let (chain, root) = pki(ExtendedKeyUsagePurpose::ClientAuth);
        assert!(check(&chain, &root, UnixTime::now()).is_err());
    }

    #[test]
    fn rejects_an_empty_chain() {
        let (_, root) = pki(ExtendedKeyUsagePurpose::ServerAuth);
        assert!(check(&[], &root, UnixTime::now()).is_err());
    }
}
