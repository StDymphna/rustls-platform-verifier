//! The verifier used on Android, in both apps and native executables.
//!
//! Each [`Verifier`] picks its backend once, when it is created. In an Android app it uses the
//! Android platform verifier. In a native executable with no Android runtime, such as a Termux
//! package, it uses the same WebPKI verifier with system roots as other Unix platforms.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{pki_types, DigitallySignedStruct, Error as TlsError, SignatureScheme};

use super::{android, others};

/// A TLS certificate verifier that uses the Android platform verifier in Android apps, and
/// the system's root certificates with WebPKI in native executables.
#[derive(Debug)]
pub struct Verifier {
    backend: Backend,
}

#[derive(Debug)]
enum Backend {
    Android(android::Verifier),
    Unix(others::Verifier),
}

impl Verifier {
    /// Creates a new verifier.
    ///
    /// In an Android app, the verifier uses the Android certificate facilities, and verification
    /// fails with an error until one of the `android::init_*` functions has been called.
    ///
    /// In a native executable without the Android runtime, the verifier loads
    /// root certificates from the system (as on Linux), and this returns an error
    /// if none can be found.
    #[cfg_attr(docsrs, doc(cfg(all())))]
    pub fn new(crypto_provider: Arc<CryptoProvider>) -> Result<Self, TlsError> {
        let backend = if crate::android::is_initialized() || crate::android::is_app_process() {
            Backend::Android(android::Verifier::new(crypto_provider)?)
        } else {
            log::debug!("no Android runtime in this process; using system root certificates");
            Backend::Unix(others::Verifier::new(crypto_provider)?)
        };

        Ok(Self { backend })
    }

    /// Creates a test-only TLS certificate verifier which trusts our fake root CA cert.
    #[cfg(any(test, feature = "ffi-testing"))]
    pub(crate) fn new_with_fake_root(
        root: pki_types::CertificateDer<'static>,
        crypto_provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            backend: Backend::Android(android::Verifier::new_with_fake_root(root, crypto_provider)),
        }
    }

    fn inner(&self) -> &dyn ServerCertVerifier {
        match &self.backend {
            Backend::Android(verifier) => verifier,
            Backend::Unix(verifier) => verifier,
        }
    }
}

#[cfg_attr(docsrs, doc(cfg(all())))]
impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &pki_types::CertificateDer<'_>,
        intermediates: &[pki_types::CertificateDer<'_>],
        server_name: &pki_types::ServerName,
        ocsp_response: &[u8],
        now: pki_types::UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.inner()
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner().supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Unit tests run as a native executable, outside of any app (such as within Termux).
    #[test]
    fn native_executable_uses_unix_backend() {
        assert!(!crate::android::is_app_process());

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        match Verifier::new(provider) {
            Ok(verifier) => assert!(matches!(verifier.backend, Backend::Unix(_))),
            // Outside Termux, and without `SSL_CERT_FILE` or `SSL_CERT_DIR`, the system may have
            // no CA bundle to load. That must be an error from the Unix backend.
            Err(TlsError::General(msg)) => {
                assert_eq!(msg, "No CA certificates were loaded from the system")
            }
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
}
