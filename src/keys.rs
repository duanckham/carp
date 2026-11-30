use crate::config::Config;
use crate::Result;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::fmt;
use std::sync::Arc;

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

#[derive(Clone)]
pub struct Identity {
    secret: SecretKey,
    pub cert_der: Vec<u8>,
    pub pkcs8_der: Vec<u8>,
    pub spki_der: Vec<u8>,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
        let secret = SecretKey::from_slice(&bytes)?;
        Self::from_secret(secret)
    }

    pub fn from_config(config: &Config) -> Result<Self> {
        let der = base64::engine::general_purpose::STANDARD.decode(config.private_key.trim())?;
        let secret = SecretKey::from_sec1_der(&der)?;
        Self::from_secret(secret)
    }

    fn from_secret(secret: SecretKey) -> Result<Self> {
        let spki_der = secret.public_key().to_public_key_der()?.as_bytes().to_vec();
        let pkcs8_der = secret.to_pkcs8_der()?.as_bytes().to_vec();
        let cert_der = make_self_signed_cert(&secret, &spki_der)?;
        Ok(Self {
            secret,
            cert_der,
            pkcs8_der,
            spki_der,
        })
    }

    pub fn secret(&self) -> &SecretKey {
        &self.secret
    }

    pub fn tls_config(
        &self,
        pinned_spki: Option<Vec<u8>>,
        server_name: &str,
    ) -> Result<Arc<rustls::ClientConfig>> {
        self.tls_config_with_alpn(pinned_spki, server_name, b"h3")
    }

    pub fn tls_config_h2(
        &self,
        pinned_spki: Option<Vec<u8>>,
        server_name: &str,
    ) -> Result<Arc<rustls::ClientConfig>> {
        self.tls_config_with_alpn(pinned_spki, server_name, b"h2")
    }

    fn tls_config_with_alpn(
        &self,
        pinned_spki: Option<Vec<u8>>,
        server_name: &str,
        alpn: &[u8],
    ) -> Result<Arc<rustls::ClientConfig>> {
        let provider = Arc::new(ring::default_provider());
        let verifier = Arc::new(PinnedVerifier {
            pinned: pinned_spki,
            provider: provider.clone(),
        });
        let cert = CertificateDer::from(self.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone()));
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert], key)?;
        config.alpn_protocols = vec![alpn.to_vec()];
        config.enable_sni = true;
        let _ = ServerName::try_from(server_name.to_string())?;
        Ok(Arc::new(config))
    }
}

pub fn insecure_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(ring::default_provider());
    let verifier = Arc::new(PinnedVerifier {
        pinned: None,
        provider: provider.clone(),
    });
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    ))
}

pub fn pinned_spki_from_config(config: &Config) -> Result<Vec<u8>> {
    let pem = config.endpoint_pub_key.trim();
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    Ok(base64::engine::general_purpose::STANDARD.decode(body)?)
}

struct PinnedVerifier {
    pinned: Option<Vec<u8>>,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedVerifier")
            .field("pinned", &self.pinned.is_some())
            .finish()
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let Some(expected) = &self.pinned else {
            return Ok(ServerCertVerified::assertion());
        };
        let spki = extract_spki(end_entity.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if spki != *expected {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError({
                    let err: Arc<dyn std::error::Error + Send + Sync> = Arc::new(PinMismatch);
                    err
                })),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinMismatch;

impl fmt::Display for PinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("remote endpoint public key does not match the pinned key")
    }
}

impl std::error::Error for PinMismatch {}

fn make_self_signed_cert(secret: &SecretKey, spki: &[u8]) -> Result<Vec<u8>> {
    let name = der_name("carp");
    let algorithm = der_tlv(0x30, &der_tlv(0x06, OID_ECDSA_SHA256));
    let not_before = chrono::Utc::now();
    let not_after = not_before + chrono::Duration::hours(24);
    let tbs = der_tlv(
        0x30,
        &[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[0x01]),
            algorithm.clone(),
            name.clone(),
            der_tlv(
                0x30,
                &[
                    der_tlv(0x17, utc_time(not_before).as_bytes()),
                    der_tlv(0x17, utc_time(not_after).as_bytes()),
                ]
                .concat(),
            ),
            name,
            spki.to_vec(),
            subject_alt_name_extension(),
        ]
        .concat(),
    );

    let signing_key = SigningKey::from(secret.clone());
    let signature: Signature = signing_key.sign(&tbs);
    let signature_der = signature.to_der();
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(signature_der.as_bytes());
    Ok(der_tlv(
        0x30,
        &[tbs, algorithm, der_tlv(0x03, &bit_string)].concat(),
    ))
}

fn subject_alt_name_extension() -> Vec<u8> {
    // GeneralNames: dNSName localhost + iPAddress 127.0.0.1
    let mut names = Vec::new();
    names.push(0x82);
    names.push(b"localhost".len() as u8);
    names.extend_from_slice(b"localhost");
    names.extend_from_slice(&[0x87, 0x04, 127, 0, 0, 1]);
    let general_names = der_tlv(0x30, &names);
    let mut extension = der_tlv(0x06, OID_SUBJECT_ALT_NAME);
    extension.extend_from_slice(&der_tlv(0x04, &general_names));
    der_tlv(0xA3, &der_tlv(0x30, &der_tlv(0x30, &extension)))
}

fn der_name(common_name: &str) -> Vec<u8> {
    let mut atv = der_tlv(0x06, OID_COMMON_NAME);
    atv.push(0x0c);
    atv.push(common_name.len() as u8);
    atv.extend_from_slice(common_name.as_bytes());
    let attribute = der_tlv(0x30, &atv);
    let rdn = der_tlv(0x31, &attribute);
    der_tlv(0x30, &rdn)
}

fn utc_time(time: chrono::DateTime<chrono::Utc>) -> String {
    time.format("%y%m%d%H%M%SZ").to_string()
}

fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let payload = &bytes[first..];
        let mut out = vec![0x80 | payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 8);
    out.push(tag);
    out.extend_from_slice(&der_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn read_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let first_len = *buf.get(1)?;
    let (len, header) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 8 || buf.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for byte in &buf[2..2 + count] {
            len = (len << 8) | *byte as usize;
        }
        (len, 2 + count)
    };
    if buf.len() < header + len {
        return None;
    }
    Some((tag, &buf[header..header + len], &buf[header + len..]))
}

pub fn extract_spki(cert: &[u8]) -> Option<Vec<u8>> {
    let (_, cert_body, _) = read_tlv(cert)?;
    let (tag, tbs, _) = read_tlv(cert_body)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    let mut tlv = read_tlv(rest)?;
    if tlv.0 == 0xA0 {
        rest = tlv.2;
        tlv = read_tlv(rest)?;
    }
    if tlv.0 != 0x02 {
        return None;
    }
    rest = tlv.2;
    for _ in 0..4 {
        let (tag, _, tail) = read_tlv(rest)?;
        if tag != 0x30 {
            return None;
        }
        rest = tail;
    }
    let (tag, content, _) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    Some(der_tlv(0x30, content))
}

pub fn public_key_from_pem(pem: &str) -> Result<PublicKey> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body)?;
    Ok(PublicKey::from_public_key_der(&der)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_carries_the_enrolled_key() {
        let identity = Identity::generate().unwrap();
        std::fs::write("/tmp/carp-cert.der", &identity.cert_der).unwrap();
        assert_eq!(extract_spki(&identity.cert_der).unwrap(), identity.spki_der);
        assert_eq!(
            identity
                .secret
                .public_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes(),
            identity.spki_der.as_slice()
        );
    }

    #[test]
    fn der_lengths() {
        assert_eq!(der_length(0), vec![0]);
        assert_eq!(der_length(127), vec![127]);
        assert_eq!(der_length(128), vec![0x81, 0x80]);
        assert_eq!(der_length(300), vec![0x82, 0x01, 0x2c]);
    }
}
