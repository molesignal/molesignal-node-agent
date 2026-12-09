//! `ConfigUpdate.signature`: ECDSA P-256 / SHA-256 (ASN.1 DER) by the CA key
//! of the identity's `ca_bundle_pem`, over the 8-byte big-endian revision
//! followed by the config bytes. An unsigned or wrongly signed config is
//! rejected before validation.

/// Ok when any certificate of `ca_bundle_pem` verifies the signature.
pub fn verify_config(
    ca_bundle_pem: &str,
    revision: u64,
    config: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if signature.is_empty() {
        return Err("config update is not signed".into());
    }
    let mut message = Vec::with_capacity(8 + config.len());
    message.extend_from_slice(&revision.to_be_bytes());
    message.extend_from_slice(config);
    let mut reader = ca_bundle_pem.as_bytes();
    let mut checked = 0;
    for der in rustls_pemfile::certs(&mut reader) {
        let der = der.map_err(|e| format!("read CA bundle: {e}"))?;
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(&der) else {
            continue;
        };
        checked += 1;
        let key = &cert.public_key().subject_public_key.data;
        let public =
            ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, key);
        if public.verify(&message, signature).is_ok() {
            return Ok(());
        }
    }
    if checked == 0 {
        return Err("no CA certificate to verify the config signature".into());
    }
    Err("config signature does not verify against the CA".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca() -> (rcgen::KeyPair, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        (key, cert.pem())
    }

    /// The control plane's signature: ECDSA P-256 / SHA-256 DER.
    pub(crate) fn sign(key: &rcgen::KeyPair, revision: u64, config: &[u8]) -> Vec<u8> {
        let pkcs8 = key.serialize_der();
        let rng = ring::rand::SystemRandom::new();
        let signer = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8,
            &rng,
        )
        .unwrap();
        let mut message = revision.to_be_bytes().to_vec();
        message.extend_from_slice(config);
        signer.sign(&rng, &message).unwrap().as_ref().to_vec()
    }

    #[test]
    fn a_ca_signed_config_verifies_and_tampering_does_not() {
        let (key, pem) = ca();
        let config = br#"{"collectors":{"deny":["dropwatch"]}}"#;
        let signature = sign(&key, 7, config);
        assert_eq!(verify_config(&pem, 7, config, &signature), Ok(()));
        assert!(
            verify_config(&pem, 8, config, &signature).is_err(),
            "other revision"
        );
        assert!(
            verify_config(&pem, 7, b"{}", &signature).is_err(),
            "other config"
        );
        assert!(verify_config(&pem, 7, config, &[]).is_err(), "unsigned");
        let (_, other_ca) = ca();
        assert!(
            verify_config(&other_ca, 7, config, &signature).is_err(),
            "other CA"
        );
    }
}
