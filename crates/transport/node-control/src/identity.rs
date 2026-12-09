//! Node identity on disk (docs/control-protocol.md §4): the private key
//! never leaves the node (generated here, `0600`), only its CSR is sent.
//! Files live under `<state_dir>/control/` and survive upgrades like the
//! WAL: `node.key`, `node.crt`, `ca.pem`, `identity.json`, and the
//! last-known-good config `config-lkg.json`.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ControlError;

/// A persisted node identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub node_id: String,
    pub key_pem: String,
    pub cert_pem: String,
    pub ca_pem: String,
    /// Certificate validity, unix seconds.
    pub not_before: u64,
    pub not_after: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct IdentityFile {
    node_id: String,
    not_before: u64,
    not_after: u64,
}

/// The last config revision that passed its grace window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastKnownGood {
    pub revision: u64,
    pub config: serde_json::Value,
}

/// `<state_dir>/control`.
#[derive(Debug, Clone)]
pub struct IdentityStore {
    dir: PathBuf,
}

/// A fresh P-256 key and a CSR for it (subject ignored by the server).
pub fn generate_key_and_csr() -> Result<(String, String), ControlError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| ControlError::Identity(format!("generate key: {e}")))?;
    let csr = csr_for(&key)?;
    Ok((key.serialize_pem(), csr))
}

/// A CSR for an existing key (certificate rotation keeps the key).
pub fn csr_for_key(key_pem: &str) -> Result<String, ControlError> {
    let key = rcgen::KeyPair::from_pem(key_pem)
        .map_err(|e| ControlError::Identity(format!("parse key: {e}")))?;
    csr_for(&key)
}

fn csr_for(key: &rcgen::KeyPair) -> Result<String, ControlError> {
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "molesignal-node-agent");
    let csr = params
        .serialize_request(key)
        .map_err(|e| ControlError::Identity(format!("build CSR: {e}")))?;
    csr.pem()
        .map_err(|e| ControlError::Identity(format!("encode CSR: {e}")))
}

/// Validity of the first certificate in `pem`, unix seconds.
pub fn certificate_validity(pem: &str) -> Result<(u64, u64), ControlError> {
    let mut reader = pem.as_bytes();
    let der = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| ControlError::Identity("no certificate in PEM".into()))?
        .map_err(|e| ControlError::Identity(format!("read certificate PEM: {e}")))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|e| ControlError::Identity(format!("parse certificate: {e}")))?;
    let validity = cert.validity();
    let secs = |t: i64| u64::try_from(t).unwrap_or(0);
    Ok((
        secs(validity.not_before.timestamp()),
        secs(validity.not_after.timestamp()),
    ))
}

impl IdentityStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("control"),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The persisted identity; `None` when not enrolled (or after revoke).
    pub fn load(&self) -> Result<Option<Identity>, ControlError> {
        let meta = match std::fs::read_to_string(self.path("identity.json")) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ControlError::io("read identity.json", e)),
        };
        let meta: IdentityFile = serde_json::from_str(&meta)
            .map_err(|e| ControlError::Identity(format!("identity.json: {e}")))?;
        let read = |name: &str| {
            std::fs::read_to_string(self.path(name)).map_err(|e| ControlError::io(name, e))
        };
        Ok(Some(Identity {
            node_id: meta.node_id,
            key_pem: read("node.key")?,
            cert_pem: read("node.crt")?,
            ca_pem: read("ca.pem")?,
            not_before: meta.not_before,
            not_after: meta.not_after,
        }))
    }

    /// Persist atomically (each file via a temp file + rename; the key is
    /// `0600`; `identity.json` last, so a crash never leaves a half identity
    /// that `load` accepts).
    pub fn save(&self, identity: &Identity) -> Result<(), ControlError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| ControlError::io("create control dir", e))?;
        self.write("node.key", identity.key_pem.as_bytes(), true)?;
        self.write("node.crt", identity.cert_pem.as_bytes(), false)?;
        self.write("ca.pem", identity.ca_pem.as_bytes(), false)?;
        let meta = serde_json::to_vec_pretty(&IdentityFile {
            node_id: identity.node_id.clone(),
            not_before: identity.not_before,
            not_after: identity.not_after,
        })
        .map_err(|e| ControlError::Identity(e.to_string()))?;
        self.write("identity.json", &meta, false)
    }

    /// Revoke: delete the identity and the key (the LKG config stays, the
    /// agent keeps collecting with it until re-enrolled).
    pub fn wipe(&self) -> Result<(), ControlError> {
        for name in ["identity.json", "node.key", "node.crt", "ca.pem"] {
            match std::fs::remove_file(self.path(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(ControlError::io(name, e)),
            }
        }
        Ok(())
    }

    pub fn load_last_known_good(&self) -> Result<Option<LastKnownGood>, ControlError> {
        match std::fs::read_to_string(self.path("config-lkg.json")) {
            Ok(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| ControlError::Identity(format!("config-lkg.json: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ControlError::io("read config-lkg.json", e)),
        }
    }

    pub fn save_last_known_good(&self, lkg: &LastKnownGood) -> Result<(), ControlError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| ControlError::io("create control dir", e))?;
        let body =
            serde_json::to_vec_pretty(lkg).map_err(|e| ControlError::Identity(e.to_string()))?;
        self.write("config-lkg.json", &body, false)
    }

    fn write(&self, name: &str, body: &[u8], secret: bool) -> Result<(), ControlError> {
        let tmp = self.path(&format!(".{name}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if secret { 0o600 } else { 0o644 });
        }
        #[cfg(not(unix))]
        let _ = secret;
        let mut file = options.open(&tmp).map_err(|e| ControlError::io(name, e))?;
        file.write_all(body)
            .and_then(|()| file.sync_all())
            .map_err(|e| ControlError::io(name, e))?;
        std::fs::rename(&tmp, self.path(name)).map_err(|e| ControlError::io(name, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed() -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["node".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (key.serialize_pem(), cert.pem())
    }

    #[test]
    fn identity_roundtrips_and_the_key_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::new(dir.path());
        assert_eq!(store.load().unwrap(), None);
        let (key_pem, cert_pem) = self_signed();
        let (not_before, not_after) = certificate_validity(&cert_pem).unwrap();
        assert!(not_after > not_before);
        let identity = Identity {
            node_id: "node-1".into(),
            key_pem,
            cert_pem: cert_pem.clone(),
            ca_pem: cert_pem,
            not_before,
            not_after,
        };
        store.save(&identity).unwrap();
        assert_eq!(store.load().unwrap(), Some(identity));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.dir().join("node.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        store.wipe().unwrap();
        assert_eq!(store.load().unwrap(), None);
    }

    #[test]
    fn csr_comes_with_a_fresh_key_and_rotation_reuses_it() {
        let (key_pem, csr) = generate_key_and_csr().unwrap();
        assert!(key_pem.contains("PRIVATE KEY"));
        assert!(csr.contains("CERTIFICATE REQUEST"));
        assert!(
            csr_for_key(&key_pem)
                .unwrap()
                .contains("CERTIFICATE REQUEST")
        );
    }

    #[test]
    fn last_known_good_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::new(dir.path());
        assert_eq!(store.load_last_known_good().unwrap(), None);
        let lkg = LastKnownGood {
            revision: 7,
            config: serde_json::json!({"collectors": {"deny": ["dropwatch"]}}),
        };
        store.save_last_known_good(&lkg).unwrap();
        assert_eq!(store.load_last_known_good().unwrap(), Some(lkg));
    }
}
