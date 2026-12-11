//! Cryptographic primitives for `airail-gate`:
//! - Real asymmetric **Ed25519** operator & approver signing (`ed25519-dalek`)
//! - `Secret<T>` blind credential handle (redacted `Debug`, zero `Display`/`Serialize`, zeroized on `Drop`)
//! - `SignedApproval` cryptographically bound to `(item_id, capability, payload_sha256, nonce)`

use std::fmt;
use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const PUBKEY_PREFIX: &str = "ed25519:";
pub const SIG_PREFIX: &str = "ed25519sig:";

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd-length hex string".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = from_hex_nibble(bytes[i])?;
        let lo = from_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte `0x{b:02x}`")),
    }
}

/// Cryptographically secure random hex string (uses OS CSPRNG via `getrandom`).
pub fn random_hex_token(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|e| format!("CSPRNG failed: {e}"))?;
    Ok(hex_encode(&buf))
}

/// Constant-time byte comparison to prevent timing side-channels on secrets/tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ═══════════════════════════════════════════════════════════════════════════════
// `Secret<T>` — Zero-Leak Blind Credential Handle
// ═══════════════════════════════════════════════════════════════════════════════

/// Holds a raw credential (API key, OAuth bearer token, publish key) strictly inside the
/// trusted outer host boundary.
///
/// Guarantees:
/// - Implements NO `Display`, NO `Serialize`, NO `Deref`.
/// - `Debug` prints `Secret([REDACTED])`.
/// - Memory is explicitly zeroized on `Drop`.
pub struct Secret<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Secret<T> {
    pub fn new(value: T) -> Self {
        Self { inner: value }
    }

    /// Explicit, auditable escape hatch strictly for the wire-injection boundary.
    pub fn expose_for_wire_injection(&self) -> &T {
        &self.inner
    }
}

impl Secret<String> {
    pub fn verify_eq_str(&self, candidate: &str) -> bool {
        constant_time_eq(self.inner.as_bytes(), candidate.as_bytes())
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Ed25519 Operator / Approver Keys & Signatures
// ═══════════════════════════════════════════════════════════════════════════════

/// Public Ed25519 verifying key (safe to commit into `trust.toml` / `trust.lock` / CI).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorPubkey {
    raw: [u8; 32],
}

impl OperatorPubkey {
    pub fn from_bytes(raw: [u8; 32]) -> Result<Self, String> {
        VerifyingKey::from_bytes(&raw).map_err(|e| format!("invalid Ed25519 pubkey: {e}"))?;
        Ok(Self { raw })
    }

    pub fn parse(encoded: &str) -> Result<Self, String> {
        let hex = encoded
            .trim()
            .strip_prefix(PUBKEY_PREFIX)
            .ok_or_else(|| format!("pubkey `{encoded}` must start with `{PUBKEY_PREFIX}`"))?;
        let bytes = hex_decode(hex)?;
        let raw: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "Ed25519 pubkey must be exactly 32 bytes (64 hex chars)".to_string())?;
        Self::from_bytes(raw)
    }

    pub fn to_encoded(&self) -> String {
        format!("{PUBKEY_PREFIX}{}", hex_encode(&self.raw))
    }

    pub fn verify(&self, domain_sep: &str, message: &[u8], signature_encoded: &str) -> Result<(), String> {
        let hex = signature_encoded
            .trim()
            .strip_prefix(SIG_PREFIX)
            .ok_or_else(|| format!("signature must start with `{SIG_PREFIX}`"))?;
        let sig_bytes = hex_decode(hex)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "Ed25519 signature must be exactly 64 bytes (128 hex chars)".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);
        let vk = VerifyingKey::from_bytes(&self.raw)
            .map_err(|e| format!("corrupt verifying key: {e}"))?;
        let mut full = Vec::with_capacity(domain_sep.len() + 1 + message.len());
        full.extend_from_slice(domain_sep.as_bytes());
        full.push(0);
        full.extend_from_slice(message);
        vk.verify(&full, &sig)
            .map_err(|_| "INVALID Ed25519 SIGNATURE (forged or tampered)".to_string())
    }
}

/// Private Ed25519 signing key — MUST live outside any repo or AI-accessible sandbox
/// (e.g., `~/.config/airail/operator.key` with `0600` permissions or macOS Keychain).
pub struct OperatorKeypair {
    signer_id: String,
    seed: [u8; 32],
}

impl fmt::Debug for OperatorKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OperatorKeypair(signer={}, pubkey={})", self.signer_id, self.pubkey().to_encoded())
    }
}

impl Drop for OperatorKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl OperatorKeypair {
    /// Generates a fresh Ed25519 operator keypair from OS CSPRNG.
    pub fn generate(signer_id: impl Into<String>) -> Result<Self, String> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| format!("CSPRNG failed: {e}"))?;
        Ok(Self {
            signer_id: signer_id.into(),
            seed,
        })
    }

    pub fn from_seed(signer_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            signer_id: signer_id.into(),
            seed,
        }
    }

    pub fn signer_id(&self) -> &str {
        &self.signer_id
    }

    pub fn pubkey(&self) -> OperatorPubkey {
        let sk = SigningKey::from_bytes(&self.seed);
        let vk = sk.verifying_key();
        OperatorPubkey { raw: vk.to_bytes() }
    }

    pub fn sign(&self, domain_sep: &str, message: &[u8]) -> String {
        let sk = SigningKey::from_bytes(&self.seed);
        let mut full = Vec::with_capacity(domain_sep.len() + 1 + message.len());
        full.extend_from_slice(domain_sep.as_bytes());
        full.push(0);
        full.extend_from_slice(message);
        let sig = sk.sign(&full);
        format!("{SIG_PREFIX}{}", hex_encode(&sig.to_bytes()))
    }

    /// Saves the private seed to a `0600` file (creates parent dirs with `0700` on Unix).
    pub fn save_to_file(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create key dir `{}`: {e}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let body = format!(
            "# airail Ed25519 operator private key — KEEP OUTSIDE ALL REPOS & SANDBOXES\n\
             signer={}\n\
             pubkey={}\n\
             seed={}\n",
            self.signer_id,
            self.pubkey().to_encoded(),
            hex_encode(&self.seed),
        );
        fs::write(path, body)
            .map_err(|e| format!("failed to write key file `{}`: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to chmod 0600 `{}`: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Loads an operator private key from disk.
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read operator key `{}`: {e}", path.display()))?;
        let mut signer = None;
        let mut seed_hex = None;
        for line in raw.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                match k.trim() {
                    "signer" => signer = Some(v.trim().to_string()),
                    "seed" => seed_hex = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
        let signer_id = signer.ok_or("missing `signer=` in key file")?;
        let seed_hex = seed_hex.ok_or("missing `seed=` in key file")?;
        let bytes = hex_decode(&seed_hex)?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "operator key `seed` must be 32 bytes (64 hex chars)".to_string())?;
        Ok(Self { signer_id, seed })
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Payload-Bound Cryptographic Human Approval (`SignedApproval`)
// ═══════════════════════════════════════════════════════════════════════════════

pub const APPROVAL_DOMAIN_SEP: &str = "airail-approval-ed25519-v1";
pub const LOCKFILE_DOMAIN_SEP: &str = "airail-lockfile-ed25519-v1";

/// Cryptographic human approval bound to an exact canonical payload SHA-256 + nonce.
/// Prevents bait-and-switch attacks where an AI swaps the payload after human approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedApproval {
    pub approver: String,
    pub pubkey: String,
    pub item_id: String,
    pub capability: String,
    pub payload_sha256: String,
    pub nonce: String,
    pub signature: String,
}

impl SignedApproval {
    fn canonical_signing_bytes(
        approver: &str,
        item_id: &str,
        capability: &str,
        payload_sha256: &str,
        nonce: &str,
    ) -> Vec<u8> {
        format!("{approver}|{item_id}|{capability}|{payload_sha256}|{nonce}").into_bytes()
    }

    pub fn sign(
        keypair: &OperatorKeypair,
        approver_override: Option<&str>,
        item_id: impl Into<String>,
        capability: impl Into<String>,
        payload_sha256: impl Into<String>,
        nonce: impl Into<String>,
    ) -> Self {
        let approver = approver_override.unwrap_or(keypair.signer_id()).to_string();
        let item_id = item_id.into();
        let capability = capability.into();
        let payload_sha256 = payload_sha256.into();
        let nonce = nonce.into();
        let msg = Self::canonical_signing_bytes(&approver, &item_id, &capability, &payload_sha256, &nonce);
        let signature = keypair.sign(APPROVAL_DOMAIN_SEP, &msg);
        Self {
            approver,
            pubkey: keypair.pubkey().to_encoded(),
            item_id,
            capability,
            payload_sha256,
            nonce,
            signature,
        }
    }

    /// Verifies that:
    /// 1. The approval matches the exact `capability` and `payload_sha256` being executed,
    /// 2. The signing `pubkey` is in `trusted_pubkeys` (never trusting arbitrary self-generated keys!),
    /// 3. The Ed25519 signature over `(approver, item_id, capability, payload_sha256, nonce)` is valid.
    pub fn verify(
        &self,
        expected_capability: &str,
        expected_payload_sha256: &str,
        trusted_pubkeys: &[OperatorPubkey],
    ) -> Result<(), String> {
        if self.capability != expected_capability {
            return Err(format!(
                "approval capability mismatch (`{}` != `{expected_capability}`)",
                self.capability
            ));
        }
        if !constant_time_eq(self.payload_sha256.as_bytes(), expected_payload_sha256.as_bytes()) {
            return Err(format!(
                "PAYLOAD BAIT-AND-SWITCH BLOCKED: approval signed for `{}`, attempted `{expected_payload_sha256}`",
                self.payload_sha256
            ));
        }
        if self.nonce.trim().is_empty() {
            return Err("approval missing non-empty replay nonce".into());
        }
        let pk = OperatorPubkey::parse(&self.pubkey)?;
        if !trusted_pubkeys.iter().any(|trusted| trusted == &pk) {
            return Err(format!(
                "approval pubkey `{}` is NOT in trusted operator_pubkeys",
                self.pubkey
            ));
        }
        let msg = Self::canonical_signing_bytes(
            &self.approver,
            &self.item_id,
            &self.capability,
            &self.payload_sha256,
            &self.nonce,
        );
        pk.verify(APPROVAL_DOMAIN_SEP, &msg, &self.signature)
    }
}
