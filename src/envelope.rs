//! Short-lived, host-bound, monotonic anti-rollback envelope for remote closure updates.
use crate::external_signing;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ENVELOPE_DOMAIN: &str = "NIX_UPDATE_ENVELOPE_V2";
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
pub const MAX_ENVELOPE_TTL_SECS: u64 = 7200;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedClosureEnvelope {
    pub schema_version: u32,
    pub host_id: String,
    pub system_path: PathBuf,
    pub epoch: u64,
    pub min_floor: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackFloorState {
    pub schema_version: u32,
    pub host_id: String,
    pub last_committed_epoch: u64,
    pub min_epoch: u64,
    pub last_system: PathBuf,
}

impl RollbackFloorState {
    pub fn initial(host_id: &str) -> Self {
        Self {
            schema_version: 1,
            host_id: host_id.to_owned(),
            last_committed_epoch: 0,
            min_epoch: 0,
            last_system: PathBuf::new(),
        }
    }
}

impl SignedClosureEnvelope {
    pub fn canonical_payload(&self) -> String {
        format!(
            "{ENVELOPE_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.host_id,
            self.system_path.display(),
            self.epoch,
            self.min_floor,
            self.issued_at_unix,
            self.expires_at_unix,
        )
    }
}

pub fn now_unix() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock before UNIX epoch: {e}"))
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn parse_named_key(spec: &str) -> Result<(&str, Vec<u8>), String> {
    let trimmed = spec.trim();
    let (name, encoded) = trimmed
        .split_once(':')
        .ok_or_else(|| "key must have <name>:<base64> format".to_owned())?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid signing key name".into());
    }
    let decoded = external_signing::decode(encoded)?;
    Ok((name, decoded))
}

pub fn sign_envelope(
    key_spec: &str,
    host_id: &str,
    system_path: &Path,
    epoch: u64,
    min_floor: u64,
    issued_at_unix: u64,
    ttl_secs: u64,
) -> Result<SignedClosureEnvelope, String> {
    if host_id.is_empty() || host_id.contains('\n') {
        return Err("invalid host_id for envelope".into());
    }
    if !system_path.starts_with("/nix/store/") {
        return Err("envelope system path must be under /nix/store/".into());
    }
    if ttl_secs == 0 || ttl_secs > MAX_ENVELOPE_TTL_SECS {
        return Err(format!(
            "envelope TTL must be in 1..={MAX_ENVELOPE_TTL_SECS}s"
        ));
    }
    let expires_at_unix = issued_at_unix
        .checked_add(ttl_secs)
        .ok_or("envelope expiry overflow")?;
    let (name, raw) = parse_named_key(key_spec)?;
    let seed: [u8; 32] = match raw.len() {
        32 => raw
            .try_into()
            .map_err(|_| "invalid Ed25519 secret key length")?,
        64 => raw[..32]
            .try_into()
            .map_err(|_| "invalid Ed25519 keypair length")?,
        _ => return Err("signing key must decode to 32 or 64 bytes".into()),
    };
    let signing_key = SigningKey::from_bytes(&seed);
    let mut envelope = SignedClosureEnvelope {
        schema_version: 2,
        host_id: host_id.to_owned(),
        system_path: system_path.to_owned(),
        epoch,
        min_floor,
        issued_at_unix,
        expires_at_unix,
        signature: String::new(),
    };
    let payload = envelope.canonical_payload();
    let sig: Signature = signing_key.sign(payload.as_bytes());
    envelope.signature = format!("{name}:{}", encode_base64(&sig.to_bytes()));
    Ok(envelope)
}

pub fn verify_envelope(
    envelope: &SignedClosureEnvelope,
    expected_host_id: &str,
    expected_system: &Path,
    trusted_keys: &[String],
    floor: Option<&RollbackFloorState>,
    now_unix: u64,
    max_age_secs: u64,
) -> Result<(), String> {
    if envelope.schema_version != 2 {
        return Err(format!(
            "unsupported envelope schemaVersion {}",
            envelope.schema_version
        ));
    }
    if envelope.host_id != expected_host_id {
        return Err(format!(
            "envelope hostId '{}' does not match host '{expected_host_id}'",
            envelope.host_id
        ));
    }
    if envelope.system_path != expected_system {
        return Err(format!(
            "envelope systemPath '{}' does not match requested '{}'",
            envelope.system_path.display(),
            expected_system.display()
        ));
    }
    if envelope.issued_at_unix > envelope.expires_at_unix {
        return Err("envelope issuedAtUnix exceeds expiresAtUnix".into());
    }
    let ttl = envelope.expires_at_unix - envelope.issued_at_unix;
    if ttl == 0 || ttl > max_age_secs {
        return Err(format!(
            "envelope lifetime {ttl}s exceeds allowed maximum {max_age_secs}s"
        ));
    }
    if envelope.issued_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err("envelope issuedAtUnix is too far in the future".into());
    }
    if now_unix > envelope.expires_at_unix {
        return Err("envelope has expired".into());
    }
    if let Some(floor) = floor {
        if floor.host_id != expected_host_id {
            return Err("rollback floor hostId mismatch".into());
        }
        let next_epoch = floor
            .last_committed_epoch
            .checked_add(1)
            .ok_or("committed epoch overflow")?;
        let required_epoch = next_epoch.max(floor.min_epoch);
        if envelope.epoch < required_epoch {
            return Err(format!(
                "envelope epoch {} is below required minimum epoch {required_epoch}",
                envelope.epoch
            ));
        }
    }

    let (sig_key_name, sig_bytes) = parse_named_key(&envelope.signature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "envelope Ed25519 signature must be 64 bytes".to_owned())?;
    let signature = Signature::from_bytes(&sig_arr);
    let payload = envelope.canonical_payload();

    let mut matched_key = false;
    for key_spec in trusted_keys {
        let Ok((key_name, key_bytes)) = parse_named_key(key_spec) else {
            continue;
        };
        if key_name != sig_key_name {
            continue;
        }
        let Ok(pub_arr): Result<[u8; 32], _> = key_bytes.try_into() else {
            continue;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_arr) else {
            continue;
        };
        matched_key = true;
        if verifying_key
            .verify_strict(payload.as_bytes(), &signature)
            .is_ok()
        {
            return Ok(());
        }
    }
    if matched_key {
        Err("envelope signature verification failed".into())
    } else {
        Err(format!(
            "envelope signed by untrusted key '{sig_key_name}'"
        ))
    }
}

pub fn read_floor(path: &Path, host_id: &str) -> Result<RollbackFloorState, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let state: RollbackFloorState = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parsing rollback floor {}: {e}", path.display()))?;
            if state.schema_version != 1 {
                return Err(format!(
                    "unsupported rollback floor schemaVersion {}",
                    state.schema_version
                ));
            }
            if state.host_id != host_id {
                return Err(format!(
                    "rollback floor hostId '{}' does not match '{host_id}'",
                    state.host_id
                ));
            }
            Ok(state)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(RollbackFloorState::initial(host_id))
        }
        Err(error) => Err(format!("reading rollback floor {}: {error}", path.display())),
    }
}

pub fn commit_floor(
    path: &Path,
    host_id: &str,
    envelope: &SignedClosureEnvelope,
) -> Result<RollbackFloorState, String> {
    commit_floor_values(
        path,
        host_id,
        envelope.epoch,
        envelope.min_floor,
        &envelope.system_path,
    )
}

pub fn commit_floor_values(
    path: &Path,
    host_id: &str,
    epoch: u64,
    min_floor: u64,
    system_path: &Path,
) -> Result<RollbackFloorState, String> {
    let current = read_floor(path, host_id)?;
    let updated = RollbackFloorState {
        schema_version: 1,
        host_id: host_id.to_owned(),
        last_committed_epoch: current.last_committed_epoch.max(epoch),
        min_epoch: current.min_epoch.max(min_floor),
        last_system: system_path.to_owned(),
    };
    let parent = path
        .parent()
        .ok_or("rollback floor path has no parent directory")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temporary = path.with_extension("json.new");
    let bytes = serde_json::to_vec(&updated).map_err(|e| e.to_string())?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&temporary, path).map_err(|e| e.to_string())?;
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(updated)
}

pub fn sign_cli(args: &[String]) -> Result<(), String> {
    let mut key_file: Option<PathBuf> = None;
    let mut host_id: Option<String> = None;
    let mut system: Option<PathBuf> = None;
    let mut epoch: Option<u64> = None;
    let mut min_floor: u64 = 0;
    let mut ttl: u64 = MAX_ENVELOPE_TTL_SECS;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let next = |iter: &mut std::slice::Iter<'_, String>| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--key" => key_file = Some(PathBuf::from(next(&mut iter)?)),
            "--host-id" => host_id = Some(next(&mut iter)?),
            "--system" => system = Some(PathBuf::from(next(&mut iter)?)),
            "--epoch" => {
                epoch = Some(
                    next(&mut iter)?
                        .parse()
                        .map_err(|_| "invalid --epoch integer")?,
                );
            }
            "--min-floor" => {
                min_floor = next(&mut iter)?
                    .parse()
                    .map_err(|_| "invalid --min-floor integer")?;
            }
            "--ttl" => {
                ttl = next(&mut iter)?
                    .parse()
                    .map_err(|_| "invalid --ttl integer")?;
            }
            _ => return Err(format!("unknown sign-envelope option: {arg}")),
        }
    }
    let key_path = key_file.ok_or("sign-envelope requires --key <file>")?;
    let host = host_id.ok_or("sign-envelope requires --host-id <id>")?;
    let sys = system.ok_or("sign-envelope requires --system <store-path>")?;
    let ep = epoch.ok_or("sign-envelope requires --epoch <n>")?;
    let key_spec = fs::read_to_string(&key_path)
        .map_err(|e| format!("reading signing key {}: {e}", key_path.display()))?;
    let envelope = sign_envelope(&key_spec, &host, &sys, ep, min_floor, now_unix()?, ttl)?;
    println!(
        "{}",
        serde_json::to_string(&envelope).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair(name: &str, seed_byte: u8) -> (String, String) {
        let signing = SigningKey::from_bytes(&[seed_byte; 32]);
        let verifying = signing.verifying_key();
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&signing.to_bytes());
        combined[32..].copy_from_slice(&verifying.to_bytes());
        (
            format!("{name}:{}", encode_base64(&combined)),
            format!("{name}:{}", encode_base64(&verifying.to_bytes())),
        )
    }

    #[test]
    fn sign_and_verify_envelope_enforces_epoch_host_expiry_and_floor() {
        let (priv_a, pub_a) = test_keypair("op-a", 7);
        let (_, pub_b) = test_keypair("op-b", 9);
        let sys = Path::new("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nixos-system");
        let now = 1_750_000_000;
        let env = sign_envelope(&priv_a, "server-hetzner2", sys, 5, 3, now, 3600).unwrap();
        let floor = RollbackFloorState {
            schema_version: 1,
            host_id: "server-hetzner2".into(),
            last_committed_epoch: 4,
            min_epoch: 2,
            last_system: PathBuf::from("/nix/store/prev"),
        };

        verify_envelope(
            &env,
            "server-hetzner2",
            sys,
            &[pub_a.clone()],
            Some(&floor),
            now + 100,
            MAX_ENVELOPE_TTL_SECS,
        )
        .expect("valid envelope passes");

        // Wrong host rejected.
        assert!(
            verify_envelope(
                &env,
                "server-hetzner3",
                sys,
                &[pub_a.clone()],
                None,
                now + 100,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
        // Expired envelope rejected.
        assert!(
            verify_envelope(
                &env,
                "server-hetzner2",
                sys,
                &[pub_a.clone()],
                Some(&floor),
                now + 3601,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
        // Too far in future rejected.
        assert!(
            verify_envelope(
                &env,
                "server-hetzner2",
                sys,
                &[pub_a.clone()],
                Some(&floor),
                now - MAX_CLOCK_SKEW_SECS - 1,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
        // Rollback epoch rejected.
        let high_floor = RollbackFloorState {
            last_committed_epoch: 5,
            ..floor.clone()
        };
        assert!(
            verify_envelope(
                &env,
                "server-hetzner2",
                sys,
                &[pub_a.clone()],
                Some(&high_floor),
                now + 10,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
        // min_epoch floor enforcement.
        let min_floor = RollbackFloorState {
            last_committed_epoch: 1,
            min_epoch: 6,
            ..floor.clone()
        };
        assert!(
            verify_envelope(
                &env,
                "server-hetzner2",
                sys,
                &[pub_a.clone()],
                Some(&min_floor),
                now + 10,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
        // Checked u64::MAX overflow rejected.
        let overflow_floor = RollbackFloorState {
            last_committed_epoch: u64::MAX,
            ..floor
        };
        assert!(
            verify_envelope(
                &env,
                "server-hetzner2",
                sys,
                &[pub_a.clone()],
                Some(&overflow_floor),
                now + 10,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
        // Untrusted key rejected.
        assert!(
            verify_envelope(
                &env,
                "server-hetzner2",
                sys,
                &[pub_b],
                None,
                now + 10,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
        // Tampered epoch fails verify_strict.
        let mut tampered = env.clone();
        tampered.epoch = 6;
        assert!(
            verify_envelope(
                &tampered,
                "server-hetzner2",
                sys,
                &[pub_a],
                None,
                now + 10,
                MAX_ENVELOPE_TTL_SECS
            )
            .is_err()
        );
    }

    #[test]
    fn commit_floor_persists_monotonic_epoch_and_min_floor() {
        let dir = std::env::temp_dir().join(format!("nur-floor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let floor_path = dir.join("rollback-floor.json");
        let (priv_a, _) = test_keypair("op-a", 11);
        let sys = Path::new("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-nixos-system");
        let env1 = sign_envelope(&priv_a, "ns1", sys, 10, 5, 1_750_000_000, 600).unwrap();
        let st1 = commit_floor(&floor_path, "ns1", &env1).unwrap();
        assert_eq!(st1.last_committed_epoch, 10);
        assert_eq!(st1.min_epoch, 5);
        let read_back = read_floor(&floor_path, "ns1").unwrap();
        assert_eq!(read_back, st1);
        let env2 = sign_envelope(&priv_a, "ns1", sys, 11, 4, 1_750_000_100, 600).unwrap();
        let st2 = commit_floor(&floor_path, "ns1", &env2).unwrap();
        assert_eq!(st2.last_committed_epoch, 11);
        assert_eq!(st2.min_epoch, 5);
        fs::remove_dir_all(&dir).unwrap();
    }
}
