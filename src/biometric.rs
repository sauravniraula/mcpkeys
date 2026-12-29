//! Optional Touch ID unlock. The vault key is encrypted to a Secure Enclave key
//! that macOS only uses after a fingerprint match. The password always works.
use crate::crypto::{decode, decrypt_json, encode, encrypt_json, VaultKey};
use crate::session::PASSWORD_VARIABLES;
use crate::storage::{write_private_file, UnlockedVault, VaultStore};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;

const ENROLLMENT_VERSION: u8 = 1;

#[derive(Serialize, Deserialize)]
struct Enrollment {
    version: u8,
    key_handle: String,
    sealed_vault_key: String,
    // Encrypted with the vault key, so a tampered file cannot make a password
    // change hand the new vault key to somebody else's public key.
    public_key_nonce: String,
    public_key: String,
    /// The enrolled fingerprints as each program sees them, to notice when
    /// macOS retires the key.
    #[serde(default)]
    fingerprint_states: FingerprintStates,
}

type FingerprintStates = BTreeMap<String, String>;

pub fn available() -> bool {
    platform::available()
}

pub fn enabled(store: &VaultStore) -> bool {
    cfg!(target_os = "macos") && store.biometric_path().exists()
}

pub fn enable(store: &VaultStore, vault_key: &VaultKey) -> Result<()> {
    if !available() {
        return Err(anyhow!("Touch ID is not available on this device"));
    }
    enroll(store, vault_key, true)
}

/// Whether Touch ID can unlock this vault right now.
pub fn ready(store: &VaultStore) -> bool {
    enabled(store) && available() && !fingerprints_changed(store)
}

/// Whether macOS retired the key because a fingerprint was added or removed.
pub fn fingerprints_changed(store: &VaultStore) -> bool {
    let (Ok(enrollment), Ok((program, state))) = (load(store), platform::fingerprints()) else {
        return false;
    };
    // Unknown until this program has unlocked once.
    enrollment
        .fingerprint_states
        .get(&program)
        .is_some_and(|enrolled| *enrolled != state)
}

/// The key just worked, so the current fingerprints are the enrolled ones.
fn remember_fingerprints(store: &VaultStore, mut enrollment: Enrollment) -> Result<()> {
    let (program, state) = platform::fingerprints()?;
    if enrollment.fingerprint_states.get(&program) == Some(&state) {
        return Ok(());
    }
    enrollment.fingerprint_states.insert(program, state);
    write(store, &enrollment)
}

/// Returns whether Touch ID was enabled.
pub fn disable(store: &VaultStore) -> Result<bool> {
    let path = store.biometric_path();
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(path).context("failed to remove Touch ID data")?;
    Ok(true)
}

pub fn unlock(store: &VaultStore) -> Result<UnlockedVault> {
    unlock_to(store, "unlock your MCPKeys vault")
}

/// Unlock the vault, blocking until the Touch ID prompt is answered. macOS
/// shows `reason` after "MCPKeys is trying to".
pub fn unlock_to(store: &VaultStore, reason: &str) -> Result<UnlockedVault> {
    let enrollment = load(store)?;
    let key: VaultKey = platform::open(
        &decode(&enrollment.key_handle, "Touch ID key")?,
        &decode(&enrollment.sealed_vault_key, "Touch ID data")?,
        reason,
        true,
    )?
    .try_into()
    .map_err(|_| anyhow!("Touch ID data is corrupted"))?;
    let vault = store.unlock_with_key(key).context(
        "Touch ID is out of date for this vault; unlock with your password and enable it again",
    )?;
    // Unlocking worked, so failing to save this only delays a clearer message.
    let _ = remember_fingerprints(store, enrollment);
    Ok(vault)
}

/// Offer Touch ID to a terminal command. `None` means use the password.
pub fn unlock_for_terminal(store: &VaultStore) -> Option<UnlockedVault> {
    // Over SSH the prompt would appear on the Mac's own screen.
    let skip = PASSWORD_VARIABLES
        .iter()
        .chain(&["SSH_CONNECTION"])
        .any(|name| std::env::var_os(name).is_some());
    if skip || !enabled(store) {
        return None;
    }
    if fingerprints_changed(store) {
        eprintln!(
            "Touch ID is off because the fingerprints on this Mac changed. \
             Run `mcpkeys biometric enable` to use it again."
        );
        return None;
    }
    eprintln!("Waiting for Touch ID...");
    unlock(store)
        .map_err(|err| eprintln!("{err}. Using password instead."))
        .ok()
}

/// Keep Touch ID working after a password change. Turns it off on failure.
pub fn update_vault_key(store: &VaultStore, old: &VaultKey, new: &VaultKey) -> Result<()> {
    if !enabled(store) {
        return Ok(());
    }
    let result = (|| {
        let enrollment = load(store)?;
        let public_key = decrypt_json(
            old,
            &decode(&enrollment.public_key_nonce, "Touch ID nonce")?,
            &decode(&enrollment.public_key, "Touch ID public key")?,
        )?;
        save(
            store,
            enrollment.key_handle,
            &public_key,
            enrollment.fingerprint_states,
            new,
        )
    })();
    if result.is_err() {
        disable(store)?;
    }
    result
}

fn enroll(store: &VaultStore, vault_key: &VaultKey, require_biometry: bool) -> Result<()> {
    let handle = platform::create_key(require_biometry)?;
    let public_key = platform::public_key(&handle)?;
    let states = platform::fingerprints().into_iter().collect();
    save(store, encode(&handle), &public_key, states, vault_key)
}

fn load(store: &VaultStore) -> Result<Enrollment> {
    let content = fs::read_to_string(store.biometric_path())
        .context("Touch ID is not enabled for MCPKeys")?;
    let enrollment: Enrollment =
        serde_json::from_str(&content).context("Touch ID data is corrupted")?;
    if enrollment.version != ENROLLMENT_VERSION {
        return Err(anyhow!(
            "unsupported Touch ID data version {}",
            enrollment.version
        ));
    }
    Ok(enrollment)
}

fn save(
    store: &VaultStore,
    key_handle: String,
    public_key: &[u8],
    fingerprint_states: FingerprintStates,
    vault_key: &VaultKey,
) -> Result<()> {
    let sealed = platform::seal(public_key, vault_key)?;
    let (nonce, public_key) = encrypt_json(vault_key, public_key)?;
    let enrollment = Enrollment {
        version: ENROLLMENT_VERSION,
        key_handle,
        sealed_vault_key: encode(&sealed),
        public_key_nonce: encode(&nonce),
        public_key: encode(&public_key),
        fingerprint_states,
    };
    write(store, &enrollment)
}

fn write(store: &VaultStore, enrollment: &Enrollment) -> Result<()> {
    let content =
        serde_json::to_string_pretty(enrollment).context("failed to encode Touch ID data")?;
    write_private_file(&store.biometric_path(), content.as_bytes())
        .context("failed to save Touch ID data")
}

#[cfg(target_os = "macos")]
mod platform {
    use anyhow::{anyhow, Result};

    const BUFFER_LEN: usize = 4096;

    extern "C" {
        fn ks_biometric_available() -> bool;
        fn ks_biometric_create_key(require_biometry: bool, out: *mut u8, capacity: isize) -> isize;
        fn ks_biometric_public_key(
            handle: *const u8,
            handle_len: isize,
            out: *mut u8,
            capacity: isize,
        ) -> isize;
        fn ks_biometric_fingerprints(out: *mut u8, capacity: isize) -> isize;
        fn ks_biometric_seal(
            public_key: *const u8,
            public_key_len: isize,
            plaintext: *const u8,
            plaintext_len: isize,
            out: *mut u8,
            capacity: isize,
        ) -> isize;
        fn ks_biometric_open(
            handle: *const u8,
            handle_len: isize,
            sealed: *const u8,
            sealed_len: isize,
            reason: *const u8,
            reason_len: isize,
            allow_prompt: bool,
            out: *mut u8,
            capacity: isize,
        ) -> isize;
    }

    fn call(helper: impl FnOnce(*mut u8, isize) -> isize) -> Result<Vec<u8>> {
        let mut buffer = vec![0_u8; BUFFER_LEN];
        let written = helper(buffer.as_mut_ptr(), BUFFER_LEN as isize);
        buffer.truncate(written.unsigned_abs());
        if written < 0 {
            return Err(anyhow!("{}", String::from_utf8_lossy(&buffer)));
        }
        Ok(buffer)
    }

    // SAFETY (all calls below): the helper only reads the given input lengths,
    // writes at most `capacity` bytes, and keeps no pointer after returning.
    pub fn available() -> bool {
        unsafe { ks_biometric_available() }
    }

    pub fn create_key(require_biometry: bool) -> Result<Vec<u8>> {
        call(|out, capacity| unsafe { ks_biometric_create_key(require_biometry, out, capacity) })
    }

    pub fn public_key(handle: &[u8]) -> Result<Vec<u8>> {
        call(|out, capacity| unsafe {
            ks_biometric_public_key(handle.as_ptr(), handle.len() as isize, out, capacity)
        })
    }

    pub fn seal(public_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        call(|out, capacity| unsafe {
            ks_biometric_seal(
                public_key.as_ptr(),
                public_key.len() as isize,
                plaintext.as_ptr(),
                plaintext.len() as isize,
                out,
                capacity,
            )
        })
    }

    /// The name of this program, and the fingerprints as it sees them.
    pub fn fingerprints() -> Result<(String, String)> {
        let answer = call(|out, capacity| unsafe { ks_biometric_fingerprints(out, capacity) })?;
        String::from_utf8(answer)?
            .rsplit_once(' ')
            .map(|(program, state)| (program.to_string(), state.to_string()))
            .ok_or_else(|| anyhow!("unexpected fingerprint state"))
    }

    pub fn open(handle: &[u8], sealed: &[u8], reason: &str, allow_prompt: bool) -> Result<Vec<u8>> {
        call(|out, capacity| unsafe {
            ks_biometric_open(
                handle.as_ptr(),
                handle.len() as isize,
                sealed.as_ptr(),
                sealed.len() as isize,
                reason.as_ptr(),
                reason.len() as isize,
                allow_prompt,
                out,
                capacity,
            )
        })
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use anyhow::{bail, Result};

    const UNSUPPORTED: &str = "Touch ID is only supported on macOS";

    pub fn available() -> bool {
        false
    }

    pub fn create_key(_require_biometry: bool) -> Result<Vec<u8>> {
        bail!(UNSUPPORTED)
    }

    pub fn public_key(_handle: &[u8]) -> Result<Vec<u8>> {
        bail!(UNSUPPORTED)
    }

    pub fn seal(_public_key: &[u8], _plaintext: &[u8]) -> Result<Vec<u8>> {
        bail!(UNSUPPORTED)
    }

    pub fn fingerprints() -> Result<(String, String)> {
        bail!(UNSUPPORTED)
    }

    pub fn open(
        _handle: &[u8],
        _sealed: &[u8],
        _reason: &str,
        _allow_prompt: bool,
    ) -> Result<Vec<u8>> {
        bail!(UNSUPPORTED)
    }
}

// These need a Mac with a Secure Enclave. Round trips use a key without the
// fingerprint requirement so they can run unattended.
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::api_keys::new_id;
    use std::path::PathBuf;

    struct TestVault {
        directory: PathBuf,
        store: VaultStore,
    }

    impl TestVault {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!("ks-biometric-test-{}", new_id()));
            fs::create_dir_all(&directory).unwrap();
            let store = VaultStore::for_test(directory.join("vault.json"));
            Self { directory, store }
        }
    }

    impl Drop for TestVault {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn production_key_cannot_be_used_without_a_fingerprint() {
        let handle = platform::create_key(true).unwrap();
        let sealed = platform::seal(&platform::public_key(&handle).unwrap(), &[7; 32]).unwrap();
        assert!(platform::open(&handle, &sealed, "test", false).is_err());

        let handle = platform::create_key(false).unwrap();
        let sealed = platform::seal(&platform::public_key(&handle).unwrap(), &[7; 32]).unwrap();
        assert_eq!(
            platform::open(&handle, &sealed, "test", false).unwrap(),
            [7; 32]
        );
    }

    #[test]
    fn enrollment_unlocks_and_survives_a_password_change() {
        let test = TestVault::new();
        let mut vault = test.store.create("old password").unwrap();
        vault.set("KEY", "value").unwrap();
        assert!(!enabled(&test.store));
        enroll(&test.store, vault.key(), false).unwrap();
        assert!(enabled(&test.store));
        let unlocked = unlock(&test.store).unwrap();
        assert_eq!(unlocked.get("KEY").unwrap().unwrap(), "value");

        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(test.store.biometric_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let old_key = *vault.key();
        vault.change_password("new password").unwrap();
        assert!(unlock(&test.store)
            .err()
            .unwrap()
            .to_string()
            .contains("out of date"));
        update_vault_key(&test.store, &old_key, vault.key()).unwrap();
        assert_eq!(unlock(&test.store).unwrap().key(), vault.key());

        assert!(disable(&test.store).unwrap());
        assert!(unlock(&test.store).is_err());
        assert!(!disable(&test.store).unwrap());
    }

    #[test]
    fn a_changed_fingerprint_is_noticed() {
        let test = TestVault::new();
        let vault = test.store.create("password").unwrap();
        enroll(&test.store, vault.key(), false).unwrap();
        assert!(!fingerprints_changed(&test.store));

        let Ok((program, _)) = platform::fingerprints() else {
            return; // This Mac has no fingerprint to compare with.
        };
        let mut enrollment = load(&test.store).unwrap();
        enrollment
            .fingerprint_states
            .insert(program, "other fingerprints".into());
        write(&test.store, &enrollment).unwrap();
        assert!(fingerprints_changed(&test.store));
    }

    #[test]
    fn touch_id_enabled_in_another_program_works_here() {
        let test = TestVault::new();
        let vault = test.store.create("password").unwrap();
        enroll(&test.store, vault.key(), false).unwrap();
        let Ok((program, state)) = platform::fingerprints() else {
            return; // This Mac has no fingerprint to compare with.
        };
        // As if only the other program had been used so far.
        let mut enrollment = load(&test.store).unwrap();
        enrollment.fingerprint_states = [("other".into(), "its state".into())].into();
        write(&test.store, &enrollment).unwrap();

        assert!(!fingerprints_changed(&test.store));
        unlock(&test.store).unwrap();
        let states = load(&test.store).unwrap().fingerprint_states;
        assert_eq!(states[&program], state);
        assert_eq!(states["other"], "its state");
    }

    #[test]
    fn password_change_does_not_trust_a_swapped_public_key() {
        let test = TestVault::new();
        let mut vault = test.store.create("old password").unwrap();
        enroll(&test.store, vault.key(), false).unwrap();
        let old_key = *vault.key();

        let attacker = platform::public_key(&platform::create_key(false).unwrap()).unwrap();
        let mut enrollment = load(&test.store).unwrap();
        enrollment.public_key = encode(&attacker);
        fs::write(
            test.store.biometric_path(),
            serde_json::to_string(&enrollment).unwrap(),
        )
        .unwrap();

        vault.change_password("new password").unwrap();
        assert!(update_vault_key(&test.store, &old_key, vault.key()).is_err());
        assert!(!enabled(&test.store));
    }
}
