use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::{devices, fsperm, phone};

const REGISTRY: &str = "altserver-devices.json";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    profile_id: String,
    udid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pairing_hash: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Target {
    pub id: String,
    pub dir: PathBuf,
    pub udid: String,
}

#[derive(Default)]
pub struct Routes {
    by_udid: HashMap<String, Target>,
}

pub fn canonical_udid(value: &str) -> Option<String> {
    let hex = |part: &[u8]| part.iter().all(u8::is_ascii_hexdigit);
    let bytes = value.as_bytes();
    let valid = match bytes.len() {
        25 => bytes[8] == b'-' && hex(&bytes[..8]) && hex(&bytes[9..]),
        40 => hex(bytes),
        _ => false,
    };
    valid.then(|| value.to_ascii_lowercase())
}

impl Routes {
    pub fn load(root: &Path) -> Result<Self, String> {
        let registrations = read_entries(root)?;
        if registrations.is_empty() {
            return Ok(Self::default());
        }
        Self::from_entries(root, &devices::load(root)?, registrations)
    }

    fn from_entries(
        root: &Path,
        profiles: &[devices::Device],
        entries: Vec<Registration>,
    ) -> Result<Self, String> {
        let mut routes = Self::default();
        let mut profiles_seen = HashSet::new();
        for entry in entries {
            let profile = profiles.iter().find(|profile| profile.id == entry.profile_id)
                .ok_or("AltServer device registry refers to an unknown profile.")?;
            let udid = canonical_udid(&entry.udid).ok_or("AltServer device registry contains an invalid UDID.")?;
            if !profiles_seen.insert(profile.id.clone()) || routes.by_udid.contains_key(&udid) {
                return Err("AltServer device registry contains a duplicate UDID or profile.".into());
            }
            routes.by_udid.insert(udid.clone(), Target {
                id: profile.id.clone(),
                dir: profile.directory(root),
                udid,
            });
        }
        Ok(routes)
    }

    pub fn lookup(&self, canonical: &str) -> Option<&Target> {
        self.by_udid.get(canonical)
    }
}

pub async fn connect_target(
    target: &Target,
    preferred: Option<std::net::SocketAddr>,
) -> Result<(phone::Via, phone::PhoneLink), String> {
    let (via, mut link) = match preferred {
        None => match phone::connect_usb_target(Some(&target.udid), &mut |_| {}).await {
            Ok(Some(link)) => (phone::Via::Usb, link),
            _ => {
                let (addr, link) = phone::connect_registered(&target.dir, None).await?;
                (phone::Via::Wifi(addr), link)
            }
        },
        Some(addr) => {
            let (addr, link) = phone::connect_registered(&target.dir, Some(addr)).await?;
            (phone::Via::Wifi(addr), link)
        }
    };
    let (_, actual, _) = phone::with_timeout(
        "Reading the registered iPhone identity",
        Duration::from_secs(12),
        link.device_identity(),
    )
    .await?;
    if canonical_udid(&actual).as_deref() != Some(target.udid.as_str()) {
        return Err("Authenticated phone does not match the registered UDID.".into());
    }
    if let phone::Via::Wifi(addr) = via {
        phone::remember_registered_address(&target.dir, addr);
    }
    Ok((via, link))
}

pub async fn verify(root: &Path) -> Result<(), String> {
    let routes = Routes::load(root)?;
    if routes.by_udid.is_empty() {
        return Err("No AltServer routes enrolled.".into());
    }
    let results = futures_util::future::join_all(routes.by_udid.values().map(|target| async {
        let _work = lock(&target.dir).await;
        let (_, mut link) = connect_target(target, None).await
            .map_err(|_| format!("Cannot verify the paired iPhone for profile {}.", target.id))?;
        let profiles = phone::with_timeout(
            "Reading installed profiles",
            Duration::from_secs(20),
            link.profiles(),
        ).await.map_err(|_| format!("Cannot read installed profiles for {}.", target.id))?;
        Ok::<_, String>((target.id.clone(), profiles.len()))
    })).await;
    for result in results {
        let (id, count) = result?;
        println!("Profile {id}: authenticated iPhone, {count} installed profiles read.");
    }
    Ok(())
}

fn read_entries(root: &Path) -> Result<Vec<Registration>, String> {
    match std::fs::read(root.join("state").join(REGISTRY)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "Invalid AltServer device registry.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("Cannot read AltServer device registry: {e}")),
    }
}

fn save_entries(root: &Path, entries: &[Registration]) -> Result<(), String> {
    let state = root.join("state");
    std::fs::create_dir_all(&state).map_err(phone::dbg)?;
    fsperm::restrict_dir(&state).map_err(phone::dbg)?;
    let mut file = tempfile::NamedTempFile::new_in(&state).map_err(phone::dbg)?;
    fsperm::restrict_file(file.path()).map_err(phone::dbg)?;
    serde_json::to_writer_pretty(file.as_file_mut(), entries).map_err(phone::dbg)?;
    file.write_all(b"\n").map_err(phone::dbg)?;
    file.as_file().sync_all().map_err(phone::dbg)?;
    file.persist(state.join(REGISTRY)).map_err(phone::dbg)?;
    Ok(())
}

fn register(
    root: &Path,
    profiles: &[devices::Device],
    entries: &mut Vec<Registration>,
    entry: Registration,
) -> Result<(), String> {
    let mut updated = entries.clone();
    updated.retain(|current| current.profile_id != entry.profile_id);
    updated.push(entry);
    Routes::from_entries(root, profiles, updated.clone())?;
    save_entries(root, &updated)?;
    *entries = updated;
    Ok(())
}

fn pairing_hash(dir: &Path) -> std::io::Result<Option<String>> {
    match std::fs::read(dir.join(crate::PAIRING_FILE)) {
        Ok(bytes) => Ok(Some(format!("{:x}", Sha256::digest(bytes)))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

async fn discover_registration(
    profile: &devices::Device,
    dir: &Path,
    existing: Option<&Registration>,
    allow_usb_bootstrap: bool,
    preferred: Option<std::net::SocketAddr>,
) -> Option<Registration> {
    let _work = try_lock(dir)?;
    let fingerprint = pairing_hash(dir).ok()?;
    if existing.is_some_and(|known| known.pairing_hash == fingerprint) {
        return None;
    }
    let (addr, mut link) = if fingerprint.is_some() {
        let (addr, link) = phone::connect_registered(dir, preferred).await.ok()?;
        (Some(addr), link)
    } else if allow_usb_bootstrap && preferred.is_none() {
        let link = phone::connect_usb_target(None, &mut |_| {}).await.ok()??;
        (None, link)
    } else {
        return None;
    };
    let (_, udid, _) = phone::with_timeout(
        "Reading the paired iPhone identity",
        Duration::from_secs(12),
        link.device_identity(),
    ).await.ok()?;
    let udid = canonical_udid(&udid)?;
    // A pairing may have been replaced by an administrator during the check.
    if pairing_hash(dir).ok()? != fingerprint {
        return None;
    }
    if let Some(addr) = addr {
        phone::remember_registered_address(dir, addr);
    }
    Some(Registration {
        profile_id: profile.id.clone(),
        udid,
        pairing_hash: fingerprint,
    })
}

async fn discover_profiles(root: &Path, preferred: Option<std::net::SocketAddr>) -> Result<(), String> {
    let profiles = devices::load(root)?;
    let mut entries = read_entries(root)?;
    Routes::from_entries(root, &profiles, entries.clone())?;
    let bootstrap = profiles.len() == 1 && entries.is_empty();
    let pending = futures_util::future::join_all(profiles.iter().map(|profile| {
        let dir = profile.directory(root);
        let existing = entries.iter().find(|e| e.profile_id == profile.id);
        async move {
            discover_registration(
                profile,
                &dir,
                existing,
                bootstrap && profile.id == "default",
                if profile.id == "default" { preferred } else { None },
            ).await
        }
    })).await;
    for entry in pending.into_iter().flatten() {
        let dir = profiles.iter().find(|profile| profile.id == entry.profile_id)
            .expect("entries are discovered only for known profiles")
            .directory(root);
        if let Some(_work) = try_lock(&dir) {
            if pairing_hash(&dir).ok().as_ref() == Some(&entry.pairing_hash) {
                if register(root, &profiles, &mut entries, entry).is_err() {
                    crate::log::device_line(&dir, "AltServer device registration was rejected.");
                }
            }
        }
    }
    Ok(())
}

pub fn start_discovery(root: PathBuf, preferred: Option<std::net::SocketAddr>) -> Result<(), String> {
    std::thread::Builder::new().name("altserver-device-discovery".into()).spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            crate::log::line("AltServer could not initialize device discovery.");
            return;
        };
        runtime.block_on(async {
            loop {
                if discover_profiles(&root, preferred).await.is_err() {
                    crate::log::line("AltServer could not read its device registry.");
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }).map_err(|_| "Cannot start AltServer device discovery.".to_string())?;
    Ok(())
}

type PhoneMutex = AsyncMutex<()>;
static DEVICE_LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<PhoneMutex>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn gate(dir: &Path) -> Arc<PhoneMutex> {
    let key = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let mut gates = DEVICE_LOCKS.lock().unwrap_or_else(|error| error.into_inner());
    gates.retain(|_, weak| weak.strong_count() != 0);
    if let Some(existing) = gates.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let lock = Arc::new(AsyncMutex::new(()));
    gates.insert(key, Arc::downgrade(&lock));
    lock
}

pub async fn lock(dir: &Path) -> OwnedMutexGuard<()> {
    gate(dir).lock_owned().await
}

pub fn try_lock(dir: &Path) -> Option<OwnedMutexGuard<()>> {
    gate(dir).try_lock_owned().ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const FIRST: &str = "aaaaaaaa-0123456789abcdef";
    pub const SECOND: &str = "bbbbbbbb-fedcba9876543210";

    pub fn fixture(root: &Path) -> Routes {
        let mut profiles = devices::load(root).unwrap();
        let second = devices::add(root, &mut profiles, "Second iPhone").unwrap();
        let entries = [(FIRST, "default"), (SECOND, &second.id)].map(|(udid, profile_id)| Registration {
            profile_id: profile_id.into(),
            udid: udid.into(),
            pairing_hash: None,
        });
        save_entries(root, &entries).unwrap();
        Routes::load(root).unwrap()
    }

    #[test]
    fn added_profile_enrolls_without_reloading_or_changing_selection() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let mut profiles = devices::load(path).unwrap();
        let second = devices::add(path, &mut profiles, "Second iPhone").unwrap();
        let mut entries = Vec::new();
        let first = Registration { profile_id: "default".into(), udid: FIRST.into(), pairing_hash: None };
        register(path, &profiles, &mut entries, first).unwrap();
        let initial = Routes::load(path).unwrap();
        assert!(initial.lookup(FIRST).is_some());
        assert!(initial.lookup(SECOND).is_none());

        let pair = second.directory(path).join(crate::PAIRING_FILE);
        std::fs::write(&pair, b"synthetic pairing fixture").unwrap();
        let marker = pairing_hash(&second.directory(path)).unwrap();
        let entry = Registration { profile_id: second.id.clone(), udid: SECOND.into(), pairing_hash: marker };
        register(path, &profiles, &mut entries, entry).unwrap();
        let routes = Routes::load(path).unwrap();
        assert_eq!(routes.lookup(SECOND).unwrap().dir, second.directory(path));
        assert_eq!(routes.lookup(FIRST).unwrap().dir, path);
        assert_eq!(devices::active_id(path, &profiles).unwrap(), "default");

        let conflict = Registration { profile_id: second.id, udid: FIRST.into(), pairing_hash: None };
        assert!(register(path, &profiles, &mut entries, conflict).is_err());
        let routes = Routes::load(path).unwrap();
        assert!(routes.lookup(SECOND).is_some());
        assert_eq!(std::fs::read(pair).unwrap(), b"synthetic pairing fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path.join("state").join(REGISTRY)).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn rejects_duplicate_udids_and_unknown_profiles() {
        let root = tempfile::tempdir().unwrap();
        let mut profiles = devices::load(root.path()).unwrap();
        let second = devices::add(root.path(), &mut profiles, "Second").unwrap();
        let first = Registration { profile_id: "default".into(), udid: FIRST.into(), pairing_hash: None };
        let other = Registration { profile_id: second.id, udid: FIRST.to_uppercase(), pairing_hash: None };
        assert!(Routes::from_entries(root.path(), &profiles, vec![first, other]).is_err());
        let unknown = Registration { profile_id: "unregistered".into(), udid: SECOND.into(), pairing_hash: None };
        assert!(Routes::from_entries(root.path(), &profiles, vec![unknown]).is_err());
        assert!(canonical_udid("../bad").is_none());
        assert_eq!(canonical_udid(&FIRST.to_uppercase()).as_deref(), Some(FIRST));
    }
}
