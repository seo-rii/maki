//! `maki key generate` and `maki volume setup`: the first steps of a new
//! local-key volume as commands, in place of the documented shell and
//! Python blocks.
//!
//! `key generate` publishes a complete key file under a name that did not
//! exist. `volume setup` does, as root, what the quick start did by hand:
//! the backing directory for the daemon user, the volume configuration
//! (`root:maki 0640`), the key (`root 0400`) and `volume create` as the
//! daemon user. Neither replaces anything: a key is never regenerated, and
//! a configuration or backing directory that is already there belongs to a
//! volume this command did not create.
//!
//! A new file is written and synced under a staged name in its directory
//! and then linked to its own name, which refuses every existing entry, a
//! dangling symlink included, and the directory is synced: the name only
//! ever holds the whole file.

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use maki_format::config::ContainerLayout;

// The CLI needs only the size limit from the privileged helper.
#[path = "../../../crates/maki-privileged/src/provision_limits.rs"]
mod provision_limits;

/// The daemon's account, which the package's sysusers entry creates.
const DAEMON_USER: &str = "maki";
pub(crate) const STATE: &str = "/var/lib/maki";

/// The key lengths the local providers read: AES-256-GCM-SIV and
/// AES-256-XTS.
pub(crate) const KEY_LENGTHS: [usize; 2] = [32, 64];

/// A user and group id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Account {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// Where `volume setup` puts a volume's files, and for whom.
pub(crate) struct Layout {
    /// `/etc/maki/secrets`: root-only; systemd loads `<volume>.token` from
    /// it as the credential `crypto-token`.
    pub(crate) secrets: PathBuf,
    /// `/etc/maki/volumes`: `<volume>.toml`, `root:maki 0640`.
    pub(crate) volumes: PathBuf,
    /// `/var/lib/maki`: the default parent of a backing root.
    pub(crate) state: PathBuf,
    /// The daemon's account: the backing root is created for it, the
    /// configuration for its group, and the volume as it. `None` leaves
    /// everything with the caller (tests).
    pub(crate) daemon: Option<Account>,
}

impl Layout {
    /// The packaged layout (SPEC 8), which only root can write.
    pub(crate) fn system() -> Result<Self, String> {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return Err(
                "volume setup writes the root-owned key and configuration and creates the \
                 volume for the daemon user: run it as root"
                    .into(),
            );
        }
        let daemon = account(DAEMON_USER)
            .map_err(|error| format!("looking up the user {DAEMON_USER:?} failed: {error}"))?
            .ok_or_else(|| {
                format!(
                    "the user {DAEMON_USER:?} does not exist: install the Maki package, whose \
                     sysusers entry creates the daemon's account"
                )
            })?;
        Ok(Self {
            secrets: "/etc/maki/secrets".into(),
            volumes: "/etc/maki/volumes".into(),
            state: STATE.into(),
            daemon: Some(daemon),
        })
    }

    pub(crate) fn key_file(&self, volume: &str) -> PathBuf {
        self.secrets.join(format!("{volume}.token"))
    }

    pub(crate) fn config_file(&self, volume: &str) -> PathBuf {
        self.volumes.join(format!("{volume}.toml"))
    }
}

/// The account `name` in the user database, or `None` when there is none.
fn account(name: &str) -> io::Result<Option<Account>> {
    let name = std::ffi::CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut buffer = vec![0u8; 1024];
    loop {
        // SAFETY: `passwd` is plain data that getpwnam_r fills in.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call, and getpwnam_r
        // writes only within `buffer`, whose length it is given.
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                &mut entry,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        match status {
            0 if found.is_null() => return Ok(None),
            0 => {
                return Ok(Some(Account {
                    uid: entry.pw_uid,
                    gid: entry.pw_gid,
                }))
            }
            libc::ERANGE if buffer.len() < (1 << 20) => buffer.resize(buffer.len() * 4, 0),
            // The lookups that mean "no such user" on some systems.
            libc::ENOENT | libc::ESRCH | libc::EBADF | libc::EPERM => return Ok(None),
            status => return Err(io::Error::from_raw_os_error(status)),
        }
    }
}

/// Sync the directory `path`, which makes the names in it durable.
fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// The directory a new entry `path` goes into.
fn parent_of(path: &Path) -> io::Result<&Path> {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Ok(Path::new(".")),
        Some(parent) => Ok(parent),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path names no file",
        )),
    }
}

/// Removes the staged file unless it was published and removed already.
struct Staged<'a>(&'a Path);

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

/// Create `path` with `mode` (and `group`, when given) holding what `fill`
/// writes, without ever replacing or writing into an entry of that name.
///
/// The content is written and synced under a staged name in the same
/// directory, created exclusively, and only then linked to `path`: the link
/// fails with `AlreadyExists` for any entry there, and never follows a
/// symlink. A failure before the link leaves nothing; one after it leaves
/// the complete file.
fn publish(
    path: &Path,
    mode: u32,
    group: Option<u32>,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let directory = parent_of(path)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
    let mut staged_name = std::ffi::OsString::from(".");
    staged_name.push(name);
    staged_name.push(format!(".{}.maki-staged", std::process::id()));
    let staged_path = directory.join(staged_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staged_path)?;
    let staged = Staged(&staged_path);
    fill(&mut file)?;
    if let Some(group) = group {
        std::os::unix::fs::fchown(&file, None, Some(group))?;
    }
    // After the content and the group: the file is never readable by
    // anyone the final mode does not admit. The umask does not apply.
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    std::fs::hard_link(&staged_path, path)?;
    drop(file);
    drop(staged);
    sync_directory(directory)
}

/// `maki key generate <key-file>`: a new key of `length` bytes, mode
/// `0400`, under a name that did not exist.
pub(crate) fn generate_key(
    path: &Path,
    length: usize,
) -> Result<maki_crypto::SecretBuffer, String> {
    if !KEY_LENGTHS.contains(&length) {
        return Err(format!(
            "a local-provider key has 32 bytes (local-aes-gcm-siv) or 64 (local-aes-xts), not \
             {length}"
        ));
    }
    let key = maki_crypto_local::keysource::generate_key(length).map_err(|e| e.to_string())?;
    publish(path, 0o400, None, |file| file.write_all(key.expose())).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists and a key is never replaced: without the key it holds, the \
                 volume written with it is unreadable. Keep it and inspect the volume it \
                 belongs to; choose another name for a new key",
                path.display()
            )
        } else {
            format!("creating the key {} failed: {error}", path.display())
        }
    })?;
    Ok(key)
}

/// What `volume setup` was asked for.
pub(crate) struct Request<'a> {
    pub(crate) volume: &'a str,
    /// `volume.max_virtual_size`, as written on the command line.
    pub(crate) size: &'a str,
    /// `backing.root`; `<state>/<volume>` when absent.
    pub(crate) backing_root: Option<&'a str>,
    pub(crate) discard: bool,
    /// `backing.container.layout`: the whole volume in one fixed-size file.
    pub(crate) container: Option<&'a str>,
}

/// A TOML basic string holding `value`.
fn toml_string(what: &str, value: &str) -> Result<String, String> {
    if value.chars().any(char::is_control) {
        return Err(format!("{what} contains a control character"));
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// The volume configuration `volume setup` writes: local AES-256-GCM-SIV
/// with the key as the systemd credential `crypto-token`, 4096-byte blocks,
/// and the sockets of the packaged units. Every other setting keeps its
/// default; `docs/configuration.md` describes them.
pub(crate) fn volume_configuration(
    volume: &str,
    size: &str,
    backing_root: &str,
    container: Option<&str>,
) -> Result<String, String> {
    let key = Path::new("/etc/maki/secrets").join(format!("{volume}.token"));
    let text = configuration_with_key(volume, size, backing_root, &key, container)?;
    // Check the options without consulting the caller's filesystem. Setup
    // still validates the live paths and the build's providers as root.
    let config = maki_format::config::parse_config(&text).map_err(|e| e.to_string())?;
    config.validate_document().map_err(|e| e.to_string())?;
    config
        .geometry()
        .and_then(|geometry| geometry.check_creatable())
        .map_err(|e| e.to_string())?;
    Ok(text)
}

fn configuration_with_key(
    volume: &str,
    size: &str,
    backing_root: &str,
    key: &Path,
    container: Option<&str>,
) -> Result<String, String> {
    // The name becomes part of file names and socket paths.
    if volume.is_empty()
        || volume.len() > maki_format::config::MAX_VOLUME_NAME_BYTES
        || volume.starts_with('-')
        || !volume
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(format!(
            "volume name {volume:?} must be 1 to {} characters of [A-Za-z0-9_-] and must not \
             start with '-'",
            maki_format::config::MAX_VOLUME_NAME_BYTES
        ));
    }
    let bytes = size
        .parse::<maki_format::config::ByteSize>()
        .map_err(|error| format!("--size: {error}; give a size such as 8GiB"))?;
    let size = size.trim();
    let backing_root = toml_string("--backing-root", backing_root)?;
    let key_file = toml_string(
        "key file",
        key.to_str().ok_or("the key path must be valid UTF-8")?,
    )?;
    let space = match container {
        // A container holds its space from the start: nothing to reserve.
        Some(layout) => {
            let layouts = ContainerLayout::ALL.map(ContainerLayout::as_str);
            if !layouts.contains(&layout) {
                return Err(format!(
                    "--container {layout:?} is not a container layout; choose one of: {}",
                    layouts.join(", ")
                ));
            }
            format!("\n[backing.container]\nlayout = \"{layout}\"\n")
        }
        None => "checkpoint_reserve_bytes = \"512MiB\"\n\
                 journal_emergency_reserve_bytes = \"256MiB\"\n"
            .to_owned(),
    };
    let text = format!(
        "# Written by `maki volume setup {volume}`. docs/configuration.md describes every\n\
         # section and the settings left at their defaults here.\n\
         config_schema_version = 1\n\
         \n\
         [volume]\n\
         name = \"{volume}\"\n\
         # The size of the exported block device ({} bytes); fixed at creation.\n\
         max_virtual_size = \"{size}\"\n\
         device_block_size = 4096\n\
         crypto_unit_size = 4096\n\
         shard_logical_size = \"1GiB\"\n\
         \n\
         [crypto]\n\
         provider = \"local-aes-gcm-siv\"\n\
         crypto_compatibility_id = \"local-aes-gcm-siv-v1\"\n\
         # The key arrives as the systemd credential `crypto-token`, which\n\
         # maki@{volume}.service loads from /etc/maki/secrets/{volume}.token.\n\
         key = {{ source = \"credential\", name = \"crypto-token\" }}\n\
         \n\
         [crypto.capabilities]\n\
         supported_plaintext_sizes = [4096]\n\
         max_ciphertext_size = 4384\n\
         \n\
         [backing]\n\
         root = {backing_root}\n\
         metadata_key = {{ source = \"credential\", name = \"crypto-token\" }}\n\
         offline_metadata_key = {{ source = \"file\", name = {key_file} }}\n\
         journal_segment_size = \"64MiB\"\n\
         journal_max_bytes = \"512MiB\"\n\
         {space}\
         \n\
         [nbd]\n\
         socket = \"/run/maki/{volume}/nbd.sock\"\n\
         device_block_size = 4096\n\
         \n\
         [control]\n\
         socket = \"/run/maki-control/{volume}/control.sock\"\n\
         group = \"maki-admin\"\n",
        bytes.0
    );
    Ok(text)
}

/// What exists at `path`, for a refusal: nothing is `None`.
fn existing(path: &Path) -> Result<Option<std::fs::Metadata>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Refuse `directory` unless it is an existing directory.
fn require_directory(what: &str, directory: &Path) -> Result<(), String> {
    match std::fs::metadata(directory) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(format!("{what} {} is not a directory", directory.display())),
        Err(error) => Err(format!(
            "{what} {}: {error}; the Maki package creates it (systemd-tmpfiles --create)",
            directory.display()
        )),
    }
}

/// Become the daemon user for good. The owner creates the volume files,
/// so a failure cannot leave a root-owned entry the daemon may not open.
fn become_account(account: Account) -> io::Result<()> {
    // SAFETY: plain system calls on this process's own credentials.
    unsafe {
        if libc::geteuid() != 0 {
            return Ok(());
        }
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setgid(account.gid) != 0
            || libc::setuid(account.uid) != 0
        {
            return Err(io::Error::last_os_error());
        }
        // A process that could take root back has not given it up.
        if libc::setuid(0) == 0 {
            return Err(io::Error::other("root privileges were not given up"));
        }
    }
    Ok(())
}

/// The failure of a setup that stopped after it wrote the key: what is in
/// place, that it stays, and the command that finishes the volume.
fn unfinished(key: &Path, config: &Path, discard: bool, error: &str) -> String {
    let flags = if discard { " --discard" } else { "" };
    format!(
        "{error}. The key {} and the configuration {} are in place and are not removed. Fix \
         the cause and run `maki volume create {}{flags}` as root so it can read the metadata key. \
         Never replace the key to get past an error",
        key.display(),
        config.display(),
        config.display()
    )
}

/// What a finished `volume setup` reports.
#[derive(Debug)]
pub(crate) struct Created {
    pub(crate) volume: String,
    pub(crate) key: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) backing_root: PathBuf,
    /// `<state>/<volume>`: the one tree the packaged data-plane unit may
    /// write to.
    pub(crate) unit_root: PathBuf,
    pub(crate) superblock: maki_format::superblock::Superblock,
}

impl Created {
    pub(crate) fn next_step(&self) -> String {
        let minimum = provision_limits::SMALLEST_EXPORT_BYTES;
        if self.superblock.geometry.max_virtual_size < minimum {
            return format!(
                "This export is too small for maki-attach provision, which requires at least {} MiB.",
                minimum >> 20
            );
        }
        format!(
            "As root, create the filesystem with maki-attach provision --volume {}",
            self.volume
        )
    }

    /// What a volume outside the packaged unit's tree needs before the unit
    /// can serve it: `maki@<volume>.service` runs under
    /// `ProtectSystem=strict` with `ReadWritePaths=/var/lib/maki/%i`, so it
    /// could not open any other backing root for writing.
    pub(crate) fn warning(&self) -> Option<String> {
        // The volume now exists. Resolve any symlinks and ".." before
        // deciding whether the packaged path already covers it.
        let backing = self.backing_root.canonicalize().ok();
        if self.backing_root == self.unit_root
            || backing.as_ref().is_some_and(|root| {
                self.unit_root
                    .canonicalize()
                    .is_ok_and(|unit| root.starts_with(unit))
            })
        {
            return None;
        }
        // A single systemd word, with literal '%' instead of specifiers.
        // Fall back to the validated spelling if an ancestor resolved to
        // a path we cannot print as a single UTF-8 line.
        let path = backing
            .as_deref()
            .and_then(Path::to_str)
            .filter(|s| !s.chars().any(char::is_control))
            .unwrap_or_else(|| self.backing_root.to_str().expect("validated backing path"))
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%");
        // ReadWritePaths entries accumulate. The packaged backing directory
        // may be absent here, so replace the list and keep both socket trees.
        Some(format!(
            "maki@{volume}.service expects {}. ReadWritePaths alone cannot expose the host's \
             /tmp, /var/tmp, /home, /root or /run/user to this unit. For a visible backing \
             directory, put the following in \
             /etc/systemd/system/maki@{volume}.service.d/backing.conf and run \
             `systemctl daemon-reload`. Retain any additional local write paths.\n\
             [Service]\n\
             ReadWritePaths=\n\
             ReadWritePaths=/run/maki/%i /run/maki-control/%i\n\
             ReadWritePaths=\"{path}\"",
            self.unit_root.display(),
            volume = self.volume,
        ))
    }
}

/// Whether an existing empty backing root of `owner` may become the
/// daemon's: its own, or root's, as the root directory of a new filesystem
/// and a directory an administrator made are. Another user's is not
/// touched.
fn may_take_from(owner: u32, daemon: Option<Account>) -> bool {
    daemon.is_none_or(|daemon| owner == daemon.uid || owner == 0)
}

/// Whether `directory` holds no volume and nothing else: no entry at all,
/// or only the `lost+found` directory of a new ext4 filesystem mounted
/// there.
fn holds_nothing(directory: &Path) -> io::Result<bool> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_name() != "lost+found" || !entry.file_type()?.is_dir() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Make the empty directory `backing_root` the daemon user's, mode `0700`,
/// through a descriptor of the directory itself: a path can come to name a
/// link, or another directory, after the checks (its parent may be another
/// user's), and a mode set by path follows a link. Whose the open
/// directory is, is checked again before it is changed.
fn hand_over(backing_root: &Path, daemon: Option<Account>) -> io::Result<()> {
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(backing_root)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || !may_take_from(metadata.uid(), daemon) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "it is no longer a directory of root or the daemon user",
        ));
    }
    if let Some(daemon) = daemon {
        std::os::unix::fs::fchown(&directory, Some(daemon.uid), Some(daemon.gid))?;
    }
    directory.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    directory.sync_all()?;
    sync_directory(parent_of(backing_root)?)
}

/// `maki volume setup`: see the module documentation. Everything is checked
/// before the first change; a failure after it says what now exists and how
/// to go on, and removes nothing.
pub(crate) fn setup(layout: &Layout, request: &Request<'_>) -> Result<Created, String> {
    let volume = request.volume;
    let backing_root = match request.backing_root {
        Some(root) => PathBuf::from(root),
        None => layout.state.join(volume),
    };
    let backing_text = backing_root
        .to_str()
        .ok_or("the backing root must be valid UTF-8")?;
    let key = layout.key_file(volume);
    let text = configuration_with_key(volume, request.size, backing_text, &key, request.container)?;
    let creation = maki_nbdkit::daemon::VolumeCreationConfig::parse(&text)
        .map_err(|error| format!("these options give no valid volume: {error}"))?;

    let config = layout.config_file(volume);
    require_directory("the secrets directory", &layout.secrets)?;
    require_directory("the volume configuration directory", &layout.volumes)?;
    require_directory(
        "the backing root's parent directory",
        parent_of(&backing_root).map_err(|error| format!("{backing_text}: {error}"))?,
    )?;
    let mut taken = Vec::new();
    for path in [&key, &config] {
        if existing(path)?.is_some() {
            taken.push(path.display().to_string());
        }
    }
    let reuse_backing_root = match existing(&backing_root)? {
        None => false,
        // A directory prepared for the volume, such as the mountpoint of a
        // new filesystem for it: it holds nothing, and is the daemon's or
        // root's.
        Some(metadata)
            if metadata.is_dir()
                && may_take_from(metadata.uid(), layout.daemon)
                && holds_nothing(&backing_root)
                    .map_err(|error| format!("{backing_text}: {error}"))? =>
        {
            true
        }
        Some(_) => {
            taken.push(format!(
                "{backing_text} (not an empty directory of root or the daemon user)"
            ));
            false
        }
    };
    if !taken.is_empty() {
        return Err(format!(
            "volume {volume} is already set up, or was partly: {} exist{}. Setup creates new \
             volumes only and replaces nothing, least of all a key. Inspect an existing volume \
             with `maki volume inspect {}`; choose another name for a new one",
            taken.join(", "),
            if taken.len() == 1 { "s" } else { "" },
            config.display()
        ));
    }

    super::protect_offline_credentials(creation.config())?;

    // From here on the host changes. Each failure names what is left.
    if !reuse_backing_root {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&backing_root)
            .map_err(|error| format!("creating {backing_text} failed: {error}"))?;
    }
    hand_over(&backing_root, layout.daemon).map_err(|error: io::Error| {
        format!(
            "preparing {backing_text} for the daemon user failed: {error}. The directory is \
             left empty; fix the cause and run the command again"
        )
    })?;
    publish(
        &config,
        0o640,
        layout.daemon.map(|daemon| daemon.gid),
        |file| file.write_all(text.as_bytes()),
    )
    .map_err(|error| {
        format!(
            "writing the configuration {} failed: {error}. Only the empty directory \
             {backing_text} was created; fix the cause and run the command again",
            config.display()
        )
    })?;
    // Keep the guarded key through the privilege drop. The daemon user
    // cannot reopen the root-only file.
    let material = generate_key(&key, 32).map_err(|error| {
        format!(
            "{error}. The configuration {} was written and no volume exists yet: fix the \
             cause, remove that file and run the command again",
            config.display()
        )
    })?;
    let finish_by_hand = |error: String| unfinished(&key, &config, request.discard, &error);
    if let Some(daemon) = layout.daemon {
        become_account(daemon).map_err(|error| {
            finish_by_hand(format!("becoming the user {DAEMON_USER:?} failed: {error}"))
        })?;
        // Changing identity can reset the kernel's dumpable flag.
        super::protect_offline_credentials(creation.config()).map_err(finish_by_hand)?;
    }
    let superblock = creation
        .create_with_metadata_key(request.discard, &material)
        .map_err(|error| finish_by_hand(format!("creating the volume failed: {error}")))?;
    Ok(Created {
        volume: volume.to_string(),
        key,
        config,
        unit_root: layout.state.join(volume),
        backing_root,
        superblock,
    })
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
