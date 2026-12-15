//! `maki-attach provision` on a host a test builds in a directory: the
//! commands are recorded and act on that tree as the real ones act on the
//! host (a connect shows its backend identifier, `lvcreate` a mapping that
//! holds the device), so every ending of a run can be checked against what
//! it left. These are the scenarios the documented Bash procedure was
//! tested with (`test_docs_provisioning_validation.py` before this
//! command), and the run on a real kernel is CI's documented quick start.

use std::cell::RefCell;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::Instant;

use super::*;
use crate::provision::tests::{
    finished, request, BOOT_ID, FS_UUID, LV_UUID, NONCE, PV_UUID, VG_UUID, VOLUME_UUID,
};
use crate::test_support::TempRoot;

const DEVICE: &str = "/dev/nbd0";
const SECTORS: u64 = (8 << 30) / 512;
const CONNECTION: &str = "maki-provision-11111111-2222-4333-8444-555555555555";

/// The host of a test, in a directory: `sys`, `dev`, `proc` and `etc` as a
/// run reads them, and `fake` for what only commands show.
struct World {
    root: TempRoot,
}

impl World {
    fn new() -> Self {
        let world = Self {
            root: TempRoot::new("provision"),
        };
        for directory in [
            "etc/maki/attach",
            "sys/block/nbd0/holders",
            "sys/block/nbd1/holders",
            "sys/class/block",
            "dev",
            "srv",
            "proc/sys/kernel/random",
            "fake",
        ] {
            std::fs::create_dir_all(world.path(directory)).unwrap();
        }
        for directory in ["etc", "etc/maki", "etc/maki/attach", "srv"] {
            world.chmod(directory, 0o755);
        }
        world.chmod("etc/maki/attach", 0o700);
        for device in ["nbd0", "nbd1"] {
            world.write(&format!("sys/block/{device}/size"), "0\n");
        }
        world.write("proc/sys/kernel/random/uuid", &format!("{NONCE}\n"));
        world.write("proc/sys/kernel/random/boot_id", &format!("{BOOT_ID}\n"));
        world.write("fake/vgs", "  vg_host\n");
        world
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn write(&self, relative: &str, content: &str) {
        std::fs::write(self.path(relative), content).unwrap();
    }

    fn chmod(&self, relative: &str, mode: u32) {
        std::fs::set_permissions(self.path(relative), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }

    fn exists(&self, relative: &str) -> bool {
        std::fs::symlink_metadata(self.path(relative)).is_ok()
    }

    fn read(&self, relative: &str) -> String {
        std::fs::read_to_string(self.path(relative)).unwrap()
    }

    fn layout(&self) -> Layout {
        Layout::beneath(&self.root).unwrap()
    }

    fn record(&self) -> Option<Record> {
        self.exists("etc/maki/attach/demo.provision").then(|| {
            Record::decode(
                "demo",
                &std::fs::read(self.path("etc/maki/attach/demo.provision")).unwrap(),
            )
            .unwrap()
        })
    }

    /// Store `record` as a run does.
    fn store(&self, record: &Record) {
        let path = self.path("etc/maki/attach/demo.provision");
        std::fs::write(&path, record.encode()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The device as a connect under `identifier` leaves it.
    fn connect(&self, identifier: &str) {
        self.write("sys/block/nbd0/pid", "4242\n");
        self.write("sys/block/nbd0/backend", &format!("{identifier}\n"));
        let sectors = std::fs::read_to_string(self.path("fake/sectors"))
            .unwrap_or_else(|_| format!("{SECTORS}\n"));
        self.write("sys/block/nbd0/size", &sectors);
    }

    /// The active mapping of the run's logical volume on the device.
    fn activate(&self, mapping_uuid: &str) {
        std::fs::create_dir_all(self.path("sys/class/block/dm-0/dm")).unwrap();
        std::fs::create_dir_all(self.path("sys/class/block/dm-0/slaves/nbd0")).unwrap();
        self.write("sys/class/block/dm-0/dm/uuid", &format!("{mapping_uuid}\n"));
        symlink(
            self.path("sys/class/block/dm-0"),
            self.path("sys/block/nbd0/holders/dm-0"),
        )
        .unwrap();
        std::fs::create_dir_all(self.path("dev/vg_maki_demo")).unwrap();
        self.write("dev/dm-0", "");
        symlink("../dm-0", self.path("dev/vg_maki_demo/data")).unwrap();
    }

    fn deactivate(&self) {
        let _ = std::fs::remove_file(self.path("sys/block/nbd0/holders/dm-0"));
        let _ = std::fs::remove_dir_all(self.path("sys/class/block/dm-0"));
        let _ = std::fs::remove_dir_all(self.path("dev/vg_maki_demo"));
        let _ = std::fs::remove_file(self.path("dev/dm-0"));
    }

    /// Nothing of a run is left on the host: no connection, no mapping, no
    /// mount, and the daemon is stopped.
    fn assert_released(&self) {
        assert!(!self.exists("sys/block/nbd0/backend"), "still connected");
        assert!(!self.exists("sys/block/nbd0/holders/dm-0"), "still mapped");
        assert!(!self.exists("fake/mounted"), "still mounted");
        assert!(!self.exists("fake/daemon"), "the daemon still runs");
    }
}

fn mapping_uuid() -> String {
    finished("demo").mapping_uuid().unwrap()
}

type Tamper<'a> = Box<dyn Fn(&World) + 'a>;

/// What a test does to a host before the run.
type Prepare = Box<dyn Fn(&World)>;

/// The commands of a run, recorded and acted out on a [`World`].
struct FakeHost<'a> {
    world: &'a World,
    calls: RefCell<Vec<String>>,
    /// A call whose line starts with one of these fails.
    fail: Vec<&'static str>,
    /// Run after the call whose line starts with the text.
    after: Vec<(&'static str, Tamper<'a>)>,
}

impl<'a> FakeHost<'a> {
    fn new(world: &'a World) -> Self {
        Self {
            world,
            calls: RefCell::new(Vec::new()),
            fail: Vec::new(),
            after: Vec::new(),
        }
    }

    fn failing(world: &'a World, fail: &[&'static str]) -> Self {
        Self {
            fail: fail.to_vec(),
            ..Self::new(world)
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    /// The first word of every call.
    fn programs(&self) -> Vec<String> {
        self.calls()
            .iter()
            .map(|call| call.split(' ').next().unwrap().to_string())
            .collect()
    }

    fn called(&self, start: &str) -> bool {
        self.calls().iter().any(|call| call.starts_with(start))
    }

    /// Record `line`, fail it if the test says so, else act it out.
    fn call(
        &self,
        line: String,
        act: impl FnOnce(&World) -> Vec<u8>,
    ) -> Result<Vec<u8>, ExecError> {
        self.calls.borrow_mut().push(line.clone());
        if self.fail.iter().any(|start| line.starts_with(start)) {
            return Err(ExecError::StepFailed {
                step: line,
                status: Some(5),
                detail: "the test failed this command".into(),
            });
        }
        let output = act(self.world);
        for (start, tamper) in &self.after {
            if line.starts_with(start) {
                tamper(self.world);
            }
        }
        Ok(output)
    }
}

impl Host for FakeHost<'_> {
    fn run(&mut self, command: &Invocation, _timeout: Duration) -> Result<Vec<u8>, ExecError> {
        let line = command.to_string();
        let name = command.name();
        let field = command
            .arguments
            .iter()
            .position(|argument| argument == "-o")
            .map(|at| command.arguments[at + 1].clone());
        self.call(line, |world| {
            let print = |text: &str| format!("  {text}\n").into_bytes();
            match (name, field.as_deref()) {
                ("maki", _) => format!(
                    "volume:            demo\nuuid:              {VOLUME_UUID}\nsize:  8 GiB\n"
                )
                .into_bytes(),
                ("systemctl", _) if command.arguments[0] == "start" => {
                    world.write("fake/daemon", "");
                    Vec::new()
                }
                ("systemctl", _) if command.arguments[0] == "show" => {
                    let state = std::fs::read_to_string(world.path("fake/daemon")).map_or(
                        "inactive".to_string(),
                        |state| match state.as_str() {
                            "" => "active".to_string(),
                            state => state.to_string(),
                        },
                    );
                    format!("{state}\n").into_bytes()
                }
                ("systemctl", _) => {
                    let _ = std::fs::remove_file(world.path("fake/daemon"));
                    Vec::new()
                }
                ("vgs", Some("vg_name")) => world.read("fake/vgs").into_bytes(),
                ("wipefs", _) if world.exists("fake/signatures") => {
                    world.read("fake/signatures").into_bytes()
                }
                ("lvcreate", _) => {
                    world.activate(&mapping_uuid());
                    Vec::new()
                }
                ("pvs", _) => print(PV_UUID),
                ("vgs", _) => print(VG_UUID),
                ("lvs", _) => print(LV_UUID),
                ("blkid", _) => format!("{FS_UUID}\n").into_bytes(),
                ("vgchange", _) => {
                    world.deactivate();
                    Vec::new()
                }
                _ => Vec::new(),
            }
        })
    }

    fn connect(
        &mut self,
        step: &PlannedStep,
        identifier: &str,
        _executed: &str,
    ) -> Result<(), ExecError> {
        let device = step.device().unwrap().to_string();
        self.call(format!("connect {device} {identifier}"), |world| {
            world.connect(identifier);
            Vec::new()
        })
        .map(drop)
    }

    fn step(&mut self, step: &PlannedStep) -> Result<(), ExecError> {
        let line = match step {
            PlannedStep::ModprobeNbd => "modprobe nbd".to_string(),
            PlannedStep::MountXfs { device, mountpoint } => format!("mount {device} {mountpoint}"),
            PlannedStep::VerifyMountDevice {
                mountpoint,
                nbd_device,
            } => format!("verify-mount {mountpoint} {nbd_device}"),
            PlannedStep::WriteSentinel {
                mountpoint,
                volume_uuid,
            } => format!("sentinel {mountpoint} {volume_uuid}"),
            PlannedStep::Umount { mountpoint } => format!("umount {mountpoint}"),
            PlannedStep::NbdDisconnect { device } => format!("disconnect {device}"),
            other => panic!("a provisioning run has no step {other}"),
        };
        let step = step.clone();
        self.call(line, move |world| {
            match step {
                // The module creates its devices when it is loaded, and a
                // loaded one changes nothing.
                PlannedStep::ModprobeNbd => {
                    let devices = ["nbd0", "nbd1"];
                    let loaded = devices
                        .iter()
                        .any(|device| world.exists(&format!("sys/block/{device}")));
                    for device in devices.iter().filter(|_| !loaded) {
                        std::fs::create_dir_all(world.path(&format!("sys/block/{device}/holders")))
                            .unwrap();
                        world.write(&format!("sys/block/{device}/size"), "0\n");
                    }
                }
                PlannedStep::MountXfs { .. } => world.write("fake/mounted", "device\n"),
                PlannedStep::Umount { .. } => {
                    std::fs::remove_file(world.path("fake/mounted")).unwrap()
                }
                PlannedStep::NbdDisconnect { .. } => {
                    for attribute in ["pid", "backend"] {
                        std::fs::remove_file(world.path(&format!("sys/block/nbd0/{attribute}")))
                            .unwrap();
                    }
                    world.write("sys/block/nbd0/size", "0\n");
                }
                _ => {}
            }
            Vec::new()
        })
        .map(drop)
    }

    fn allocate(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
        let device = ["/dev/nbd0", "/dev/nbd1"]
            .into_iter()
            .find(|device| !reserved.contains(*device))
            .ok_or(ExecError::NoFreeDevice)?;
        self.call(format!("allocate {device}"), |_| Vec::new())?;
        Ok(device.to_string())
    }

    fn mounted(&self, _mountpoint: &str, _device: &str) -> io::Result<Mounted> {
        Ok(
            match std::fs::read_to_string(self.world.path("fake/mounted")).as_deref() {
                Err(_) => Mounted::Nothing,
                Ok("device\n") => Mounted::OnDevice,
                Ok(_) => Mounted::Other,
            },
        )
    }
}

/// A clock that no wait of these tests needs: a disconnect here is gone
/// from the device at once.
struct NoWait;

impl Clock for NoWait {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&mut self, duration: Duration) {
        panic!("a run slept {duration:?}");
    }
}

fn provision_on(host: &mut FakeHost<'_>) -> Result<Provisioned, ProvisionError> {
    provision_with(host, &request("demo"))
}

fn provision_with(
    host: &mut FakeHost<'_>,
    request: &ProvisionRequest,
) -> Result<Provisioned, ProvisionError> {
    let layout = host.world.layout();
    run(&layout, host, &mut NoWait, request, &BTreeMap::new(), false)
}

fn expected_configuration() -> String {
    finished("demo").attach_configuration().unwrap()
}

/// The whole of a run that nothing stops: its commands in order, the
/// attach configuration it leaves, and nothing else.
#[test]
fn a_new_volume_is_provisioned_in_one_run() {
    let world = World::new();
    let mut host = FakeHost::new(&world);
    let done = provision_on(&mut host).unwrap();
    assert_eq!(
        done,
        Provisioned {
            volume: "demo".into(),
            attach_config: "/etc/maki/attach/demo.toml".into(),
            mountpoint: "/srv/demo".into(),
            lv_path: "/dev/vg_maki_demo/data".into(),
        }
    );
    assert_eq!(
        host.calls(),
        [
            "vgs --readonly --noheadings -o vg_name",
            "maki volume inspect /etc/maki/volumes/demo.toml",
            "systemctl show --property ActiveState --value maki@demo.service",
            "modprobe nbd",
            "allocate /dev/nbd0",
            "systemctl start maki@demo.service",
            &format!("connect /dev/nbd0 {CONNECTION}"),
            "wipefs --no-act --noheadings --output TYPE /dev/nbd0",
            "pvcreate --devices /dev/nbd0 /dev/nbd0",
            "vgcreate --devices /dev/nbd0 --setautoactivation n vg_maki_demo /dev/nbd0",
            "lvcreate --devices /dev/nbd0 --type linear -l 100%FREE -n data vg_maki_demo",
            "pvs --readonly --devices /dev/nbd0 --noheadings -o pv_uuid /dev/nbd0",
            "vgs --readonly --devices /dev/nbd0 --noheadings -o vg_uuid vg_maki_demo",
            "lvs --readonly --devices /dev/nbd0 --noheadings -o lv_uuid vg_maki_demo/data",
            "mkfs.xfs /dev/dm-0",
            "blkid --probe --cache-file /dev/null --match-tag UUID --output value /dev/dm-0",
            "mount /dev/dm-0 /srv/demo",
            "verify-mount /srv/demo /dev/nbd0",
            &format!("sentinel /srv/demo {VOLUME_UUID}"),
            "umount /srv/demo",
            "vgs --readonly --devices /dev/nbd0 --noheadings -o vg_uuid vg_maki_demo",
            "vgchange --devices /dev/nbd0 -an vg_maki_demo",
            "disconnect /dev/nbd0",
            "systemctl stop maki@demo.service",
        ]
    );
    world.assert_released();
    let config = world.path("etc/maki/attach/demo.toml");
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        expected_configuration()
    );
    let metadata = std::fs::metadata(&config).unwrap();
    assert_eq!((metadata.mode() & 0o7777, metadata.nlink()), (0o600, 1));
    assert_eq!(
        std::fs::metadata(world.path("srv/demo")).unwrap().mode() & 0o7777,
        0o700
    );
    // Neither the record nor a staged file is left.
    let mut left: Vec<_> = std::fs::read_dir(world.path("etc/maki/attach"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["demo.toml"]);

    // The volume is provisioned: a second run refuses, and changes nothing.
    let mut again = FakeHost::new(&world);
    let error = provision_on(&mut again).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Refused(reason) if reason.contains("already exists")),
        "{error}"
    );
    assert!(again.calls().is_empty(), "{:?}", again.calls());
}

/// What a finished run prints is three whole lines, the last one the
/// command that starts the volume: a continued string literal once left the
/// second and third 21 columns in.
#[test]
fn a_finished_run_is_summarized_in_three_lines() {
    let done = Provisioned {
        volume: "demo".into(),
        attach_config: "/etc/maki/attach/demo.toml".into(),
        mountpoint: "/srv/demo".into(),
        lv_path: "/dev/vg_maki_demo/data".into(),
    };
    assert_eq!(
        done.summary(),
        "provisioned volume demo: XFS on /dev/vg_maki_demo/data, for /srv/demo\n\
         created /etc/maki/attach/demo.toml\n\
         next, start it: systemctl start maki-workload@demo.target\n"
    );
    assert_eq!(
        done.summary().lines().collect::<Vec<_>>(),
        [
            "provisioned volume demo: XFS on /dev/vg_maki_demo/data, for /srv/demo",
            "created /etc/maki/attach/demo.toml",
            "next, start it: systemctl start maki-workload@demo.target",
        ]
    );
}

/// The options reach the commands: a named device is not allocated, a
/// named UUID not read, and a size is the logical volume's.
#[test]
fn the_options_select_the_device_the_uuid_and_the_size() {
    let world = World::new();
    let mut host = FakeHost::new(&world);
    let mut request = request("demo");
    request.nbd_device = Some(DEVICE.into());
    request.volume_uuid = Some(VOLUME_UUID.into());
    request.lv_bytes = Some(6 << 30);
    provision_with(&mut host, &request).unwrap();
    assert!(!host.called("maki volume inspect") && !host.called("allocate"));
    assert!(host
        .called("lvcreate --devices /dev/nbd0 --type linear -L 6442450944b -n data vg_maki_demo"));
    assert_eq!(
        world.read("etc/maki/attach/demo.toml"),
        expected_configuration()
    );
}

/// Every refusal of a new run comes before the daemon is started, the
/// export connected or the record written.
#[test]
fn a_new_run_refuses_what_is_in_use_before_it_changes_the_host() {
    let cases: Vec<(&str, Prepare, &str)> = vec![
        (
            "attach configuration",
            Box::new(|world| world.write("etc/maki/attach/demo.toml", "")),
            "/etc/maki/attach/demo.toml already exists",
        ),
        (
            "a dangling link at the configuration's name",
            Box::new(|world| symlink("/nowhere", world.path("etc/maki/attach/demo.toml")).unwrap()),
            "/etc/maki/attach/demo.toml already exists",
        ),
        (
            "VG name",
            Box::new(|world| world.write("fake/vgs", "  vg_host\n  vg_maki_demo\n")),
            "volume group vg_maki_demo already exists",
        ),
        (
            "LV path",
            Box::new(|world| {
                std::fs::create_dir_all(world.path("dev/vg_maki_demo")).unwrap();
                symlink("/nowhere", world.path("dev/vg_maki_demo/data")).unwrap();
            }),
            "/dev/vg_maki_demo/data already exists",
        ),
        (
            "used mountpoint",
            Box::new(|world| {
                std::fs::create_dir(world.path("srv/demo")).unwrap();
                world.chmod("srv/demo", 0o700);
                world.write("srv/demo/data", "");
            }),
            "/srv/demo exists and is not an empty",
        ),
        (
            "mountpoint others can write to",
            Box::new(|world| {
                std::fs::create_dir(world.path("srv/demo")).unwrap();
                world.chmod("srv/demo", 0o777);
            }),
            "/srv/demo exists and is not an empty",
        ),
        (
            "mountpoint link",
            Box::new(|world| symlink("/etc", world.path("srv/demo")).unwrap()),
            "/srv/demo exists and is not an empty",
        ),
        (
            "mounted mountpoint",
            Box::new(|world| {
                std::fs::create_dir(world.path("srv/demo")).unwrap();
                world.chmod("srv/demo", 0o700);
                world.write("fake/mounted", "other\n");
            }),
            "/srv/demo exists and is not an empty",
        ),
        (
            "an ancestor of the mountpoint that others can write to",
            Box::new(|world| world.chmod("srv", 0o775)),
            "/srv is writable by group or others",
        ),
        (
            "an ancestor of the mountpoint that is a link",
            Box::new(|world| {
                std::fs::remove_dir(world.path("srv")).unwrap();
                symlink(world.path("etc"), world.path("srv")).unwrap();
            }),
            "/srv is a symbolic link",
        ),
        (
            "an ancestor of the mountpoint that is a file",
            Box::new(|world| {
                std::fs::remove_dir(world.path("srv")).unwrap();
                world.write("srv", "");
            }),
            "/srv is not a directory",
        ),
        (
            "the earlier procedure's record",
            Box::new(|world| world.write("etc/maki/attach/demo.bootstrap", "volume=demo\n")),
            "earlier releases documented",
        ),
    ];
    for (what, prepare, expected) in cases {
        let world = World::new();
        prepare(&world);
        let mounted = world.exists("fake/mounted");
        let mut host = FakeHost::new(&world);
        let error = provision_on(&mut host).unwrap_err();
        assert!(
            matches!(&error, ProvisionError::Refused(reason) if reason.contains(expected)),
            "{what}: {error}"
        );
        for change in ["systemctl", "connect", "pvcreate", "modprobe", "allocate"] {
            assert!(!host.called(change), "{what}: {:?}", host.calls());
        }
        assert!(world.record().is_none(), "{what}: a record was written");
        assert_eq!(world.exists("fake/mounted"), mounted, "{what}");
    }

    // A query that fails proves nothing unused.
    for (failing, expected) in [
        ("vgs --readonly --noheadings -o vg_name", "vgs"),
        ("maki volume inspect", "maki volume inspect"),
        ("allocate", "allocate"),
    ] {
        let world = World::new();
        let mut host = FakeHost::failing(&world, &[failing]);
        let error = provision_on(&mut host).unwrap_err();
        assert!(
            matches!(&error, ProvisionError::Refused(reason) if reason.contains(expected)),
            "{failing}: {error}"
        );
        assert!(
            !host.called("systemctl start") && world.record().is_none(),
            "{failing}"
        );
    }

    // The daemon of a new volume is not running. One that is serves
    // something else, and the end of a run would stop it.
    for state in ["", "activating", "deactivating", "reloading"] {
        let world = World::new();
        world.write("fake/daemon", state);
        let mut host = FakeHost::new(&world);
        let error = provision_on(&mut host).unwrap_err();
        let shown = if state.is_empty() { "active" } else { state };
        assert!(
            matches!(&error, ProvisionError::Refused(reason)
                if reason.contains(&format!("maki@demo.service is {shown}"))),
            "{state}: {error}"
        );
        for change in ["systemctl st", "connect", "modprobe", "allocate"] {
            assert!(!host.called(change), "{state}: {:?}", host.calls());
        }
        assert!(
            world.exists("fake/daemon"),
            "{state}: the daemon was stopped"
        );
        assert!(world.record().is_none(), "{state}");
    }
    // A unit that failed earlier is started again; a state that cannot be
    // read proves nothing.
    let world = World::new();
    world.write("fake/daemon", "failed");
    provision_on(&mut FakeHost::new(&world)).unwrap();
    let world = World::new();
    let mut host = FakeHost::failing(&world, &["systemctl show"]);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Refused(reason) if reason.contains("systemctl show")),
        "{error}"
    );
    assert!(!host.called("systemctl start") && world.record().is_none());

    // A volume with an attach record is attached, or was.
    let world = World::new();
    let mut host = FakeHost::new(&world);
    let layout = world.layout();
    let error = run(
        &layout,
        &mut host,
        &mut NoWait,
        &request("demo"),
        &BTreeMap::new(),
        true,
    )
    .unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Refused(reason) if reason.contains("has an attach record")),
        "{error}"
    );
    assert!(host.calls().is_empty());
}

/// `maki volume inspect` of a volume that does not exist prints no UUID,
/// and whatever it prints instead is not taken for one.
#[test]
fn a_volume_without_a_uuid_is_not_provisioned() {
    let world = World::new();
    let mut host = FakeHost::new(&world);
    host.fail.push("maki volume inspect");
    let error = provision_on(&mut host).unwrap_err();
    assert!(matches!(error, ProvisionError::Refused(_)), "{error}");

    struct NoUuid<'a>(FakeHost<'a>);
    impl Host for NoUuid<'_> {
        fn run(&mut self, command: &Invocation, timeout: Duration) -> Result<Vec<u8>, ExecError> {
            let output = self.0.run(command, timeout)?;
            Ok(match command.name() {
                "maki" => b"volume: demo\nuuid: not-a-uuid\n uuid: 0f7c\n".to_vec(),
                _ => output,
            })
        }
        fn connect(
            &mut self,
            step: &PlannedStep,
            id: &str,
            executed: &str,
        ) -> Result<(), ExecError> {
            self.0.connect(step, id, executed)
        }
        fn step(&mut self, step: &PlannedStep) -> Result<(), ExecError> {
            self.0.step(step)
        }
        fn allocate(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
            self.0.allocate(reserved)
        }
        fn mounted(&self, mountpoint: &str, device: &str) -> io::Result<Mounted> {
            self.0.mounted(mountpoint, device)
        }
    }
    let world = World::new();
    let mut host = NoUuid(FakeHost::new(&world));
    let layout = world.layout();
    let error = run(
        &layout,
        &mut host,
        &mut NoWait,
        &request("demo"),
        &BTreeMap::new(),
        false,
    )
    .unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Refused(reason) if reason.contains("printed no volume UUID")),
        "{error}"
    );
    assert!(!host.0.called("systemctl") && world.record().is_none());
}

/// A device the operator names must be free, and one another volume's
/// attach record names is never allocated.
#[test]
fn only_a_free_device_no_attach_record_names_is_used() {
    let pinned = || {
        let mut request = request("demo");
        request.nbd_device = Some(DEVICE.into());
        request
    };
    let reserved = BTreeMap::from([(DEVICE.to_string(), "db".to_string())]);
    let cases: Vec<(&str, Prepare, bool, &str)> = vec![
        (
            "connected",
            Box::new(|world| world.connect("maki-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c")),
            false,
            "already connected",
        ),
        (
            "held",
            Box::new(|world| {
                std::fs::create_dir(world.path("sys/block/nbd0/holders/dm-7")).unwrap()
            }),
            false,
            "has holders",
        ),
        (
            "missing",
            Box::new(|world| std::fs::remove_dir_all(world.path("sys/block/nbd0")).unwrap()),
            false,
            "does not exist",
        ),
        (
            "recorded",
            Box::new(|_| {}),
            true,
            "attach record of volume db",
        ),
    ];
    for (what, prepare, recorded, expected) in cases {
        let world = World::new();
        prepare(&world);
        let mut host = FakeHost::new(&world);
        let layout = world.layout();
        let none = BTreeMap::new();
        let error = run(
            &layout,
            &mut host,
            &mut NoWait,
            &pinned(),
            if recorded { &reserved } else { &none },
            false,
        )
        .unwrap_err();
        assert!(
            matches!(&error, ProvisionError::Refused(reason) if reason.contains(expected)),
            "{what}: {error}"
        );
        assert!(
            !host.called("systemctl start") && world.record().is_none(),
            "{what}"
        );
    }

    // Allocation leaves a recorded device out.
    let world = World::new();
    let mut host = FakeHost::new(&world);
    let layout = world.layout();
    let error = run(
        &layout,
        &mut host,
        &mut NoWait,
        &request("demo"),
        &reserved,
        false,
    );
    assert!(host.called("allocate /dev/nbd1"), "{:?}", host.calls());
    // The fake connects nbd0 only; what matters is the device that was asked for.
    assert!(host.called("connect /dev/nbd1"), "{error:?}");
}

/// A run that a failed command stops releases the export at once and says
/// whether the export was written to. Nothing of it is left but, once it
/// reached `pvcreate`, what it wrote.
#[test]
fn a_run_that_stops_releases_the_export_and_removes_its_record() {
    for (failing, wrote, expected) in [
        (
            "systemctl start",
            false,
            "systemctl start maki@demo.service",
        ),
        ("connect", false, "connect /dev/nbd0"),
        ("wipefs", false, "wipefs"),
        ("pvcreate", true, "pvcreate"),
        ("vgcreate", true, "vgcreate"),
        ("lvcreate", true, "lvcreate"),
        ("pvs", true, "pv_uuid"),
        ("lvs", true, "lv_uuid"),
        ("mkfs.xfs", true, "mkfs.xfs /dev/dm-0"),
        ("blkid", true, "blkid"),
        ("mount", true, "mount /dev/dm-0 /srv/demo"),
        ("verify-mount", true, "verify-mount"),
        ("sentinel", true, "sentinel"),
    ] {
        let world = World::new();
        let mut host = FakeHost::failing(&world, &[failing]);
        let error = provision_on(&mut host).unwrap_err();
        match &error {
            ProvisionError::Released {
                cause,
                wrote: written,
                unit,
            } => {
                assert!(cause.contains(expected), "{failing}: {cause}");
                assert_eq!(*written, wrote, "{failing}");
                assert_eq!(unit, "maki@demo.service");
            }
            other => panic!("{failing}: {other}"),
        }
        let message = error.to_string();
        let advice = if wrote {
            "recreate the volume"
        } else {
            "Nothing was written to the export"
        };
        assert!(message.contains(advice), "{failing}: {message}");
        world.assert_released();
        assert!(world.record().is_none(), "{failing}: the record is left");
        assert!(!world.exists("etc/maki/attach/demo.toml"), "{failing}");
        // The release in order: unmount, deactivate, disconnect, stop.
        let programs = host.programs();
        let position = |program: &str| programs.iter().rposition(|name| name == program);
        let stop = position("systemctl").unwrap();
        assert_eq!(stop, programs.len() - 1, "{failing}: {programs:?}");
        for earlier in ["umount", "vgchange", "disconnect"] {
            if let Some(at) = position(earlier) {
                assert!(at < stop, "{failing}: {programs:?}");
            }
        }
        if let (Some(unmount), Some(deactivate)) = (position("umount"), position("vgchange")) {
            assert!(unmount < deactivate, "{failing}: {programs:?}");
        }
        if let (Some(deactivate), Some(disconnect)) = (position("vgchange"), position("disconnect"))
        {
            assert!(deactivate < disconnect, "{failing}: {programs:?}");
        }
        // After the failed command nothing more was created.
        let failed = host
            .calls()
            .iter()
            .position(|call| call.starts_with(failing))
            .unwrap();
        for created in ["pvcreate", "vgcreate", "lvcreate", "mkfs.xfs", "sentinel"] {
            assert!(
                !programs[failed + 1..]
                    .iter()
                    .any(|program| program == created),
                "{failing}: {programs:?}"
            );
        }
    }
}

/// The export's size is known before the first write, and so is whether
/// the logical volume fits on it and is large enough for XFS: a run that
/// would fail at `lvcreate` or `mkfs.xfs` stops while the volume is still
/// new and need not be created again.
#[test]
fn what_cannot_fit_is_refused_before_the_export_is_written() {
    let cases: [(&str, u64, Option<u64>, &str); 4] = [
        (
            "a logical volume larger than the export",
            8 << 30,
            Some(9 << 30),
            "--size-bytes 9663676416 is more than",
        ),
        (
            // The physical volume's metadata takes room too.
            "a logical volume the size of the export",
            8 << 30,
            Some(8 << 30),
            "--size-bytes 8589934592 is more than",
        ),
        (
            "a logical volume too small for XFS",
            8 << 30,
            Some(128 << 20),
            "smaller than the 300 MiB",
        ),
        (
            "an export too small for XFS",
            300 << 20,
            None,
            "smaller than the 300 MiB",
        ),
    ];
    for (what, export, lv_bytes, expected) in cases {
        let world = World::new();
        world.write("fake/sectors", &format!("{}\n", export / 512));
        let mut host = FakeHost::new(&world);
        let mut request = request("demo");
        request.lv_bytes = lv_bytes;
        let error = provision_with(&mut host, &request).unwrap_err();
        assert!(
            matches!(&error, ProvisionError::Released { cause, wrote: false, .. }
                if cause.contains(expected)),
            "{what}: {error}"
        );
        for write in ["wipefs", "pvcreate", "vgcreate", "lvcreate", "mkfs.xfs"] {
            assert!(!host.called(write), "{what}: {:?}", host.calls());
        }
        world.assert_released();
        assert!(world.record().is_none(), "{what}");
    }

    // The largest logical volume an export gives, and the smallest XFS.
    for (export, lv_bytes) in [
        (8u64 << 30, Some((8u64 << 30) - (4 << 20))),
        (304 << 20, None),
        (8 << 30, Some(300 << 20)),
    ] {
        let world = World::new();
        world.write("fake/sectors", &format!("{}\n", export / 512));
        let mut request = request("demo");
        request.lv_bytes = lv_bytes;
        provision_with(&mut FakeHost::new(&world), &request)
            .unwrap_or_else(|error| panic!("{export} {lv_bytes:?}: {error}"));
    }
}

/// An export that holds a signature is not a new volume's: nothing is
/// written to it, and it is released.
#[test]
fn an_export_that_holds_a_signature_is_never_written_to() {
    let world = World::new();
    world.write("fake/signatures", "xfs\n");
    let mut host = FakeHost::new(&world);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Released { cause, wrote: false, .. }
            if cause.contains("already holds a signature (xfs)")),
        "{error}"
    );
    for write in ["pvcreate", "vgcreate", "lvcreate", "mkfs.xfs", "mount"] {
        assert!(!host.called(write), "{:?}", host.calls());
    }
    world.assert_released();
    assert!(world.record().is_none());
}

/// Immediately before the filesystem is created the logical volume must be
/// the mapping of the VG and LV the run just read, on the run's device
/// alone, and the device must still show the run's connection and size.
#[test]
fn the_filesystem_is_created_only_on_the_runs_own_mapping() {
    let cases: Vec<(&str, &'static str, Tamper<'static>, &str)> = vec![
        (
            "another mapping's UUID",
            "lvcreate",
            Box::new(|world| world.write("sys/class/block/dm-0/dm/uuid", "LVM-another\n")),
            "is not the mapping of the VG and LV this run created",
        ),
        (
            "a second backing device",
            "lvcreate",
            Box::new(|world| {
                std::fs::create_dir(world.path("sys/class/block/dm-0/slaves/sda")).unwrap()
            }),
            "does not map /dev/nbd0 alone",
        ),
        (
            "no device-mapper device",
            "lvcreate",
            Box::new(|world| {
                std::fs::remove_file(world.path("dev/vg_maki_demo/data")).unwrap();
                world.write("dev/sda", "");
                symlink("../sda", world.path("dev/vg_maki_demo/data")).unwrap();
            }),
            "is not a device-mapper device",
        ),
        (
            "a changed export size",
            "lvs",
            Box::new(|world| world.write("sys/block/nbd0/size", "4096\n")),
            "is not the export size this run recorded",
        ),
        (
            "another connection",
            "lvs",
            Box::new(|world| world.write("sys/block/nbd0/backend", "maki-provision-other\n")),
            "connected under another identifier",
        ),
    ];
    for (what, after, tamper, expected) in cases {
        let world = World::new();
        let mut host = FakeHost::new(&world);
        host.after.push((after, tamper));
        let error = provision_on(&mut host).unwrap_err().to_string();
        assert!(error.contains(expected), "{what}: {error}");
        assert!(!host.called("mkfs.xfs"), "{what}: {:?}", host.calls());
        assert!(!host.called("mount"), "{what}: {:?}", host.calls());
    }
}

/// Each command that writes to the export is preceded by a look at the
/// connection: a device that shows another one is not written to again.
#[test]
fn a_changed_connection_stops_the_run_before_the_next_write() {
    for (after, never) in [("pvcreate", "vgcreate"), ("vgcreate", "lvcreate")] {
        let world = World::new();
        let mut host = FakeHost::new(&world);
        host.after.push((
            after,
            Box::new(|world| world.write("sys/block/nbd0/backend", "maki-provision-other\n")),
        ));
        let error = provision_on(&mut host).unwrap_err();
        // Nothing is released for a connection that is not the run's.
        assert!(
            matches!(&error, ProvisionError::Kept { cause: Some(cause), release, .. }
                if cause.contains("another identifier") && release.contains("another identifier")),
            "{after}: {error}"
        );
        assert!(!host.called(never), "{after}: {:?}", host.calls());
        assert!(!host.called("disconnect") && !host.called("systemctl stop"));
        assert!(world.record().unwrap().wrote, "{after}: the record is kept");
    }
}

/// A run that cannot release keeps its record, with what it had read, and
/// the same command then continues from the record: it creates nothing,
/// releases, and keeps the layout only if the record names all of it.
#[test]
fn a_run_that_cannot_release_is_continued_from_its_record() {
    // The layout is complete; the deactivation fails once.
    let world = World::new();
    let mut host = FakeHost::failing(&world, &["vgchange"]);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Kept { cause: None, release, record }
            if release.contains("vgchange") && record == "/etc/maki/attach/demo.provision"),
        "{error}"
    );
    assert!(
        error.to_string().contains("run the same command again"),
        "{error}"
    );
    assert_eq!(world.record().unwrap(), finished("demo"));
    assert!(!host.called("disconnect") && !host.called("systemctl stop"));
    assert!(!world.exists("etc/maki/attach/demo.toml"));

    let mut again = FakeHost::new(&world);
    provision_on(&mut again).unwrap();
    assert_eq!(
        again.calls(),
        [
            "modprobe nbd",
            "vgs --readonly --devices /dev/nbd0 --noheadings -o vg_uuid vg_maki_demo",
            "vgchange --devices /dev/nbd0 -an vg_maki_demo",
            "disconnect /dev/nbd0",
            "systemctl stop maki@demo.service",
        ]
    );
    world.assert_released();
    assert!(world.record().is_none());
    assert_eq!(
        world.read("etc/maki/attach/demo.toml"),
        expected_configuration()
    );

    // The filesystem's creation failed, and then the disconnect: the next
    // run releases what is left and gives the layout up.
    let world = World::new();
    let mut host = FakeHost::failing(&world, &["mkfs.xfs", "disconnect"]);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Kept { cause: Some(cause), release, .. }
            if cause.contains("mkfs.xfs") && release.contains("disconnect")),
        "{error}"
    );
    let record = world.record().unwrap();
    assert_eq!(
        (
            record.vg_uuid.as_deref(),
            record.fs_uuid.as_deref(),
            record.sentinel
        ),
        (Some(VG_UUID), None, false)
    );
    let mut again = FakeHost::new(&world);
    let error = provision_on(&mut again).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Released { cause, wrote: true, .. }
            if cause.contains("stopped before the layout was complete")),
        "{error}"
    );
    assert_eq!(
        again.calls(),
        [
            "modprobe nbd",
            "disconnect /dev/nbd0",
            "systemctl stop maki@demo.service"
        ]
    );
    world.assert_released();
    assert!(world.record().is_none() && !world.exists("etc/maki/attach/demo.toml"));
}

/// A run that was killed left only its record. Whatever the record names
/// decides: the host is not searched for a layout.
#[test]
fn a_killed_run_is_continued_from_what_its_record_names() {
    // Killed while the filesystem was mounted for its sentinel.
    let world = World::new();
    let mut record = finished("demo");
    record.sentinel = false;
    world.store(&record);
    world.connect(CONNECTION);
    world.activate(&mapping_uuid());
    world.write("fake/daemon", "");
    world.write("fake/mounted", "device\n");
    let mut host = FakeHost::new(&world);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(error, ProvisionError::Released { wrote: true, .. }),
        "{error}"
    );
    assert_eq!(
        host.programs(),
        [
            "modprobe",
            "umount",
            "vgs",
            "vgchange",
            "disconnect",
            "systemctl"
        ]
    );
    world.assert_released();

    // Killed after the sentinel, and the host restarted since: nothing is
    // connected or mapped any more, the layout is complete, and until the
    // run loads the nbd module the host has no NBD device to look at.
    let world = World::new();
    world.store(&finished("demo"));
    world.write(
        "proc/sys/kernel/random/boot_id",
        "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee\n",
    );
    for device in ["nbd0", "nbd1"] {
        std::fs::remove_dir_all(world.path(&format!("sys/block/{device}"))).unwrap();
    }
    let mut host = FakeHost::new(&world);
    provision_on(&mut host).unwrap();
    assert_eq!(
        host.calls(),
        ["modprobe nbd", "systemctl stop maki@demo.service"]
    );
    assert_eq!(
        world.read("etc/maki/attach/demo.toml"),
        expected_configuration()
    );
    assert!(world.record().is_none());

    // Killed between the configuration and the record's removal: the
    // configuration an earlier run of this record wrote is kept.
    let world = World::new();
    world.store(&finished("demo"));
    world.write("etc/maki/attach/demo.toml", &expected_configuration());
    world.chmod("etc/maki/attach/demo.toml", 0o600);
    // A staged file is never read.
    world.write("etc/maki/attach/demo.toml.next", "torn");
    world.write("etc/maki/attach/demo.provision.next", "torn");
    let mut host = FakeHost::new(&world);
    provision_on(&mut host).unwrap();
    assert!(world.record().is_none());
    assert!(!world.exists("etc/maki/attach/demo.toml.next"));
    assert!(!world.exists("etc/maki/attach/demo.provision.next"));

    // Any other configuration under that name is not replaced.
    let world = World::new();
    world.store(&finished("demo"));
    world.write("etc/maki/attach/demo.toml", "volume_uuid = \"other\"\n");
    world.chmod("etc/maki/attach/demo.toml", 0o600);
    let mut host = FakeHost::new(&world);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Kept { cause: None, release, .. }
            if release.contains("is not the configuration this run writes")),
        "{error}"
    );
    assert_eq!(
        world.read("etc/maki/attach/demo.toml"),
        "volume_uuid = \"other\"\n"
    );
    assert_eq!(world.record().unwrap(), finished("demo"));
}

/// Nothing is deactivated, disconnected or stopped for a device whose
/// ownership the record does not show.
#[test]
fn a_continued_run_releases_only_what_is_shown_to_be_its_own() {
    let cases: Vec<(&str, Prepare, &str)> = vec![
        (
            "another connection, as after a restart and another volume's attach",
            Box::new(|world| world.connect("maki-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c")),
            "connected under another identifier",
        ),
        (
            "a holder that is no mapping of the VG",
            Box::new(|world| {
                world.connect(CONNECTION);
                world.activate("LVM-another");
            }),
            "dm-0 holds /dev/nbd0 and is not a mapping of the volume group vg_maki_demo",
        ),
        (
            "a changed size",
            Box::new(|world| {
                world.connect(CONNECTION);
                world.activate(&mapping_uuid());
                world.write("sys/block/nbd0/size", "4096\n");
            }),
            "is not the export size this run recorded",
        ),
        (
            "a holder on a device that shows no connection",
            Box::new(|world| world.activate(&mapping_uuid())),
            "no longer shows this run's connection",
        ),
        (
            "another filesystem on the mountpoint",
            Box::new(|world| {
                world.connect(CONNECTION);
                world.write("fake/mounted", "other\n");
            }),
            "/srv/demo holds a mount that is not this run's filesystem",
        ),
    ];
    for (what, prepare, expected) in cases {
        let world = World::new();
        world.store(&finished("demo"));
        world.write("fake/daemon", "");
        prepare(&world);
        let mut host = FakeHost::new(&world);
        let error = provision_on(&mut host).unwrap_err();
        assert!(
            matches!(&error, ProvisionError::Kept { release, .. } if release.contains(expected)),
            "{what}: {error}"
        );
        for change in ["umount", "vgchange", "disconnect", "systemctl"] {
            assert!(!host.called(change), "{what}: {:?}", host.calls());
        }
        assert_eq!(world.record().unwrap(), finished("demo"), "{what}");
        assert!(
            world.exists("fake/daemon"),
            "{what}: the daemon was stopped"
        );
    }

    // The VG on the device is not the one the record names.
    let world = World::new();
    let mut record = finished("demo");
    record.vg_uuid = Some("OtHeRv-1111-2222-3333-4444-5555-OtHeRv".into());
    world.store(&record);
    world.connect(CONNECTION);
    world.activate(&mapping_uuid());
    let mut host = FakeHost::new(&world);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("is not the one this run created"),
        "{error}"
    );
    assert!(!host.called("vgchange") && !host.called("disconnect"));
}

/// A continued run that cannot load the module has looked at nothing: it
/// keeps the record for the next run.
#[test]
fn a_continued_run_that_cannot_load_the_module_keeps_its_record() {
    let world = World::new();
    provision_on(&mut FakeHost::failing(&world, &["vgchange"])).unwrap_err();
    let record = world.record().unwrap();
    let mut host = FakeHost::failing(&world, &["modprobe"]);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Kept { cause: None, release, .. }
            if release.contains("modprobe")),
        "{error}"
    );
    assert_eq!(host.calls(), ["modprobe nbd"]);
    assert_eq!(world.record().unwrap(), record);
}

/// A run killed between linking its first record and removing the staged
/// name leaves the record with two names. That is the run's own doing and
/// the record is whole: the next run removes the staged name and continues,
/// where any other second name is refused.
#[test]
fn a_record_whose_first_publication_was_cut_is_continued_from() {
    let world = World::new();
    let record = Record::new(
        &request("demo"),
        VOLUME_UUID.into(),
        DEVICE.into(),
        NONCE,
        BOOT_ID.into(),
    );
    world.store(&record);
    std::fs::hard_link(
        world.path("etc/maki/attach/demo.provision"),
        world.path("etc/maki/attach/demo.provision.next"),
    )
    .unwrap();
    let mut host = FakeHost::new(&world);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(error, ProvisionError::Released { wrote: false, .. }),
        "{error}"
    );
    for change in ["connect", "pvcreate", "systemctl start"] {
        assert!(!host.called(change), "{:?}", host.calls());
    }
    assert!(world.record().is_none());
    assert!(!world.exists("etc/maki/attach/demo.provision.next"));
}

/// A record that is not what a run wrote, or that another command line
/// made, is not acted on: the run changes nothing and says so.
#[test]
fn a_record_that_cannot_be_continued_from_changes_nothing() {
    let cases: Vec<(&str, Prepare, &str)> = vec![
        (
            "cut short",
            Box::new(|world| {
                let bytes = finished("demo").encode();
                std::fs::write(
                    world.path("etc/maki/attach/demo.provision"),
                    &bytes[..bytes.len() / 2],
                )
                .unwrap();
                world.chmod("etc/maki/attach/demo.provision", 0o600);
            }),
            "it is not a record this helper wrote",
        ),
        (
            "empty",
            Box::new(|world| {
                world.write("etc/maki/attach/demo.provision", "");
                world.chmod("etc/maki/attach/demo.provision", 0o600);
            }),
            "it is not a record this helper wrote",
        ),
        (
            "readable by others",
            Box::new(|world| {
                world.store(&finished("demo"));
                world.chmod("etc/maki/attach/demo.provision", 0o644);
            }),
            "not a regular file of root with mode 0600",
        ),
        (
            "a link",
            Box::new(|world| {
                world.store(&finished("demo"));
                std::fs::rename(
                    world.path("etc/maki/attach/demo.provision"),
                    world.path("etc/maki/attach/elsewhere"),
                )
                .unwrap();
                symlink("elsewhere", world.path("etc/maki/attach/demo.provision")).unwrap();
            }),
            "it is a symbolic link",
        ),
        (
            "a second name",
            Box::new(|world| {
                world.store(&finished("demo"));
                std::fs::hard_link(
                    world.path("etc/maki/attach/demo.provision"),
                    world.path("etc/maki/attach/copy"),
                )
                .unwrap();
            }),
            "one name",
        ),
        (
            "another volume's",
            Box::new(|world| {
                let mut record = finished("demo");
                record.volume = "other".into();
                world.store(&record);
            }),
            "it is the record of volume \"other\"",
        ),
    ];
    for (what, prepare, expected) in cases {
        let world = World::new();
        prepare(&world);
        world.connect(CONNECTION);
        world.activate(&mapping_uuid());
        let before = std::fs::read(world.path("etc/maki/attach/demo.provision")).ok();
        let mut host = FakeHost::new(&world);
        let error = provision_on(&mut host).unwrap_err();
        assert!(
            matches!(&error, ProvisionError::Refused(reason)
                if reason.contains(expected) && reason.contains("Leave it and the host as they are")),
            "{what}: {error}"
        );
        assert!(host.calls().is_empty(), "{what}: {:?}", host.calls());
        assert_eq!(
            std::fs::read(world.path("etc/maki/attach/demo.provision")).ok(),
            before,
            "{what}"
        );
    }

    // The options of the run that made the record.
    let world = World::new();
    world.store(&finished("demo"));
    let mut host = FakeHost::new(&world);
    let mut other = request("demo");
    other.lv = "other".into();
    let error = provision_with(&mut host, &other).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Refused(reason)
            if reason.contains("--lv data") && reason.contains("options that made the record")),
        "{error}"
    );
    assert!(host.calls().is_empty());
    assert_eq!(world.record().unwrap(), finished("demo"));
}

/// The record exists, with the connection identifier, before the daemon is
/// started, and names each identity before the next command runs: a run
/// killed anywhere leaves a record of everything it had done.
/// The attach directory is root's, and so is everything the helper wrote
/// into it: a record another user owns is not one of this helper's runs.
#[test]
fn a_record_of_another_owner_is_refused() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: a record owned by another user needs root");
        return;
    }
    let world = World::new();
    world.store(&finished("demo"));
    std::os::unix::fs::chown(
        world.path("etc/maki/attach/demo.provision"),
        Some(65534),
        Some(65534),
    )
    .unwrap();
    world.connect(CONNECTION);
    world.activate(&mapping_uuid());
    let mut host = FakeHost::new(&world);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Refused(reason)
            if reason.contains("not a regular file of root with mode 0600")
                && reason.contains("Leave it and the host as they are")),
        "{error}"
    );
    assert!(host.calls().is_empty(), "{:?}", host.calls());
    assert_eq!(world.record().unwrap(), finished("demo"));
}

#[test]
fn the_record_is_ahead_of_every_change() {
    let world = World::new();
    let seen: RefCell<Vec<(String, Option<Record>)>> = RefCell::new(Vec::new());
    struct Watching<'a, 'b> {
        host: FakeHost<'a>,
        seen: &'b RefCell<Vec<(String, Option<Record>)>>,
    }
    impl Watching<'_, '_> {
        fn note(&self, line: String) {
            self.seen
                .borrow_mut()
                .push((line, self.host.world.record()));
        }
    }
    impl Host for Watching<'_, '_> {
        fn run(&mut self, command: &Invocation, timeout: Duration) -> Result<Vec<u8>, ExecError> {
            self.note(command.to_string());
            self.host.run(command, timeout)
        }
        fn connect(
            &mut self,
            step: &PlannedStep,
            id: &str,
            executed: &str,
        ) -> Result<(), ExecError> {
            self.note("connect".into());
            self.host.connect(step, id, executed)
        }
        fn step(&mut self, step: &PlannedStep) -> Result<(), ExecError> {
            self.note(format!("step {}", step.kind()));
            self.host.step(step)
        }
        fn allocate(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
            self.host.allocate(reserved)
        }
        fn mounted(&self, mountpoint: &str, device: &str) -> io::Result<Mounted> {
            self.host.mounted(mountpoint, device)
        }
    }
    let mut host = Watching {
        host: FakeHost::new(&world),
        seen: &seen,
    };
    let layout = world.layout();
    run(
        &layout,
        &mut host,
        &mut NoWait,
        &request("demo"),
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    let seen = seen.borrow();
    let at = |start: &str| {
        seen.iter()
            .find(|(line, _)| line.starts_with(start))
            .unwrap_or_else(|| panic!("no call {start:?}"))
            .1
            .clone()
    };
    assert!(
        at("vgs --readonly --noheadings").is_none(),
        "a record before the preflight"
    );
    let started = at("systemctl start").expect("no record before the daemon start");
    assert_eq!(started.connection_id, CONNECTION);
    assert_eq!((started.export_bytes, started.wrote), (None, false));
    let probed = at("wipefs").unwrap();
    assert_eq!((probed.export_bytes, probed.wrote), (Some(8 << 30), false));
    assert!(
        at("pvcreate").unwrap().wrote,
        "pvcreate ran before the record said so"
    );
    let formatted = at("mkfs.xfs").unwrap();
    assert_eq!(
        (
            formatted.pv_uuid.as_deref(),
            formatted.vg_uuid.as_deref(),
            formatted.lv_uuid.as_deref()
        ),
        (Some(PV_UUID), Some(VG_UUID), Some(LV_UUID))
    );
    let mounted = seen
        .iter()
        .find(|(line, _)| line.starts_with("step") && line.contains("mount"))
        .unwrap()
        .1
        .clone()
        .unwrap();
    assert_eq!(
        (mounted.fs_uuid.as_deref(), mounted.sentinel),
        (Some(FS_UUID), false)
    );
    assert!(
        at("vgchange").unwrap().sentinel,
        "the release began before the sentinel was recorded"
    );
}

/// The attach directory is root's alone: a run neither reads a record nor
/// writes a configuration through a directory another user can write to.
#[test]
fn an_attach_directory_others_can_write_to_is_refused() {
    let world = World::new();
    world.chmod("etc/maki/attach", 0o777);
    let mut host = FakeHost::new(&world);
    let error = provision_on(&mut host).unwrap_err();
    assert!(
        matches!(&error, ProvisionError::Refused(reason)
            if reason.contains("/etc/maki/attach must be a directory of root")),
        "{error}"
    );
    assert!(host.calls().is_empty());

    // Only the directory itself is created, private, when it is missing.
    let world = World::new();
    std::fs::remove_dir(world.path("etc/maki/attach")).unwrap();
    let mut host = FakeHost::new(&world);
    provision_on(&mut host).unwrap();
    assert_eq!(
        std::fs::metadata(world.path("etc/maki/attach"))
            .unwrap()
            .mode()
            & 0o7777,
        0o700
    );
}
