//! Volumes in a container (`[backing.container]`): the size a volume needs,
//! creation, attach, and what is refused when the configuration and the
//! container disagree.

use std::sync::Arc;
use std::time::Duration;

use maki_backing::Backing;
use maki_container::{
    chunks_for, ContainerBacking, Cover, CreateError, Interval, Layout, Need, Pace, Shape, DATA,
};
use maki_crypto::SecretBuffer;
use maki_crypto_local::container::LocalContainerKeys;
use maki_format::config::{
    ConfigError, ContainerLayout, ContainerReads, ContainerSection, MemoryLockMode, VolumeConfig,
};
use maki_format::superblock::{load_volume_superblock, MetadataEnvelope, Superblock};

use crate::daemon::{AttachProgress, DaemonError, WorkProgress};

/// Metadata files outside the shards and the journal's segments, the
/// directories and the lock file, with room to spare.
const SMALL_FILES: u64 = 32;

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// What the volume of `config` takes when every unit is written and its
/// journal is as large as it may become. A container that holds this never
/// runs out of space.
fn need(config: &VolumeConfig) -> Result<Need, ConfigError> {
    let format = |error: maki_format::FormatError| invalid(error.to_string());
    let geometry = config.geometry().map_err(format)?;
    // Discard maps count whether the volume has them or not: whether it
    // supports discard must not show in its container's size.
    let plan = geometry
        .capacity_plan(MetadataEnvelope::V3)
        .map_err(format)?;
    let shards = plan.num_shards;
    let slots = |units: u64| chunks_for(units * geometry.slot_size);
    let last = plan.num_units - (shards - 1) * geometry.units_per_shard();
    // A shard's allocation and discard map, two copies each.
    let maps = 4 * chunks_for(plan.allocation_map_ab_bytes / (2 * shards));
    let segment = config.backing.journal_segment_size.0;
    let journal = config.backing.journal_max_bytes.0;
    // A record that does not fit starts the next segment, so a segment can be
    // short, but it and the one before it are longer than one segment size
    // together. Attach replays and deletes whatever an earlier run left.
    let segments = 2 * journal.div_ceil(segment) + 2;
    Ok(Need {
        files: SMALL_FILES + 5 * shards + segments,
        chunks: SMALL_FILES
            + 2 * chunks_for(plan.catalog_ab_bytes / 2)
            + (shards - 1) * slots(geometry.units_per_shard())
            + slots(last)
            + shards * maps
            // Every segment may leave its last chunk partly used.
            + chunks_for(journal)
            + segments,
    })
}

fn layout(section: &ContainerSection) -> Layout {
    let batch_pages = section.batch_pages();
    match section.layout {
        ContainerLayout::Fixed => Layout::Fixed,
        ContainerLayout::WriteOblivious => Layout::WriteOblivious { batch_pages },
        ContainerLayout::Oblivious => Layout::Oblivious { batch_pages },
    }
}

/// The division of a new container for `config`, or why there is none.
pub(crate) fn shape(
    config: &VolumeConfig,
    section: &ContainerSection,
) -> Result<Shape, ConfigError> {
    let shape = Shape::for_need(
        layout(section),
        need(config)?,
        section.write_buffer_bytes.0,
        section.size.map(|size| size.0),
    )
    .map_err(|error| invalid(format!("[backing.container] {error}")))?;
    check_pace(section, &shape)?;
    Ok(shape)
}

/// The longest that a paced container may take to write a full write buffer.
/// A FLUSH may have to wait for that and more, and while the daemon stops,
/// systemd hears of its progress no sooner.
const LONGEST_COMMIT: Duration = Duration::from_secs(20);

/// Refuse a pace that does not get the write buffer written.
fn check_pace(section: &ContainerSection, shape: &Shape) -> Result<(), ConfigError> {
    let Some(interval) = section.write_interval_ms else {
        return Ok(());
    };
    let batches = section.batches_per_interval();
    let beats = shape.batches_before_padding().div_ceil(batches);
    let takes = Duration::from_millis(interval) * beats;
    if takes > LONGEST_COMMIT {
        return Err(invalid(format!(
            "[backing.container] with write_interval_ms = {interval} and batches_per_interval = \
             {batches}, a full write buffer takes {beats} intervals, {} s, to write, and at most \
             {} s are allowed; use a shorter interval, more batches or batch_pages, or a smaller \
             write_buffer_bytes",
            takes.as_secs_f64(),
            LONGEST_COMMIT.as_secs(),
        )));
    }
    Ok(())
}

/// What the configuration asks of an attached container.
fn cover(section: &ContainerSection, wrote: &Arc<WorkProgress>) -> Cover {
    Cover {
        resident: section.reads == ContainerReads::Resident,
        pace: section.write_interval_ms.map(|interval| Pace {
            batches: section.batches_per_interval(),
            beat: Arc::new(Interval::new(Duration::from_millis(interval))),
            wrote: wrote.clone(),
        }),
    }
}

/// Refuse a container whose memory this process, which locks all of it,
/// could not lock (`room` bytes are left): the allocation past the limit
/// fails while the container is read, and ends the daemon without a word.
fn check_room(section: &ContainerSection, shape: &Shape, room: u64) -> Result<(), DaemonError> {
    let resident = section.reads == ContainerReads::Resident;
    let bound = shape.memory_bound(resident, section.batches_per_interval());
    if bound > room {
        return Err(DaemonError::Refused(format!(
            "security.memory_lock_mode = \"all\": the volume's container takes up to {bound} \
             bytes of memory, and RLIMIT_MEMLOCK leaves {room} bytes to lock; raise the \
             service's LimitMEMLOCK{}",
            if resident {
                ", or do not set backing.container.reads = \"resident\""
            } else {
                ""
            },
        )));
    }
    Ok(())
}

/// Refuse a configuration that does not describe the container it opened.
fn check_configured(section: &ContainerSection, shape: &Shape) -> Result<(), DaemonError> {
    let refuse = |field: &str, configured: String, stored: String| {
        Err(DaemonError::Refused(format!(
            "backing.container.{field} is {configured}, but the volume's container was created \
             with {stored}; it is fixed at creation"
        )))
    };
    let (configured, stored) = (section.layout.as_str(), layout_name(shape.layout));
    if configured != stored {
        return refuse("layout", format!("{configured:?}"), format!("{stored:?}"));
    }
    if let Some(stored) = shape.layout.batch_pages() {
        if section.batch_pages() != stored {
            let configured = section.batch_pages().to_string();
            return refuse("batch_pages", configured, stored.to_string());
        }
    }
    if let Some(size) = section.size.filter(|size| size.0 != shape.total_bytes()) {
        return refuse("size", size.0.to_string(), shape.total_bytes().to_string());
    }
    let pages = section.write_buffer_bytes.0 / DATA as u64;
    if pages != u64::from(shape.write_buffer_pages) {
        return refuse(
            "write_buffer_bytes",
            section.write_buffer_bytes.0.to_string(),
            // Any value of the same number of pages is accepted.
            format!("{} pages of {DATA} bytes", shape.write_buffer_pages),
        );
    }
    check_pace(section, shape)?;
    Ok(())
}

fn capacity_refusal(need: Need, shape: &Shape) -> Option<DaemonError> {
    let bytes = u128::from(need.chunks) * u128::from(maki_container::CHUNK_BYTES);
    if bytes > u128::from(shape.capacity_bytes()) || need.files > shape.file_capacity() {
        return Some(DaemonError::Refused(format!(
            "the volume and its journal can need {bytes} bytes in {} files with this configuration, \
             and the volume's container holds {} bytes in {} files; set \
             backing.journal_max_bytes and backing.journal_segment_size back to what the \
             container was created with",
            need.files,
            shape.capacity_bytes(),
            shape.file_capacity(),
        )));
    }
    None
}

pub(crate) fn layout_name(layout: Layout) -> &'static str {
    match layout {
        Layout::Fixed => ContainerLayout::Fixed.as_str(),
        Layout::WriteOblivious { .. } => ContainerLayout::WriteOblivious.as_str(),
        Layout::Oblivious { .. } => ContainerLayout::Oblivious.as_str(),
    }
}

/// Create the volume of `config` in a new container on `disk`.
pub(crate) fn create(
    config: &VolumeConfig,
    section: &ContainerSection,
    disk: &Arc<dyn Backing>,
    key: &SecretBuffer,
    superblock: Superblock,
    discard: bool,
) -> Result<Superblock, DaemonError> {
    let shape = shape(config, section)?;
    let keys = LocalContainerKeys::new(key)?;
    let id = *superblock.volume_uuid.as_bytes();
    ContainerBacking::create(disk, &keys, shape, id, |inner| {
        crate::daemon::initialize_superblock(&*inner, superblock, discard)
    })
    .map_err(|error| match error {
        CreateError::Container(error) => DaemonError::Io(error),
        CreateError::Content(error) => error,
    })
}

/// Open the container on `disk`, for reading only if the disk is. An
/// `attach` is told how it gets on. Without one, this is an offline command,
/// which reads and writes as it goes, whatever cover the configuration asks
/// for.
pub(crate) fn open(
    config: &VolumeConfig,
    section: &ContainerSection,
    disk: Arc<dyn Backing>,
    key: &SecretBuffer,
    attach: Option<&AttachProgress>,
) -> Result<ContainerBacking, DaemonError> {
    // The pace and journal sizing both use these fields as divisors.
    config.validate_container_open()?;
    let keys = LocalContainerKeys::new(key)?;
    let required = need(config)?;
    let all = attach.is_some() && config.security.lock_mode()? == MemoryLockMode::All;
    let mut refusal = None;
    let mut check = |shape: &Shape| -> Result<bool, DaemonError> {
        check_configured(section, shape)?;
        if let Some(room) = all.then(crate::security::room_to_lock).flatten() {
            check_room(section, shape, room)?;
        }
        refusal = capacity_refusal(required, shape);
        Ok(refusal.is_none())
    };
    let opened = if disk.is_read_only() {
        let container = ContainerBacking::open_read_only(&disk, &keys)?;
        check(container.shape())?;
        Ok(container)
    } else if let Some(progress) = attach {
        ContainerBacking::open_checked_or_read_only(
            &disk,
            &keys,
            &cover(section, &progress.wrote),
            &*progress.recovering,
            check,
        )
    } else {
        ContainerBacking::open_checked_or_read_only(&disk, &keys, &Cover::default(), &|| {}, check)
    };
    if let Some(error) = refusal {
        // A larger configured geometry can look like an oversized journal.
        // Diagnose it from the volume before recommending journal changes.
        // The capacity refusal stands even if the volume is unreadable.
        let Some(stored) = opened
            .ok()
            .and_then(|view| load_volume_superblock(&view).ok())
        else {
            return Err(error);
        };
        if stored.superblock.geometry == config.geometry()? {
            return Err(error);
        }
        let mismatches = crate::daemon::configuration_mismatches(config, &stored.superblock)?;
        let details = mismatches
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        return Err(DaemonError::Refused(format!(
            "configuration mismatch: {}",
            details.join(", ")
        )));
    }
    let container = opened?;
    if let Some(progress) = attach {
        container.report_paced_reads(&progress.recovering);
    }
    let shape = container.shape();
    if let (Some(interval), Some(_)) = (section.write_interval_ms, attach) {
        let batches = section.batches_per_interval();
        tracing::info!(
            interval_ms = interval,
            bytes_a_second = shape.beat_bytes(batches) * 1000 / interval,
            bytes_read_a_second = shape.beat_read_bytes(batches) * 1000 / interval,
            "the container is written at a steady pace, used or not"
        );
    }
    Ok(container)
}

#[cfg(test)]
#[path = "container_tests.rs"]
mod tests;
