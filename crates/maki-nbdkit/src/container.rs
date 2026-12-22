//! Volumes in a container (`[backing.container]`): the size a volume needs,
//! creation, attach, and what is refused when the configuration and the
//! container disagree.

use std::sync::Arc;

use maki_backing::Backing;
use maki_container::{
    chunks_for, AttachProgress, ContainerBacking, CreateError, Layout, Need, Shape, DATA,
};
use maki_crypto::SecretBuffer;
use maki_crypto_local::container::LocalContainerKeys;
use maki_format::config::{ConfigError, ContainerLayout, ContainerSection, VolumeConfig};
use maki_format::superblock::{MetadataEnvelope, Superblock};

use crate::daemon::DaemonError;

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
    match section.layout {
        ContainerLayout::Fixed => Layout::Fixed,
        ContainerLayout::WriteOblivious => Layout::WriteOblivious {
            batch_pages: section.batch_pages(),
        },
    }
}

/// The division of a new container for `config`, or why there is none.
pub(crate) fn shape(
    config: &VolumeConfig,
    section: &ContainerSection,
) -> Result<Shape, ConfigError> {
    Shape::for_need(
        layout(section),
        need(config)?,
        section.write_buffer_bytes.0,
        section.size.map(|size| size.0),
    )
    .map_err(|error| invalid(format!("[backing.container] {error}")))
}

/// Refuse a configuration that does not describe the container it opened.
fn check_configured(
    config: &VolumeConfig,
    section: &ContainerSection,
    shape: &Shape,
) -> Result<(), DaemonError> {
    let refuse = |field: &str, configured: String, stored: String| {
        Err(DaemonError::Refused(format!(
            "backing.container.{field} is {configured}, but the volume's container was created \
             with {stored}; it is fixed at creation"
        )))
    };
    if let (
        Layout::WriteOblivious {
            batch_pages: configured,
        },
        Layout::WriteOblivious {
            batch_pages: stored,
        },
    ) = (layout(section), shape.layout)
    {
        if configured != stored {
            return refuse("batch_pages", configured.to_string(), stored.to_string());
        }
    } else if layout(section) != shape.layout {
        return refuse(
            "layout",
            format!("{:?}", section.layout.as_str()),
            format!("{:?}", layout_name(shape.layout)),
        );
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
    let need = need(config)?;
    if need.chunks * maki_container::CHUNK_BYTES > shape.capacity_bytes()
        || need.files > shape.file_capacity()
    {
        return Err(DaemonError::Refused(format!(
            "the volume and its journal can need {} bytes in {} files with this configuration, \
             and the volume's container holds {} bytes in {} files; set \
             backing.journal_max_bytes and backing.journal_segment_size back to what the \
             container was created with",
            need.chunks * maki_container::CHUNK_BYTES,
            need.files,
            shape.capacity_bytes(),
            shape.file_capacity(),
        )));
    }
    Ok(())
}

pub(crate) fn layout_name(layout: Layout) -> &'static str {
    match layout {
        Layout::Fixed => ContainerLayout::Fixed.as_str(),
        Layout::WriteOblivious { .. } => ContainerLayout::WriteOblivious.as_str(),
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

/// Open the container on `disk`, for reading only if the disk is, and
/// report to `progress` how a writer's open gets on.
pub(crate) fn open(
    config: &VolumeConfig,
    section: &ContainerSection,
    disk: Arc<dyn Backing>,
    key: &SecretBuffer,
    progress: &AttachProgress<'_>,
) -> Result<Arc<dyn Backing>, DaemonError> {
    let keys = LocalContainerKeys::new(key)?;
    let container = if disk.is_read_only() {
        ContainerBacking::open_read_only(&disk, &keys)?
    } else {
        ContainerBacking::open_with_progress(&disk, &keys, progress)?
    };
    check_configured(config, section, container.shape())?;
    Ok(Arc::new(container))
}

#[cfg(test)]
#[path = "container_tests.rs"]
mod tests;
