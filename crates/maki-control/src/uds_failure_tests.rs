use super::*;

#[tokio::test]
async fn failure_to_unlink_the_published_control_socket_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sock");
    let listener = bind_control_socket(&path, None).unwrap();
    let error = listener
        .remove_owned_socket(|published| {
            assert_eq!(published, path);
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    drop(listener);
    assert!(!path.exists());
}

/// A lookup that fails for another reason than an unknown name (an NSS
/// service that is down answers with its own errno, or a record above the
/// buffer limit answers `ERANGE`) must name the group: the daemon prefixes
/// the control socket's path, and a bare "No such file or directory" sent
/// operators to the socket directory instead of `control.group`.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_group_lookup_names_the_group() {
    let error = resolve_gid_within("root", 1, 1).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("group \"root\""), "{text}");
    assert!(text.contains("1 bytes"), "{text}");
    assert!(
        text.contains(&io::Error::from_raw_os_error(libc::ERANGE).to_string()),
        "{text}"
    );
}

/// The failure the lookup is named for: an NSS service that is down
/// answers with its own errno (ENOENT for a directory service that cannot
/// be reached), which must reach the operator with the group's name and
/// keep its kind.
#[test]
fn an_unavailable_name_service_is_reported_against_the_group() {
    let error = group_lookup_error("maki-ops", libc::ENOENT, 16 * 1024);
    let text = error.to_string();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(text.contains("group \"maki-ops\""), "{text}");
    assert!(
        text.contains(&io::Error::from_raw_os_error(libc::ENOENT).to_string()),
        "{text}"
    );
    assert!(!text.contains("does not fit"), "{text}");
}

fn at(start: tokio::time::Instant, millis: u64) -> tokio::time::Instant {
    start + Duration::from_millis(millis)
}

/// A run of failures backs off from 100 ms to 1 s instead of retrying every
/// 100 ms for as long as `accept` fails.
#[test]
fn failed_accepts_back_off_to_one_second() {
    let start = tokio::time::Instant::now();
    let mut failures = AcceptFailures::default();
    let pauses: Vec<u64> = (0..7)
        .map(|i| failures.failed(at(start, i * 1000)).1.as_millis() as u64)
        .collect();
    assert_eq!(pauses, [100, 200, 400, 800, 1000, 1000, 1000]);
}

/// The first failure of a run is logged at once; later ones at most once a
/// minute, each line counting the failures it did not log.
#[test]
fn failed_accepts_are_logged_first_and_then_once_a_minute() {
    let start = tokio::time::Instant::now();
    let mut failures = AcceptFailures::default();
    assert_eq!(failures.failed(start).0, Some(0));
    for second in 1..60 {
        assert_eq!(
            failures.failed(at(start, second * 1000)).0,
            None,
            "{second}"
        );
    }
    assert_eq!(failures.failed(at(start, 60_000)).0, Some(59));
    assert_eq!(failures.failed(at(start, 61_000)).0, None);
    assert_eq!(failures.failed(at(start, 120_000)).0, Some(1));
    assert_eq!(failures.streak, 63);
}

/// An accepted connection ends the run: it is reported once with its
/// length, and the next failure is logged at once with the shortest pause.
#[test]
fn an_accepted_connection_ends_the_run_of_failures() {
    let start = tokio::time::Instant::now();
    let mut failures = AcceptFailures::default();
    assert_eq!(failures.recovered(), None);
    for second in 0..5 {
        failures.failed(at(start, second * 1000));
    }
    assert_eq!(failures.recovered(), Some(5));
    assert_eq!(failures.recovered(), None);
    assert_eq!(
        failures.failed(at(start, 5_000)),
        (Some(0), Duration::from_millis(100))
    );
}
