//! Writing at a steady pace: a container that writes the same amount at
//! every beat, whether there is something to write or not, so that an
//! observer of its writes learns neither when it is used nor how much.
//!
//! One thread makes all commits. Whoever syncs waits until a commit has its
//! changes, and whoever writes waits when the write buffer is full, so work
//! shows as latency to the volume's user and not at all on the disk.

use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

/// What an attached container does about observers beyond what its layout
/// does. Nothing of it changes what is stored.
#[derive(Clone, Default)]
pub struct Cover {
    /// Read all of the container when it is attached, keep it in memory, and
    /// read nothing afterwards.
    pub resident: bool,
    /// Write as much at every beat, and nothing between them.
    pub pace: Option<Pace>,
}

/// How a paced container writes.
#[derive(Clone)]
pub struct Pace {
    /// Batches at every beat, 1 to [`MOST_BATCHES`].
    pub batches: u32,
    pub beat: Arc<dyn Beat>,
    /// Called after each commit that had something to write.
    pub wrote: Arc<dyn Fn() + Send + Sync>,
}

/// The most batches at one beat: what every container has room for.
pub const MOST_BATCHES: u32 = 8;

/// Tells one container when to write.
pub trait Beat: Send + Sync {
    /// Wait until it is time to get ready for the next beat. `false`: there
    /// is none, [`Self::stop`] was called. If nobody waited for the beat
    /// that the last call was for, it is left out: whatever failed is not
    /// tried again before the one after it.
    fn prepare(&self) -> bool;
    /// Wait for the next beat. `false`: there is none.
    fn due(&self) -> bool;
    /// End both waits, now and from now on.
    fn stop(&self);
}

/// A beat at every multiple of an interval after the first wait for one,
/// which comes when the container is attached. Work that is
/// late for one waits for the next: a write between two would show how long
/// the work took.
pub struct Interval {
    interval: Duration,
    schedule: Mutex<Schedule>,
    stopped: Condvar,
}

struct Schedule {
    /// `None` until somebody waits: what an attach reads before that is no
    /// missed beat.
    next: Option<Instant>,
    /// Somebody gets ready for `next`.
    prepared: bool,
    stopped: bool,
    missed: u64,
}

impl Interval {
    pub fn new(interval: Duration) -> Self {
        assert!(!interval.is_zero(), "an interval without a length");
        Self {
            interval,
            schedule: Mutex::new(Schedule {
                next: None,
                prepared: false,
                stopped: false,
                missed: 0,
            }),
            stopped: Condvar::new(),
        }
    }

    /// The next beat is somebody's: the one after it is next.
    fn take(&self, schedule: &mut Schedule) {
        schedule.next = schedule.next.map(|next| next + self.interval);
    }

    /// Wait until `lead` before the next beat that is not over.
    fn wait(&self, lead: Duration) -> Option<parking_lot::MutexGuard<'_, Schedule>> {
        self.wait_with(lead, Instant::now, |schedule, until| {
            self.stopped.wait_until(schedule, until);
        })
    }

    fn wait_with(
        &self,
        lead: Duration,
        clock: impl Fn() -> Instant,
        park: impl Fn(&mut parking_lot::MutexGuard<'_, Schedule>, Instant),
    ) -> Option<parking_lot::MutexGuard<'_, Schedule>> {
        let mut schedule = self.schedule.lock();
        let mut now = clock();
        let mut next = self.schedule_after(&mut schedule, now, false);
        let mut rescheduled = false;
        while !schedule.stopped {
            let Some(until) = next.checked_sub(lead).filter(|until| *until > now) else {
                return Some(schedule);
            };
            park(&mut schedule, until);
            now = clock();
            // A normal wakeup may be slightly late. If even the following
            // beat has elapsed, wait for the next scheduled one instead of
            // issuing a catch-up write between beats.
            if !schedule.stopped && now.saturating_duration_since(next) >= self.interval {
                // If the timer is consistently coarser than the interval,
                // a second retry could keep every sync waiting forever.
                // Count the latest elapsed beat as this wakeup in that case.
                next = self.schedule_after(&mut schedule, now, rescheduled);
                rescheduled = true;
            }
        }
        None
    }

    fn schedule_after(&self, schedule: &mut Schedule, now: Instant, take_latest: bool) -> Instant {
        let next = schedule.next.unwrap_or_else(|| now + self.interval);
        let (next, missed) = skip_elapsed(next, now, self.interval);
        let (next, missed) = if take_latest && missed != 0 {
            (next - self.interval, missed - 1)
        } else {
            (next, missed)
        };
        schedule.next = Some(next);
        if missed != 0 {
            let before = schedule.missed;
            schedule.missed = before.saturating_add(missed);
            // Seldom enough to be read: whenever their number has doubled.
            if schedule.missed.checked_ilog2() != before.checked_ilog2() {
                tracing::warn!(
                    missed = schedule.missed,
                    interval_ms = self.interval.as_millis() as u64,
                    "the container's writes missed their beat: the disk or this machine is too \
                     slow for the interval, and the gap shows on the disk"
                );
            }
        }
        next
    }
}

/// Keep the original clock phase even when the number of missed beats
/// exceeds the multiplier supported by `Duration`.
fn skip_elapsed(next: Instant, now: Instant, interval: Duration) -> (Instant, u64) {
    let Some(late) = now.checked_duration_since(next).filter(|l| !l.is_zero()) else {
        return (next, 0);
    };
    let missed = late.as_nanos() / interval.as_nanos() + 1;
    let phase = Duration::from_nanos_u128(late.as_nanos() % interval.as_nanos());
    (
        now + (interval - phase),
        missed.try_into().unwrap_or(u64::MAX),
    )
}

impl Beat for Interval {
    /// What was written up to a quarter of the interval before the beat is
    /// part of it: enough to seal the batches, which are read before.
    fn prepare(&self) -> bool {
        {
            let mut schedule = self.schedule.lock();
            if std::mem::take(&mut schedule.prepared) {
                self.take(&mut schedule);
            }
        }
        let Some(mut schedule) = self.wait(self.interval / 4) else {
            return false;
        };
        schedule.prepared = true;
        true
    }

    fn due(&self) -> bool {
        let Some(mut schedule) = self.wait(Duration::ZERO) else {
            return false;
        };
        self.take(&mut schedule);
        schedule.prepared = false;
        true
    }

    fn stop(&self) {
        self.schedule.lock().stopped = true;
        self.stopped.notify_all();
    }
}

/// The thread that commits, for as long as this lives.
pub(crate) struct Pacer {
    beat: Arc<dyn Beat>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Pacer {
    pub(crate) fn start(
        beat: Arc<dyn Beat>,
        commits: impl FnOnce() + Send + 'static,
    ) -> io::Result<Self> {
        let builder = std::thread::Builder::new().name("container-pace".into());
        Ok(Self {
            beat,
            thread: Mutex::new(Some(builder.spawn(commits)?)),
        })
    }

    /// Stop the thread and wait for its end. A step that has begun is
    /// finished, a commit with more steps to go is not.
    pub(crate) fn stop(&self) {
        self.beat.stop();
        if let Some(thread) = self.thread.lock().take() {
            if thread.join().is_err() {
                tracing::error!("the container's writer panicked");
            }
        }
    }
}

impl Drop for Pacer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_beat_is_over_from_its_time_on() {
        let next = Instant::now() + 1000 * MS;
        let over = |after: Duration| skip_elapsed(next, next + after, 100 * MS).1;
        assert_eq!(skip_elapsed(next, next - MS, 100 * MS).1, 0);
        assert_eq!(over(Duration::ZERO), 0);
        assert_eq!(over(MS), 1);
        assert_eq!(over(99 * MS), 1);
        assert_eq!(over(100 * MS), 2);
        assert_eq!(over(1234 * MS), 13);
        assert_eq!(
            skip_elapsed(next, next + Duration::from_secs(5_000_000), MS).1,
            5_000_000_001
        );
    }

    #[test]
    fn review_waking_after_another_beat_waits_for_the_next_deadline() {
        use maki_crypto::clock::Clock;
        use maki_test_support::ManualClock;

        // A small delay keeps the same beat. Waking between the second
        // and third beats must preserve both the phase and preparation lead.
        for (wakeup, lead, finished, next, missed) in [
            (101, 0, 101, 100, 0),
            (250, 0, 300, 300, 2),
            (250, 25, 275, 300, 2),
        ] {
            let clock = ManualClock::new();
            let start = Instant::now();
            let beat = Interval::new(100 * MS);
            let schedule = beat
                .wait_with(
                    lead * MS,
                    || start + clock.now(),
                    |_, until| clock.set((until - start).max(wakeup * MS)),
                )
                .unwrap();
            assert_eq!(clock.now(), finished * MS);
            assert_eq!(schedule.missed, missed);
            assert_eq!(schedule.next, Some(start + next * MS));
        }
    }

    #[test]
    fn review_repeated_late_wakeups_still_allow_progress() {
        use maki_crypto::clock::Clock;
        use maki_test_support::ManualClock;

        let clock = ManualClock::new();
        let start = Instant::now();
        let beat = Interval::new(100 * MS);
        let schedule = beat
            .wait_with(
                Duration::ZERO,
                || start + clock.now(),
                |schedule, until| {
                    // Every wait takes a full interval longer than requested.
                    // Bound this test even if the writer keeps rescheduling.
                    if clock.now() > 400 * MS {
                        schedule.stopped = true;
                    }
                    clock.set(until - start + 101 * MS);
                },
            )
            .expect("the writer never made progress");
        assert_eq!(clock.now(), 401 * MS);
        assert_eq!(schedule.next, Some(start + 400 * MS));
        assert_eq!(schedule.missed, 3);
    }

    #[test]
    fn review_a_long_pause_does_not_leave_a_deadline_in_the_past() {
        let start = Instant::now();
        let beat = Interval::new(Duration::from_nanos(1));
        beat.schedule.lock().next = Some(start + beat.interval);
        let resumed = start + Duration::from_secs(5);
        let schedule = beat.wait_with(
            Duration::ZERO,
            || resumed,
            |schedule, _| {
                schedule.stopped = true;
            },
        );
        assert!(schedule.is_none(), "a stale beat was issued");
        let schedule = beat.schedule.lock();
        assert_eq!(schedule.next, Some(resumed + beat.interval));
        assert_eq!(schedule.missed, 5_000_000_000);
    }

    /// What is late waits for the next beat of the same schedule.
    #[test]
    fn a_missed_beat_is_left_out() {
        // Not hours: some clocks begin when the machine does.
        let interval = Duration::from_secs(60);
        let beat = Interval::new(interval);
        // The time before the next beat has not come, so end the wait.
        beat.stop();
        assert!(!beat.prepare());
        let first = beat.schedule.lock().next.unwrap();
        beat.schedule.lock().next = Some(first - 3 * interval);
        assert!(!beat.prepare());
        let schedule = beat.schedule.lock();
        assert_eq!(schedule.missed, 3);
        assert_eq!(schedule.next, Some(first));
    }

    /// An attach can take minutes between making the schedule and following
    /// it, and says so by itself.
    #[test]
    fn the_first_beat_is_an_interval_after_the_first_wait() {
        let beat = Interval::new(MS);
        assert_eq!(beat.schedule.lock().next, None);
        let before = Instant::now();
        assert!(beat.wait(MS).is_some());
        let schedule = beat.schedule.lock();
        assert_eq!(schedule.missed, 0);
        assert!(schedule.next.unwrap() >= before + MS);
    }

    /// A schedule that somebody has waited for, and its next beat.
    fn begun() -> (Interval, Instant) {
        let beat = Interval::new(MS);
        drop(beat.wait(MS));
        let mut schedule = beat.schedule.lock();
        schedule.missed = 0;
        let first = schedule.next.unwrap();
        drop(schedule);
        (beat, first)
    }

    #[test]
    fn each_beat_is_taken_once() {
        let (beat, first) = begun();
        for _ in 0..3 {
            assert!(beat.prepare() && beat.due());
        }
        let schedule = beat.schedule.lock();
        let beats = 3 + schedule.missed as u32;
        assert_eq!(schedule.next, Some(first + beats * MS));
    }

    /// What fails before its beat has a beat all the same.
    #[test]
    fn a_beat_that_nobody_took_is_left_out() {
        let (beat, first) = begun();
        for _ in 0..3 {
            assert!(beat.prepare());
        }
        assert!(beat.due());
        let schedule = beat.schedule.lock();
        let beats = 3 + schedule.missed as u32;
        assert_eq!(schedule.next, Some(first + beats * MS));
    }

    #[test]
    fn a_stopped_beat_ends_every_wait() {
        let beat = Arc::new(Interval::new(Duration::from_secs(3600)));
        let waits = [Interval::prepare, Interval::due].map(|wait| {
            let beat = beat.clone();
            std::thread::spawn(move || wait(&beat))
        });
        beat.stop();
        for wait in waits {
            assert!(!wait.join().unwrap());
        }
        assert!(!beat.prepare() && !beat.due());
    }
}
