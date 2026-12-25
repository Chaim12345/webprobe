//! Trying again after a failure that passes: the one loop for it, and the
//! one place that sleeps for it.

use std::time::Duration;

/// `attempt`, and again after each of `waits` while `passes` says of the
/// error that it can pass. The last answer is returned.
pub fn patiently<T, E>(
    waits: &[Duration],
    passes: impl Fn(&E) -> bool,
    attempt: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    with(waits, passes, std::thread::sleep, attempt)
}

/// [`patiently`], waiting with `wait`.
pub(crate) fn with<T, E>(
    waits: &[Duration],
    passes: impl Fn(&E) -> bool,
    mut wait: impl FnMut(Duration),
    mut attempt: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    for pause in waits {
        match attempt() {
            Err(e) if passes(&e) => wait(*pause),
            done => return done,
        }
    }
    attempt()
}
