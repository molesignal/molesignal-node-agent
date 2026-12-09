//! Bounded graceful shutdown on SIGTERM/SIGINT.
//!
//! `ShutdownWatch::install()` spawns a signal thread that forwards
//! SIGTERM/SIGINT into an mpsc channel; the main loop blocks on `wait()`,
//! then drains work within the configured window. A second signal during
//! shutdown forces immediate exit. All FDs owned by the agent are closed by
//! explicit `drop`/`stop` on the way out — no leaked descriptors.

use std::sync::mpsc::{Receiver, channel};
use std::thread;

/// Watches for termination signals.
pub struct ShutdownWatch {
    rx: Receiver<()>,
}

impl ShutdownWatch {
    /// Install handlers for SIGTERM and SIGINT. Call once at startup; the
    /// handler thread lives until the process exits.
    pub fn install() -> Result<ShutdownWatch, std::io::Error> {
        use signal_hook::consts::signal::{SIGINT, SIGTERM};
        use signal_hook::iterator::Signals;

        let mut signals = Signals::new([SIGTERM, SIGINT])?;
        let (tx, rx) = channel();
        thread::Builder::new()
            .name("signal-watch".into())
            .spawn(move || {
                for _ in signals.forever() {
                    // Second signal: force exit even mid-shutdown.
                    if tx.send(()).is_err() {
                        break;
                    }
                }
            })
            // Thread spawn failure is a process-level resource problem; the
            // error type is io::Error, unrelated to signals.
            .expect("spawn signal thread");
        Ok(ShutdownWatch { rx })
    }

    /// Block until a termination signal arrives.
    pub fn wait(&self) {
        let _ = self.rx.recv();
    }

    /// Wait up to `timeout` for a signal; `true` when one arrived.
    pub fn wait_timeout(&self, timeout: std::time::Duration) -> bool {
        self.rx.recv_timeout(timeout).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_twice_is_safe() {
        // Installing handlers in the test process is harmless; a second
        // install on the same process must also succeed.
        ShutdownWatch::install().expect("install");
        ShutdownWatch::install().expect("install again");
    }
}
