use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;
use std::time::Instant;

enum KmsgState {
    Unopened,
    Open(std::fs::File),
    Unavailable,
}

pub struct Logger {
    kmsg: Mutex<KmsgState>,
    debug: bool,
    boot_start: Instant,
}

impl Logger {
    pub fn new(debug: bool) -> Self {
        Self::with_start(debug, Instant::now())
    }

    pub fn with_start(debug: bool, boot_start: Instant) -> Self {
        Self {
            kmsg: Mutex::new(KmsgState::Unopened),
            debug,
            boot_start,
        }
    }

    #[cfg(feature = "ssh")]
    pub fn boot_start(&self) -> Instant {
        self.boot_start
    }

    pub fn is_debug(&self) -> bool {
        self.debug
    }

    pub fn timer_start(&self) -> Option<Instant> {
        self.debug.then(Instant::now)
    }

    pub fn log_timing(&self, phase: &str, started: Option<Instant>) {
        if !self.debug {
            return;
        }
        let Some(t0) = started else {
            return;
        };
        let now = Instant::now();
        let dur_ms = now.saturating_duration_since(t0).as_secs_f64() * 1000.0;
        let total_ms = now.saturating_duration_since(self.boot_start).as_secs_f64() * 1000.0;
        self.write_line(
            7,
            &format!("timing: {phase} took {dur_ms:.1} ms (t+{total_ms:.1} ms)"),
        );
    }

    pub fn log_timing_mark(&self, mark: &str) {
        if !self.debug {
            return;
        }
        let total_ms = self.boot_start.elapsed().as_secs_f64() * 1000.0;
        self.write_line(7, &format!("timing: {mark} (t+{total_ms:.1} ms)"));
    }

    pub fn info(&self, msg: &str) {
        self.write_line(6, msg);
    }

    pub fn warn(&self, msg: &str) {
        self.write_line(4, msg);
    }

    pub fn error(&self, msg: &str) {
        self.write_line(3, msg);
    }

    pub fn debug(&self, msg: &str) {
        if self.debug {
            self.write_line(7, msg);
        }
    }

    fn write_line(&self, level: u8, msg: &str) {
        let formatted = format!("<{level}>rooster: {msg}\n");
        if let Ok(mut guard) = self.kmsg.lock() {
            if matches!(*guard, KmsgState::Unopened) {
                *guard = match OpenOptions::new().write(true).open("/dev/kmsg") {
                    Ok(f) => KmsgState::Open(f),
                    Err(_) => KmsgState::Unavailable,
                };
            }
            if let KmsgState::Open(ref mut file) = *guard
                && file.write_all(formatted.as_bytes()).is_ok()
            {
                return;
            }
        }
        let _ = std::io::stderr().write_all(format!("rooster: {msg}\n").as_bytes());
    }
}

macro_rules! debug_log {
    ($logger:expr, $($arg:tt)*) => {{
        let logger: &$crate::log::Logger = $logger;
        if logger.is_debug() {
            logger.debug(&format!($($arg)*));
        }
    }};
}

pub(crate) use debug_log;
