use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;

enum KmsgState {
    Unopened,
    Open(std::fs::File),
    Unavailable,
}

pub struct Logger {
    kmsg: Mutex<KmsgState>,
    debug: bool,
}

impl Logger {
    pub fn new(debug: bool) -> Self {
        Self {
            kmsg: Mutex::new(KmsgState::Unopened),
            debug,
        }
    }

    pub fn is_debug(&self) -> bool {
        self.debug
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
