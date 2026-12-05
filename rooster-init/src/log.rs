use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;

pub struct Logger {
    kmsg: Mutex<Option<std::fs::File>>,
    debug: bool,
}

impl Logger {
    pub fn new(debug: bool) -> Self {
        let kmsg = OpenOptions::new().write(true).open("/dev/kmsg").ok();
        Self {
            kmsg: Mutex::new(kmsg),
            debug,
        }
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
            if let Some(ref mut file) = *guard {
                if file.write_all(formatted.as_bytes()).is_ok() {
                    return;
                }
            }
        }
        let _ = std::io::stderr().write_all(format!("rooster: {msg}\n").as_bytes());
    }
}
