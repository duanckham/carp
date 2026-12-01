use chrono::Local;
use log::LevelFilter;
use log4rs::append::rolling_file::policy::compound::roll::fixed_window::FixedWindowRoller;
use log4rs::append::rolling_file::policy::compound::trigger::size::SizeTrigger;
use log4rs::append::rolling_file::policy::compound::CompoundPolicy;
use log4rs::append::rolling_file::RollingFileAppender;
use log4rs::config::{Appender, Config, Root};
use log4rs::encode::pattern::PatternEncoder;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_MAX_LOG_SIZE: u64 = 20 * 1024 * 1024;
pub const DEFAULT_MAX_LOG_FILES: usize = 5;

static VERBOSE: AtomicBool = AtomicBool::new(false);
static FILE_LOGGING: AtomicBool = AtomicBool::new(false);

pub fn set_verbose(enabled: bool) {
    VERBOSE.store(enabled, Ordering::Relaxed);
}

pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn init_rolling_file(path: &Path) -> crate::Result<()> {
    if FILE_LOGGING.load(Ordering::Relaxed) {
        return Ok(());
    }
    let appender = rolling_appender(path, DEFAULT_MAX_LOG_SIZE, DEFAULT_MAX_LOG_FILES)?;
    let config = Config::builder()
        .appender(Appender::builder().build("carp", Box::new(appender)))
        .build(Root::builder().appender("carp").build(LevelFilter::Info))?;
    log4rs::init_config(config)?;
    FILE_LOGGING.store(true, Ordering::Relaxed);
    Ok(())
}

fn rolling_appender(
    path: &Path,
    max_size: u64,
    max_files: usize,
) -> crate::Result<RollingFileAppender> {
    let backups = max_files.saturating_sub(1) as u32;
    let pattern = format!("{}.{{}}", path.display());
    let roller = FixedWindowRoller::builder()
        .base(1)
        .build(&pattern, backups)?;
    let trigger = SizeTrigger::new(max_size);
    let policy = CompoundPolicy::new(Box::new(trigger), Box::new(roller));
    Ok(RollingFileAppender::builder()
        .encoder(Box::new(PatternEncoder::new(
            "{d(%Y-%m-%d %H:%M:%S)} {l} {m}{n}",
        )))
        .build(path, Box::new(policy))?)
}

pub fn timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn info(args: fmt::Arguments<'_>) {
    if FILE_LOGGING.load(Ordering::Relaxed) {
        log::info!("{}", args);
    } else {
        println!("{} {}", timestamp(), args);
    }
}

pub fn warn(args: fmt::Arguments<'_>) {
    if FILE_LOGGING.load(Ordering::Relaxed) {
        log::warn!("{}", args);
    } else {
        eprintln!("{} WARN {}", timestamp(), args);
    }
}

pub fn error(args: fmt::Arguments<'_>) {
    if FILE_LOGGING.load(Ordering::Relaxed) {
        log::error!("{}", args);
    } else {
        eprintln!("{} ERROR {}", timestamp(), args);
    }
}

pub fn fatal(args: fmt::Arguments<'_>) {
    if FILE_LOGGING.load(Ordering::Relaxed) {
        log::error!("{}", args);
    } else {
        eprintln!("Error: {args}");
    }
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::logging::info(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::logging::warn(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        $crate::logging::error(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_verbose {
    ($($arg:tt)*) => {
        if $crate::logging::verbose() {
            $crate::logging::info(format_args!($($arg)*));
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use log4rs::append::Append;

    #[test]
    fn rolling_appender_keeps_the_active_file_and_backups() {
        let dir = std::env::temp_dir().join(format!(
            "carp-log-rotation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("carp.log");
        let appender = rolling_appender(&path, 256, 3).unwrap();
        for index in 0..40 {
            let message = format!("record-{index:02}-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
            appender
                .append(
                    &log::Record::builder()
                        .args(format_args!("{message}"))
                        .level(log::Level::Info)
                        .target("carp-test")
                        .build(),
                )
                .unwrap();
        }
        // log4rs rolls after writing, so the rotation that ends the loop can
        // leave the active file renamed until the next record recreates it.
        appender
            .append(
                &log::Record::builder()
                    .args(format_args!("sentinel"))
                    .level(log::Level::Info)
                    .target("carp-test")
                    .build(),
            )
            .unwrap();
        assert!(path.exists());
        assert!(dir.join("carp.log.1").exists());
        assert!(dir.join("carp.log.2").exists());
        assert!(!dir.join("carp.log.0").exists());
        assert!(!dir.join("carp.log.3").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
        let _ = std::fs::remove_dir_all(dir);
    }
}
