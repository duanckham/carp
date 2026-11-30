use chrono::Local;
use std::fmt;

pub fn timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn info(args: fmt::Arguments<'_>) {
    println!("{} {}", timestamp(), args);
}

pub fn warn(args: fmt::Arguments<'_>) {
    eprintln!("{} WARN {}", timestamp(), args);
}

pub fn error(args: fmt::Arguments<'_>) {
    eprintln!("{} ERROR {}", timestamp(), args);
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
