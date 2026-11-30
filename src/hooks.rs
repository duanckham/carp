use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

pub fn run(path: &str, event: &str, extra: &[(String, String)]) {
    if path.trim().is_empty() {
        return;
    }
    let path = path.to_string();
    let event = event.to_string();
    let extra = extra.to_vec();
    std::thread::spawn(move || {
        let mut command = Command::new(&path);
        command.env("CARP_EVENT", &event);
        for (name, value) in &extra {
            command.env(name, value);
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                crate::log_warn!("hook {event}: failed to start {path}: {err}");
                return;
            }
        };
        let mut handles = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let label = format!("hook[{event}] stdout");
            handles.push(std::thread::spawn(move || relay(stdout, label)));
        }
        if let Some(stderr) = child.stderr.take() {
            let label = format!("hook[{event}] stderr");
            handles.push(std::thread::spawn(move || relay(stderr, label)));
        }
        for handle in handles {
            let _ = handle.join();
        }
        match child.wait() {
            Ok(status) if !status.success() => {
                crate::log_warn!("hook {event}: {path} exited with {status}");
            }
            Ok(_) => {}
            Err(err) => {
                crate::log_warn!("hook {event}: failed to wait for {path}: {err}");
            }
        }
    });
}

fn relay<R: std::io::Read>(reader: R, label: String) {
    for line in BufReader::new(reader).lines().map_while(|line| line.ok()) {
        crate::log_info!("{label}: {line}");
    }
}
