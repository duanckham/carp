#[tokio::main]
async fn main() {
    let result = carp::cli::run().await;
    if std::env::var_os("CARP_DAEMON_CHILD").is_some() {
        if let Some(path) = std::env::var_os("CARP_DAEMON_PID_FILE") {
            let _ = std::fs::remove_file(path);
        }
    }
    if let Err(err) = result {
        carp::logging::fatal(format_args!("{err}"));
        std::process::exit(1);
    }
}
