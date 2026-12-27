#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use ember_relay::{
    ApnsConfig, DEFAULT_MAX_BOXES, DEFAULT_PUSH_WORKERS, DEFAULT_WORKERS, FileStore,
    LivePushDispatcher, RelayState, bind_listener, now_unix_secs, serve,
};

struct CliArgs {
    listen: String,
    data_dir: PathBuf,
    max_boxes: usize,
    workers: usize,
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut listen = "127.0.0.1:8091".to_string();
    let mut data_dir = PathBuf::from("./ember-relay-data");
    let mut max_boxes = DEFAULT_MAX_BOXES;
    let mut workers = DEFAULT_WORKERS;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "ember-relay {}\n\
                     Usage: ember-relay [--listen ADDR] [--data-dir PATH] [--max-boxes N] [--workers N]",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("ember-relay {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--listen" => {
                listen = it.next().ok_or("--listen requires a value")?;
            }
            "--data-dir" => {
                data_dir = PathBuf::from(it.next().ok_or("--data-dir requires a value")?);
            }
            "--max-boxes" => {
                let raw = it.next().ok_or("--max-boxes requires a value")?;
                max_boxes = raw.parse().map_err(|_| "invalid --max-boxes value")?;
            }
            "--workers" => {
                let raw = it.next().ok_or("--workers requires a value")?;
                workers = raw.parse().map_err(|_| "invalid --workers value")?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(Some(CliArgs {
        listen,
        data_dir,
        max_boxes,
        workers,
    }))
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(Some(a)) => a,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let store = match FileStore::open(&args.data_dir, args.max_boxes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "error: failed to open data dir {}: {e}",
                args.data_dir.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let apns = ApnsConfig::from_env();
    let state = Arc::new(RelayState::with_async_push(
        store,
        Arc::new(LivePushDispatcher::new(apns)),
        DEFAULT_PUSH_WORKERS,
    ));

    let (listener, local_addr) = match bind_listener(&args.listen) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("error: failed to bind {}: {e}", args.listen);
            return ExitCode::FAILURE;
        }
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    let sweep_state = Arc::clone(&state);
    let sweep_stop = Arc::clone(&shutdown);
    thread::spawn(move || {
        while !sweep_stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(600));
            if !sweep_stop.load(Ordering::Relaxed) {
                let _ = sweep_state.sweep_expired(now_unix_secs());
            }
        }
    });

    eprintln!(
        "ember-relay {} listening on http://{} (data: {}, workers: {})",
        env!("CARGO_PKG_VERSION"),
        local_addr,
        args.data_dir.display(),
        args.workers
    );

    if let Err(e) = serve(listener, state, args.workers, shutdown) {
        eprintln!("error: server failed: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
