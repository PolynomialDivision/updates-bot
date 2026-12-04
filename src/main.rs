//! updates-bot: which deployed software has updates. This binary is so far the engine's command
//! line; the Matrix side comes on top of it.
//!
//! ```text
//! updates-bot --check-config CONFIG.toml
//! updates-bot --once --software DIR --state DB [--fixtures DIR | --record DIR] [--json] [CONFIG.toml]
//! ```
//!
//! `--once` runs one round against the software directory and prints every component's state:
//! text for people, `--json` for comparing with Renovate. `--fixtures` answers every request
//! from a recording instead of the network; `--record` makes one. Logs go to stderr.

mod text;

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use anyhow::{bail, Context, Result};
use tokio_util::sync::CancellationToken;
use updates_engine::{
    clock::{Jitter, SystemClock},
    config::EngineConfig,
    http::{Http, HttpOptions, Recorded},
    store::Store,
    Engine,
};

/// The command line.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    config: PathBuf,
    check_config: bool,
    once: bool,
    software: Option<PathBuf>,
    state: Option<PathBuf>,
    fixtures: Option<PathBuf>,
    record: Option<PathBuf>,
    json: bool,
}

const USAGE: &str =
    "usage: updates-bot --check-config CONFIG.toml | updates-bot --once --software DIR \
                     --state DB [--fixtures DIR | --record DIR] [--json] [CONFIG.toml]";

impl Args {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut parsed = Args {
            config: PathBuf::from("config.toml"),
            check_config: false,
            once: false,
            software: None,
            state: None,
            fixtures: None,
            record: None,
            json: false,
        };
        let mut config = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || {
                args.next()
                    .map(PathBuf::from)
                    .with_context(|| format!("{arg} needs a path"))
            };
            match arg.as_str() {
                "--check-config" => parsed.check_config = true,
                "--once" => parsed.once = true,
                "--json" => parsed.json = true,
                "--software" => parsed.software = Some(value()?),
                "--state" => parsed.state = Some(value()?),
                "--fixtures" => parsed.fixtures = Some(value()?),
                "--record" => parsed.record = Some(value()?),
                _ if !arg.starts_with('-') && config.is_none() => config = Some(PathBuf::from(arg)),
                _ => bail!("unknown argument {arg:?}; {USAGE}"),
            }
        }
        if parsed.check_config {
            if parsed.once || config.is_none() {
                bail!("--check-config takes a configuration file and nothing else");
            }
        } else if !parsed.once {
            bail!("nothing to do: the bot itself is not built yet; {USAGE}");
        } else if parsed.software.is_none() || parsed.state.is_none() {
            bail!("--once needs --software DIR and --state DB");
        }
        if parsed.fixtures.is_some() && parsed.record.is_some() {
            bail!("--fixtures and --record exclude each other");
        }
        if let Some(config) = config {
            parsed.config = config;
        }
        Ok(parsed)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("updates-bot: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let args = Args::parse(std::env::args().skip(1))?;
    init_logging();
    let text = std::fs::read_to_string(&args.config)
        .with_context(|| format!("reading {}", args.config.display()))?;
    let (config, rules) = match EngineConfig::from_toml(&text) {
        Ok(read) => read,
        Err(errors) => {
            for error in &errors {
                eprintln!("{}: {error}", args.config.display());
            }
            bail!("{} problem(s) in {}", errors.len(), args.config.display());
        }
    };
    if args.check_config {
        println!(
            "{}: {} rule(s), platform {}, valid",
            args.config.display(),
            config.rules.len(),
            config.check.platform
        );
        return Ok(ExitCode::SUCCESS);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(once(args, config, rules))
}

async fn once(
    args: Args,
    config: EngineConfig,
    rules: updates_engine::config::Rules,
) -> Result<ExitCode> {
    let clock = Arc::new(SystemClock);
    let jitter = Arc::new(Jitter::from_time());
    let options = HttpOptions::default();
    let http = match &args.fixtures {
        Some(dir) => Http::recorded(
            Arc::new(Recorded::from_dir(dir).map_err(anyhow::Error::msg)?),
            options,
            clock,
            jitter,
        ),
        None => Http::live(options, clock, jitter).map_err(anyhow::Error::msg)?,
    };
    let http = match &args.record {
        Some(dir) => http
            .record_into(dir)
            .with_context(|| format!("recording into {}", dir.display()))?,
        None => http,
    };
    let state = args.state.as_deref().expect("checked by Args::parse");
    let store = Arc::new(Store::open(state)?);
    let engine = Engine::new(&config, rules, http.clone(), store);

    let cancel = CancellationToken::new();
    tokio::spawn(stop_on_signal(cancel.clone()));
    let software = args.software.as_deref().expect("checked by Args::parse");
    let report = engine.round(software, &cancel).await?;
    http.finish_recording().context("writing the recording")?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", text::render(&report));
    }
    Ok(if report.interrupted {
        ExitCode::from(130)
    } else {
        ExitCode::SUCCESS
    })
}

/// SIGTERM (docker stop) or Ctrl-C: the round stops starting checks and ends cleanly.
async fn stop_on_signal(cancel: CancellationToken) {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(term) => term,
                Err(e) => {
                    tracing::warn!("no SIGTERM handler: {e}");
                    let _ = ctrl_c.await;
                    cancel.cancel();
                    return;
                }
            };
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
    tracing::info!("stopping: the round ends after the checks already written");
    cancel.cancel();
}

/// Logs on stderr, so stdout carries the report alone.
fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("updates_bot=info,updates_engine=info,warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<Args> {
        Args::parse(list.iter().map(|s| s.to_string()))
    }

    #[test]
    fn the_command_line_is_read() {
        let once = args(&[
            "--once",
            "--software",
            "sw",
            "--state",
            "s.db",
            "--json",
            "c.toml",
        ])
        .unwrap();
        assert!(once.once && once.json);
        assert_eq!(once.config, PathBuf::from("c.toml"));
        assert_eq!(once.software, Some(PathBuf::from("sw")));
        assert!(args(&["--check-config", "c.toml"]).unwrap().check_config);
        assert!(args(&["--check-config"]).is_err());
        assert!(args(&["--once", "--software", "sw"]).is_err());
        assert!(args(&[]).is_err());
        assert!(args(&[
            "--once",
            "--software",
            "a",
            "--state",
            "b",
            "--fixtures",
            "f",
            "--record",
            "r"
        ])
        .is_err());
        assert!(args(&["--bogus"]).is_err());
    }
}
