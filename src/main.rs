//! updates-bot: which deployed software has updates, said once a week in a room, and at once
//! for a security fix ready to install.
//!
//! ```text
//! updates-bot [CONFIG.toml]                       the bot
//! updates-bot --check-config CONFIG.toml
//! updates-bot --once --software DIR --state DB [--fixtures DIR | --record DIR] [--json | --report] [CONFIG.toml]
//! ```
//!
//! `--once` runs one round against the software directory and prints every component's state:
//! text for people, `--json` for comparing with Renovate, `--report` the report as the room
//! would get it (its plain text). `--fixtures` answers every request from a recording instead
//! of the network; `--record` makes one. Logs go to stderr.

mod commands;
mod config;
mod messages;
mod metrics;
mod sent;
mod service;
mod text;
mod view;

#[cfg(test)]
mod bot_tests;
#[cfg(test)]
mod message_tests;
#[cfg(test)]
mod testing;

use std::{path::PathBuf, process::ExitCode, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use mxbot_common::{
    dispatch::{Command, Event, InboundBuilder, Rooms},
    format::Message,
    matrix_sdk::{
        ruma::{EventId, OwnedRoomId},
        Room,
    },
    outbox, reaction,
    schedule::{self, Delivery, Job, JsonLedger, Rule},
    send::{self, Occurrence, Retry, SendKey},
    supervise::{supervise_ticking, Alive},
    Bot,
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use updates_engine::{
    advisories::GitHubAdvisories,
    clock::{Clock, Jitter, SystemClock},
    config::EngineConfig,
    http::{Http, HttpOptions, Recorded},
    store::Store,
    Engine,
};

use crate::{
    commands::COMMANDS,
    config::Config,
    service::{Core, CoreParts, MUTE},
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
    report: bool,
}

const USAGE: &str = "usage: updates-bot [CONFIG.toml] | updates-bot --check-config CONFIG.toml | \
                     updates-bot --once --software DIR --state DB [--fixtures DIR | --record DIR] \
                     [--json | --report] [CONFIG.toml]";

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
            report: false,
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
                "--report" => parsed.report = true,
                "--software" => parsed.software = Some(value()?),
                "--state" => parsed.state = Some(value()?),
                "--fixtures" => parsed.fixtures = Some(value()?),
                "--record" => parsed.record = Some(value()?),
                _ if !arg.starts_with('-') && config.is_none() => config = Some(PathBuf::from(arg)),
                _ => bail!("unknown argument {arg:?}; {USAGE}"),
            }
        }
        let once_flags = parsed.software.is_some()
            || parsed.state.is_some()
            || parsed.fixtures.is_some()
            || parsed.record.is_some()
            || parsed.json
            || parsed.report;
        if parsed.check_config {
            if parsed.once || once_flags || config.is_none() {
                bail!("--check-config takes a configuration file and nothing else");
            }
        } else if parsed.once {
            if parsed.software.is_none() || parsed.state.is_none() {
                bail!("--once needs --software DIR and --state DB");
            }
        } else if once_flags {
            bail!("these flags go with --once; {USAGE}");
        }
        if parsed.fixtures.is_some() && parsed.record.is_some() {
            bail!("--fixtures and --record exclude each other");
        }
        if parsed.json && parsed.report {
            bail!("--json and --report exclude each other");
        }
        if let Some(config) = config {
            parsed.config = config;
        }
        Ok(parsed)
    }
}

fn main() -> ExitCode {
    mxbot_common::health::check_if_asked();
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("updates-bot: {e:#}");
            return ExitCode::FAILURE;
        }
    };
    if args.check_config {
        return match check_config(&args.config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}: {e:#}", args.config.display());
                // EX_CONFIG, so that a deployment tells a refused config from any other failure
                ExitCode::from(78)
            }
        };
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("updates-bot: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = if args.once {
        init_stderr_logging();
        runtime.block_on(once(args))
    } else {
        runtime
            .block_on(run_bot(args.config))
            .map(|()| ExitCode::SUCCESS)
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("updates-bot: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn check_config(path: &std::path::Path) -> Result<()> {
    let config = Config::load(path)?;
    let (engine, _) = config.engine()?;
    config.bot()?;
    let s = &config.updates;
    println!(
        "{}: {} rule(s), {} observed, platform {}, a round every {} min, the report {:?} {}, \
         valid",
        path.display(),
        engine.rules.len(),
        engine.observed.len(),
        engine.check.platform,
        s.interval.as_secs() / 60,
        s.report_day,
        s.report_time
    );
    Ok(())
}

// ── the bot ──────────────────────────────────────────────────────────────────────────────

async fn run_bot(path: PathBuf) -> Result<()> {
    // the bot and its engine (a crate of its own in this workspace) at info
    mxbot_common::logging::init_crates(&["updates_bot", "updates_engine"]);
    let config = Config::load(&path)?;
    let (engine_config, rules) = config.engine()?;
    let settings = config.bot()?;
    let zone = config.zone()?;
    let updates = config.updates.clone();

    let store_dir = mxbot_common::config::store_path_from_env();
    let bot = Bot::builder("updates-bot", env!("CARGO_PKG_VERSION"))
        .store_path(&store_dir)
        .admin_help(COMMANDS.admin_help())
        .start(&settings.matrix, &settings.security)
        .await?;

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let jitter = Arc::new(Jitter::from_time());
    let http = Http::live(HttpOptions::default(), clock.clone(), jitter.clone())
        .map_err(anyhow::Error::msg)?;
    let database = updates
        .database
        .clone()
        .unwrap_or_else(|| store_dir.join("updates.sqlite"));
    let store = Arc::new(Store::open(&database)?);
    let sent = sent::Sent::open(&store_dir.join("bot.sqlite")).await?;
    let core = Arc::new(Core::new(CoreParts {
        engine: with_advisories(
            Engine::new(&engine_config, rules, http.clone(), store.clone()),
            &engine_config,
            http,
            store,
        ),
        sent,
        room: settings.room.clone(),
        software: updates.software.clone(),
        clock,
        zone,
        reminder_weeks: updates.reminder_weeks,
        urgent_hours: updates.urgent_hours,
        interval: updates.interval,
        client: Some(bot.client.clone()),
        admins: bot.admins(),
        metrics: Some(metrics::Metrics::new()),
    }));
    if let Some(metrics) = &core.metrics {
        metrics.publish(&core.snapshot()?, core.now());
    }

    // SIGTERM: the running round stops starting checks and ends with what is written
    let stop = CancellationToken::new();
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            mxbot_common::sync::stop_requested().await;
            stop.cancel();
        });
    }

    inbound(&bot, core.clone(), settings.room.clone(), stop.clone())
        .start()
        .await?;
    info!("Performing initial sync...");
    bot.initial_sync().await;

    let interval = updates.interval;
    supervise_ticking(
        "updates rounds",
        interval + interval / 10 + Duration::from_secs(3600),
        {
            let (core, stop) = (core.clone(), stop.clone());
            move |alive| round_loop(core, alive, jitter, interval, stop)
        },
    );
    supervise_ticking("updates outbox", Duration::from_secs(30 * 60), {
        let (client, outbox) = (bot.client.clone(), core.sent.outbox.clone());
        move |alive| outbox_loop(client, outbox, alive)
    });
    supervise_ticking("updates urgent", Duration::from_secs(60 * 60), {
        let core = core.clone();
        move |alive| urgent_loop(core, alive)
    });
    let job = weekly_job(&updates, zone);
    let within = job.stall_after(Duration::from_secs(10 * 60));
    let ledger = JsonLedger::open(store_dir.join("schedule.json")).await?;
    supervise_ticking("updates weekly", within, {
        let core = core.clone();
        move |alive| {
            schedule::run(job, ledger, alive, move |slot| {
                let core = core.clone();
                async move { core.weekly(&slot, core.now()).await }
            })
        }
    });

    let ended = bot.run().await;
    // the round's checks were dropped at the stop; its last writes take a moment
    if tokio::time::timeout(Duration::from_secs(1), core.round_ended())
        .await
        .is_err()
    {
        warn!("Stopping while a round still writes");
    }
    ended
}

/// The weekly report: the configured day and time, caught up until the next slot.
fn weekly_job(updates: &config::Settings, zone: mxbot_common::clock::Zone) -> Job {
    let rule = Rule::Weekly {
        day: updates.report_day,
        at: updates.report_time,
    };
    Job::new(
        "weekly report",
        zone,
        Delivery::AtLeastOnce,
        Duration::from_secs(7 * 86_400),
        move || Some(rule.clone()),
    )
    .entry("weekly")
    .until_next()
}

fn inbound(
    bot: &Bot,
    core: Arc<Core>,
    room: OwnedRoomId,
    stop: CancellationToken,
) -> InboundBuilder {
    bot.inbound()
        .commands(COMMANDS)
        .rooms(Rooms::only([room]))
        .on_command(move |event: Event, command: Command| {
            let (core, stop) = (core.clone(), stop.clone());
            async move { handle(core, event, command, stop).await }
        })
}

/// Answer a command, as a reply, under a key of the command's event (a command handled
/// again after a restart is answered once).
async fn handle(core: Arc<Core>, event: Event, command: Command, stop: CancellationToken) {
    let key = SendKey::new("answer", Occurrence::from(&event.event_id));
    if command.is("check") {
        // a round takes a while: the pipeline goes on, the answer comes when it is done
        tokio::spawn(async move {
            let message = commands::check(&core, command.rest(), &stop).await;
            reply(&event.room, &event.event_id, message, &key).await;
        });
        return;
    }
    let message =
        commands::answer(&core, &command.call, &command.text, event.sender.as_str()).await;
    match message {
        Ok(None) => {}
        Ok(Some(message)) => reply(&event.room, &event.event_id, Ok(message), &key).await,
        Err(e) => reply(&event.room, &event.event_id, Err(e), &key).await,
    }
}

async fn reply(room: &Room, to: &EventId, message: Result<Message>, key: &SendKey) {
    let message = match message {
        Ok(message) => message,
        Err(e) => {
            error!("A command failed: {e:#}");
            messages::note("That did not work; the bot's log says why.")
        }
    };
    if let Err(e) = send::post(room, &message.reply_to(to), key).await {
        warn!("Could not answer a command: {e}");
    }
}

/// Rounds, `interval` apart (a tenth either way), counted from the last round the store
/// knows: a restart or a deploy starts no extra round. All sources down is an outage of
/// theirs, not a failure of the bot.
async fn round_loop(
    core: Arc<Core>,
    alive: Alive,
    jitter: Arc<Jitter>,
    interval: Duration,
    stop: CancellationToken,
) {
    alive.expect_every(interval * 2);
    loop {
        alive.tick();
        let now = core.now();
        let last = core
            .snapshot()
            .ok()
            .and_then(|s| s.last_round)
            .map(|r| r.started_at);
        let wait = next_wait(last, now, interval, &jitter);
        core.set_next_round(Some(now + wait.as_secs() as i64));
        alive.next_due(Some(std::time::SystemTime::now() + wait));
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = stop.cancelled() => std::future::pending::<()>().await,
        }
        alive.tick();
        match core.round(None, &stop).await {
            Ok((summary, _)) if summary.unavailable => {
                alive.unavailable("no source answered");
            }
            Ok(_) => alive.ok(),
            Err(e) => {
                error!("A round failed: {e:#}");
                alive.failed(format!("{e:#}"));
            }
        }
    }
}

/// Until the next round: `interval` after the last, a tenth either way, at least two
/// minutes (the first sync settles).
fn next_wait(last: Option<i64>, now: i64, interval: Duration, jitter: &Jitter) -> Duration {
    let tenth = interval.as_secs() / 10;
    let spread = jitter.below(2 * tenth + 1) as i64 - tenth as i64;
    let due = match last {
        Some(last) => last + interval.as_secs() as i64 + spread,
        None => now,
    };
    Duration::from_secs((due - now).max(120) as u64)
}

/// Sends what the outbox holds; an urgent message gets its 🔕 button.
async fn outbox_loop(
    client: mxbot_common::matrix_sdk::Client,
    outbox: Arc<outbox::Outbox<outbox::sqlite::SqliteStore>>,
    alive: Alive,
) {
    let buttons = Buttons;
    loop {
        alive.tick();
        match outbox.deliver_with(&client, &buttons).await {
            Ok(round) => match &round.error {
                Some(error) if round.waiting > 0 => alive.unavailable(error),
                _ => alive.ok(),
            },
            Err(e) => {
                error!("The outbox failed: {e:#}");
                alive.failed(format!("{e:#}"));
            }
        }
        outbox.wait(Duration::from_secs(10 * 60)).await;
    }
}

/// Every row is made when it is queued; an urgent one is followed by its 🔕 button.
struct Buttons;

impl outbox::Sender for Buttons {
    async fn send(&self, _room: &Room, _row: &outbox::Row, _retry: Retry) -> outbox::Sent {
        outbox::Sent::Failed("every message is made when it is queued".to_owned())
    }

    async fn after_send(&self, room: &Room, row: &outbox::Row, event_id: &EventId) -> bool {
        reaction::seed(room, event_id, &[MUTE], &row.send_key()).await;
        true
    }
}

/// Urgent findings held outside the urgent hours go out when they begin.
async fn urgent_loop(core: Arc<Core>, alive: Alive) {
    const EVERY: Duration = Duration::from_secs(15 * 60);
    loop {
        alive.tick();
        let now = core.now();
        match core.tell_urgent(now).await {
            Ok(()) => alive.ok(),
            Err(e) => alive.failed(format!("{e:#}")),
        }
        let begin = core.urgent_hours_from(now + EVERY.as_secs() as i64);
        let wait = (begin - now).clamp(60, EVERY.as_secs() as i64);
        tokio::time::sleep(Duration::from_secs(wait as u64)).await;
    }
}

/// GitHub's repository advisories, unless `[advisories] enabled = false`.
fn with_advisories(engine: Engine, config: &EngineConfig, http: Http, store: Arc<Store>) -> Engine {
    if !config.advisories.enabled {
        return engine;
    }
    engine.with_advisories(Arc::new(GitHubAdvisories::new(
        http,
        store,
        config.check.github_token.clone(),
        config.advisories.clone(),
    )))
}

// ── --once ───────────────────────────────────────────────────────────────────────────────

async fn once(args: Args) -> Result<ExitCode> {
    let config = Config::load(&args.config)?;
    let (engine_config, rules) = config.engine()?;
    let zone = config.zone()?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let jitter = Arc::new(Jitter::from_time());
    let options = HttpOptions::default();
    let http = match &args.fixtures {
        Some(dir) => Http::recorded(
            Arc::new(Recorded::from_dir(dir).map_err(anyhow::Error::msg)?),
            options,
            clock.clone(),
            jitter,
        ),
        None => Http::live(options, clock.clone(), jitter).map_err(anyhow::Error::msg)?,
    };
    let http = match &args.record {
        Some(dir) => http
            .record_into(dir)
            .with_context(|| format!("recording into {}", dir.display()))?,
        None => http,
    };
    let state = args.state.as_deref().expect("checked by Args::parse");
    let store = Arc::new(Store::open(state)?);
    let engine = with_advisories(
        Engine::new(&engine_config, rules, http.clone(), store.clone()),
        &engine_config,
        http.clone(),
        store,
    );

    let cancel = CancellationToken::new();
    tokio::spawn(stop_on_signal(cancel.clone()));
    let software = args.software.as_deref().expect("checked by Args::parse");
    let report = engine.round(software, &cancel).await?;
    http.finish_recording().context("writing the recording")?;
    let snapshot = engine.snapshot(clock.now())?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if args.report {
        // nothing was told yet here: the report as the first inventory would be
        let board = view::Board::of(&snapshot, &sent::Told::default(), clock.now());
        let message = messages::report(&board, messages::Heading::First);
        println!(
            "{}",
            message.to_json(None)["body"].as_str().unwrap_or_default()
        );
    } else {
        print!("{}", text::render(&report));
        print!("{}", text::decisions(&snapshot, &messages::Times(zone)));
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
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(term) => term,
        Err(e) => {
            warn!("no SIGTERM handler: {e}");
            let _ = ctrl_c.await;
            cancel.cancel();
            return;
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term.recv() => {}
    }
    info!("stopping: the round ends after the checks already written");
    cancel.cancel();
}

/// Logs on stderr, so stdout carries the report alone.
fn init_stderr_logging() {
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
        let bot = args(&["/app/config/config.toml"]).unwrap();
        assert!(!bot.once && !bot.check_config);
        assert_eq!(args(&[]).unwrap().config, PathBuf::from("config.toml"));
        assert!(args(&["--json"]).is_err());
        assert!(args(&[
            "--once",
            "--software",
            "a",
            "--state",
            "b",
            "--json",
            "--report"
        ])
        .is_err());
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

    #[test]
    fn check_config_takes_the_example() {
        let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        check_config(&example).unwrap();
    }

    #[test]
    fn rounds_keep_their_interval_across_restarts() {
        let jitter = Jitter::seeded(7);
        let six = Duration::from_secs(6 * 3600);
        // never a round: soon after the start
        assert_eq!(
            next_wait(None, 1000, six, &jitter),
            Duration::from_secs(120)
        );
        // a round an hour ago: about five hours on, within a tenth of the interval
        for _ in 0..50 {
            let wait = next_wait(Some(0), 3600, six, &jitter).as_secs();
            assert!(
                (5 * 3600 - 2160..=5 * 3600 + 2160).contains(&wait),
                "{wait}"
            );
        }
        // overdue: two minutes
        assert_eq!(
            next_wait(Some(0), 10 * 3600, six, &jitter),
            Duration::from_secs(120)
        );
    }
}
