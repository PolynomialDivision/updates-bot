//! The bot against the mock homeserver, its sources answered from recordings, its clock moved
//! by the test: what `main` builds, with the parts a test needs to reach.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use futures_util::future::BoxFuture;
use mxbot_common::{
    clock::Zone,
    config::TimeOfDay,
    dispatch::{Command, Event, Inbound},
    matrix_sdk::ruma::{
        events::AnySyncTimelineEvent, serde::Raw, OwnedEventId, RoomId, TransactionId, UserId,
    },
    schedule::{Outcome, Rule},
    testing::{events, security, Homeserver},
    Bot,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use updates_engine::{
    check::Advisories,
    clock::{Jitter, ManualClock, Timestamp},
    config::EngineConfig,
    http::{Http, HttpOptions, Recorded},
    inventory::Component,
    store::{Advisory, Detail, Offer, Severity, Slot, Store},
    testing::{image, Answers},
    versions::Change,
    Engine, LookupError,
};
use wiremock::{matchers::path_regex, Mock, ResponseTemplate};

use crate::{
    commands::COMMANDS,
    sent::Sent,
    service::{utc, Core, CoreParts, Summary},
};

pub const ROOM: &str = "!updates:example.org";
pub const ADMIN: &str = "@admin:example.org";
pub const ALICE: &str = "@alice:example.org";
/// 2026-12-04T00:00:00Z, a Friday.
pub const T0: Timestamp = 1_796_342_400;
pub const HOUR: Timestamp = 3600;
pub const DAY: Timestamp = 86_400;

pub const HOST: &str = "registry.example";

pub fn room() -> &'static RoomId {
    <&RoomId>::try_from(ROOM).unwrap()
}

/// A registry with each `(repo, tags)`, every tag an image with linux/amd64 built from
/// `<repo>:<tag>`, and the release notes of `example/app` for every tag. The digests by
/// `repo:tag`.
pub fn registry(repos: &[(&str, &[&str])]) -> (Answers, HashMap<String, String>) {
    let mut answers = Answers::new();
    let mut digests = HashMap::new();
    let mut all_tags = Vec::new();
    for (repo, tags) in repos {
        answers = answers.tags(HOST, repo, tags);
        for tag in *tags {
            let (a, pushed) = answers.push(HOST, repo, tag, &format!("{repo}:{tag}"), true);
            answers = a;
            digests.insert(format!("{repo}:{tag}"), pushed.index);
            all_tags.push(*tag);
        }
    }
    all_tags.sort_unstable();
    all_tags.dedup();
    (answers.releases("example/app", &all_tags), digests)
}

/// An image pin of `repo:tag` from [`registry`].
pub fn pin(id: &str, repo: &str, tag: &str, digests: &HashMap<String, String>) -> Value {
    image(
        id,
        &format!("{HOST}/{repo}"),
        tag,
        &digests[&format!("{repo}:{tag}")],
    )
}

/// Advisories a test sets: for components whose image ends in `name`, an advisory fixed in
/// `fixed` (installable when the check offered that tag).
#[derive(Clone, Default)]
pub struct FakeAdvisories(Arc<Mutex<Vec<(String, String, Severity)>>>);

impl FakeAdvisories {
    pub fn add(&self, name: &str, fixed: &str, severity: Severity) {
        self.0
            .lock()
            .unwrap()
            .push((name.to_owned(), fixed.to_owned(), severity));
    }
}

impl Advisories for FakeAdvisories {
    fn check<'a>(
        &'a self,
        component: &'a Component,
        offers: &'a [Offer],
    ) -> BoxFuture<'a, Result<Vec<Offer>, LookupError>> {
        let list = self.0.lock().unwrap().clone();
        Box::pin(async move {
            Ok(list
                .into_iter()
                .filter(|(name, fixed, _)| {
                    component.name().ends_with(name.as_str()) && component.version() < fixed.as_str()
                })
                .map(|(_, fixed, severity)| Offer {
                    slot: Slot::Security,
                    change: Change::Patch,
                    target: "GHSA-abcd-1234-wxyz".into(),
                    digest: None,
                    detail: Detail {
                        advisory: Some(Advisory {
                            severity,
                            url: Some(
                                "https://github.com/example/app/security/advisories/GHSA-abcd-1234-wxyz"
                                    .into(),
                            ),
                            installable: offers
                                .iter()
                                .find(|o| o.target == fixed)
                                .map(|o| o.target.clone()),
                            fixed: Some(fixed),
                        }),
                        ..Detail::default()
                    },
                })
                .collect())
        })
    }
}

/// Others' reactions on the bot's messages, as `/relations` answers them: (target, sender,
/// key, when).
#[derive(Clone, Default)]
pub struct Taps(Arc<Mutex<Vec<Tap>>>);

/// target, sender, key, when
type Tap = (String, String, String, Timestamp);

impl Taps {
    /// A reaction given at [`T0`].
    pub fn give(&self, target: &str, sender: &str, key: &str) {
        self.give_at(target, sender, key, T0);
    }

    pub fn give_at(&self, target: &str, sender: &str, key: &str, at: Timestamp) {
        self.0
            .lock()
            .unwrap()
            .push((target.to_owned(), sender.to_owned(), key.to_owned(), at));
    }
}

impl wiremock::Respond for Taps {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let path = request.url.path().replace("%24", "$");
        let chunk: Vec<Value> = self
            .0
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, (target, ..))| path.contains(&format!("/relations/{target}/")))
            .map(|(n, (target, sender, key, at))| {
                json!({
                    "type": "m.reaction", "event_id": format!("$tap-{n}"),
                    "room_id": ROOM, "sender": sender, "origin_server_ts": at * 1000,
                    "content": {"m.relates_to": {"rel_type": "m.annotation", "event_id": target, "key": key}},
                })
            })
            .collect();
        ResponseTemplate::new(200).set_body_json(json!({ "chunk": chunk }))
    }
}

/// The bot, as `main` runs it, with its parts.
pub struct Bench {
    pub server: Homeserver,
    pub bot: Bot,
    pub inbound: Inbound,
    core: Arc<RwLock<Arc<Core>>>,
    pub clock: Arc<ManualClock>,
    pub recorded: Arc<Recorded>,
    pub advisories: FakeAdvisories,
    pub taps: Taps,
    pub dir: TempDir,
    rules: String,
    stop: CancellationToken,
    /// The databases the bot opens: the engine's and its own.
    databases: Mutex<(PathBuf, PathBuf)>,
}

impl Bench {
    pub async fn new() -> Bench {
        Self::with_rules("").await
    }

    pub async fn with_rules(rules: &str) -> Bench {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("software")).unwrap();
        let server = Homeserver::new().await;
        let store = dir.path().join("matrix");
        let bot = server
            .start_bot(
                &store,
                &security(&format!(
                    "admin_users = [\"{ADMIN}\"]\nallowed_rooms = \"all\"\n[admin_dm]\nrequire_encryption = false"
                )),
            )
            .await
            .unwrap();
        server.join(&bot, room()).await;
        server.accept_sends().await;
        server.serves_what_it_made().await;
        let taps = Taps::default();
        Mock::given(path_regex(r"/relations/[^/]+/m\.annotation"))
            .respond_with(taps.clone())
            .mount(server.server().server())
            .await;
        let clock = ManualClock::at(T0);
        let recorded = Arc::new(Recorded::new(Vec::new()));
        let advisories = FakeAdvisories::default();
        let stop = CancellationToken::new();
        let databases = (
            dir.path().join("updates.sqlite"),
            dir.path().join("bot.sqlite"),
        );
        let core = Arc::new(RwLock::new(Arc::new(
            make_core(
                &dir,
                &bot,
                rules,
                &clock,
                &recorded,
                &advisories,
                &databases,
            )
            .await,
        )));
        let inbound = {
            let (core, stop) = (core.clone(), stop.clone());
            bot.inbound()
                .commands(COMMANDS)
                .rooms(mxbot_common::dispatch::Rooms::only([room().to_owned()]))
                .on_command(move |event: Event, command: Command| {
                    let (core, stop) = (core.read().unwrap().clone(), stop.clone());
                    async move { crate::handle(core, event, command, stop).await }
                })
                .start()
                .await
                .unwrap()
        };
        let bench = Bench {
            server,
            bot,
            inbound,
            core,
            clock,
            recorded,
            advisories,
            taps,
            dir,
            rules: rules.to_owned(),
            stop,
            databases: Mutex::new(databases),
        };
        bench.deliver(Vec::new()).await;
        tokio::time::timeout(Duration::from_secs(5), bench.inbound.wait_caught_up())
            .await
            .expect("caught up");
        bench
    }

    pub fn core(&self) -> Arc<Core> {
        self.core.read().unwrap().clone()
    }

    /// The bot stops and starts again on the same files (its Matrix side stays).
    pub async fn restart(&self) {
        let databases = self.databases.lock().unwrap().clone();
        let core = make_core(
            &self.dir,
            &self.bot,
            &self.rules,
            &self.clock,
            &self.recorded,
            &self.advisories,
            &databases,
        )
        .await;
        *self.core.write().unwrap() = Arc::new(core);
    }

    /// [`Self::restart`] with the bot's database as `bot_db` (a copy taken earlier: a stop
    /// between two steps).
    pub async fn restart_from(&self, bot_db: PathBuf) {
        self.databases.lock().unwrap().1 = bot_db;
        self.restart().await;
    }

    /// [`Self::restart`] with the engine's database lost: a new, empty one (a new file; the
    /// old connection still has the old one).
    pub async fn lose_engine_db(&self) {
        let fresh = self.fresh_path("updates");
        self.databases.lock().unwrap().0 = fresh;
        self.restart().await;
    }

    /// [`Self::restart`] with the bot's own database lost: a new, empty one.
    pub async fn lose_bot_db(&self) {
        let fresh = self.fresh_path("bot");
        self.databases.lock().unwrap().1 = fresh;
        self.restart().await;
    }

    fn fresh_path(&self, name: &str) -> PathBuf {
        self.dir
            .path()
            .join(format!("{name}-{}.sqlite", TransactionId::new()))
    }

    /// The bot's database copied as it is now.
    pub fn copy_bot_db(&self) -> PathBuf {
        let copy = self
            .dir
            .path()
            .join(format!("copy-{}.sqlite", TransactionId::new()));
        let current = self.databases.lock().unwrap().1.clone();
        let conn = mxbot_common::sqlite::rusqlite::Connection::open(current).unwrap();
        conn.execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
            .unwrap();
        copy
    }

    /// `<stack>.json` with these components.
    pub fn stack(&self, stack: &str, components: Value) {
        let doc = json!({"schema": 1, "stack": stack, "release": "0123456789abcdef", "components": components});
        std::fs::write(
            self.dir
                .path()
                .join("software")
                .join(format!("{stack}.json")),
            serde_json::to_vec_pretty(&doc).unwrap(),
        )
        .unwrap();
    }

    pub fn remove(&self, stack: &str) {
        std::fs::remove_file(
            self.dir
                .path()
                .join("software")
                .join(format!("{stack}.json")),
        )
        .unwrap();
    }

    /// The sources answer this from now on.
    pub fn answer(&self, answers: &Answers) {
        self.recorded.replace(answers.routes());
    }

    pub fn at(&self, t: Timestamp) {
        self.clock.set(t);
    }

    /// A round as the loop runs it, then what it queued is delivered.
    pub async fn round(&self) -> Summary {
        let (summary, _) = self.core().round(None, &self.stop).await.unwrap();
        self.deliver_outbox().await;
        summary
    }

    /// The weekly slot due at the clock's time (the rule's latest), handled now.
    pub async fn weekly(&self) -> Outcome {
        let core = self.core();
        let rule = Rule::Weekly {
            day: chrono::Weekday::Mon,
            at: TimeOfDay::new(9, 0),
        };
        let slot = rule.latest(Zone::UTC, utc(core.now())).unwrap();
        let outcome = core.weekly(&slot, core.now()).await;
        self.deliver_outbox().await;
        outcome
    }

    /// The urgent loop's turn at the clock's time.
    pub async fn urgent_turn(&self) {
        let core = self.core();
        core.tell_urgent(core.now()).await.unwrap();
        self.deliver_outbox().await;
    }

    pub async fn deliver_outbox(&self) {
        let core = self.core();
        let round = core
            .sent
            .outbox
            .deliver_with(&self.bot.client, &crate::Buttons)
            .await
            .unwrap();
        assert!(round.failed.is_empty(), "{:?}", round.failed);
    }

    pub async fn deliver(&self, events: Vec<Raw<AnySyncTimelineEvent>>) {
        self.server
            .deliver(&self.bot.client, &self.inbound, room(), events)
            .await;
    }

    /// The room's messages, oldest first, once per transaction (a send repeated under its
    /// key is one message), without the answers to commands.
    pub async fn messages(&self) -> Vec<String> {
        self.sends()
            .await
            .into_iter()
            .filter(|(_, content)| content["m.relates_to"]["m.in_reply_to"].is_null())
            .map(|(_, content)| content["body"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    /// Body and HTML of the room's messages, for snapshots.
    pub async fn rendered(&self) -> Vec<String> {
        self.sends()
            .await
            .into_iter()
            .filter(|(_, content)| content["m.relates_to"]["m.in_reply_to"].is_null())
            .map(|(_, content)| render(&content))
            .collect()
    }

    /// Every message send, once per transaction: (path, content).
    async fn sends(&self) -> Vec<(String, Value)> {
        let mut seen = Vec::new();
        let mut out = Vec::new();
        for request in self.server.requests_to("/send/m.room.message/").await {
            let path = request.url.path().to_owned();
            if seen.contains(&path) {
                continue;
            }
            seen.push(path.clone());
            out.push((path, serde_json::from_slice(&request.body).unwrap()));
        }
        out
    }

    /// How many times a message was PUT, repeats under the same key included.
    pub async fn puts(&self) -> usize {
        self.server.requests_to("/send/m.room.message/").await.len()
    }

    /// The reactions the bot put under messages: (target, key).
    pub async fn buttons(&self) -> Vec<(String, String)> {
        self.server
            .sent()
            .await
            .into_iter()
            .filter(|s| s.event_type == "m.reaction")
            .map(|s| {
                (
                    s.relates_to().unwrap_or_default().to_owned(),
                    s.key().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    /// The event of the message queued under a key that starts with `prefix`.
    pub async fn event_of(&self, prefix: &str) -> OwnedEventId {
        let rows = self.core().sent.outbox.rows().await.unwrap();
        rows.into_iter()
            .find(|r| r.key.starts_with(prefix))
            .and_then(|r| r.event_id)
            .unwrap_or_else(|| panic!("no message sent under {prefix}"))
    }

    /// `body` from `sender` in the room; the bot's answer to it (body and HTML).
    pub async fn command(&self, sender: &str, body: &str) -> String {
        let id = OwnedEventId::try_from(format!("$cmd-{}", TransactionId::new())).unwrap();
        self.deliver(vec![events(room(), &UserId::parse(sender).unwrap())
            .text_msg(body)
            .event_id(&id)
            .into_raw_sync()])
            .await;
        for _ in 0..100 {
            let answers: Vec<Value> = self
                .sends()
                .await
                .into_iter()
                .map(|(_, c)| c)
                .filter(|c| c["m.relates_to"]["m.in_reply_to"]["event_id"] == id.as_str())
                .collect();
            if let Some(answer) = answers.first() {
                return render(answer);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no answer to {body:?}");
    }

    /// `body` from `sender`; that nothing answers it.
    pub async fn no_answer(&self, sender: &str, body: &str) {
        let before = self.puts().await;
        self.deliver(vec![events(room(), &UserId::parse(sender).unwrap())
            .text_msg(body)
            .into_raw_sync()])
            .await;
        self.server.settle().await;
        assert_eq!(self.puts().await, before, "{body:?} was answered");
    }
}

/// A message as a snapshot shows it: its type, the plain body and the HTML.
pub fn render(content: &Value) -> String {
    format!(
        "msgtype: {}\n--- body\n{}\n--- html\n{}",
        content["msgtype"].as_str().unwrap_or_default(),
        content["body"].as_str().unwrap_or_default(),
        content["formatted_body"].as_str().unwrap_or("(none)")
    )
}

async fn make_core(
    dir: &TempDir,
    bot: &Bot,
    rules: &str,
    clock: &Arc<ManualClock>,
    recorded: &Arc<Recorded>,
    advisories: &FakeAdvisories,
    (engine_db, bot_db): &(PathBuf, PathBuf),
) -> Core {
    let (config, rules) = EngineConfig::from_toml(rules).unwrap();
    let http = Http::recorded(
        recorded.clone(),
        HttpOptions {
            agent: "updates-bot/test".into(),
            timeout: Duration::from_secs(5),
            // a source that fails fails at once: the tests run on real time
            attempts: 1,
            ..HttpOptions::default()
        },
        clock.clone(),
        Arc::new(Jitter::seeded(1)),
    );
    let store = Arc::new(Store::open(engine_db).unwrap());
    let engine =
        Engine::new(&config, rules, http, store).with_advisories(Arc::new(advisories.clone()));
    // a copy is opened where it is: the old connection still has the file
    let sent = Sent::open(bot_db).await.unwrap();
    Core::new(CoreParts {
        engine,
        sent,
        room: room().to_owned(),
        software: dir.path().join("software"),
        clock: clock.clone(),
        zone: Zone::UTC,
        reminder_weeks: 4,
        urgent_hours: (TimeOfDay::new(8, 0), TimeOfDay::new(22, 0)),
        interval: Duration::from_secs(6 * 3600),
        client: Some(bot.client.clone()),
        admins: bot.admins(),
        metrics: None,
    })
}
