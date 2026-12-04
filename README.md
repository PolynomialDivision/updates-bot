# updates-bot

Tells a Matrix room which of the server's software has updates: what the next update run
will bring, what needs a decision, which security fixes are ready. It reads the software
directory the deploy writes (one `<stack>.json` per stack: images, pins, digests), asks the
registries and release pages, and keeps what it found in a SQLite database.

The work is split in two crates:

- `engine/` (`updates-engine`): the inventory, the registries and sources, version rules,
  findings, decisions. No Matrix. Its tests run against recorded answers.
- the bot (`src/`): rounds, the weekly report, urgent messages, commands and metrics, on
  `mxbot-common`.

## What is sent when

| When | What |
|------|------|
| after the first complete round | the first inventory, once |
| weekly slot (default Monday 09:00), something new since the last report | the weekly report |
| weekly slot, nothing new, findings open, last report older than 4 weeks | a reminder |
| weekly slot otherwise | nothing |
| a new security fix of level high or above, installable | one message per round for all new ones, within the urgent hours (default 08:00-22:00), else at the next allowed time; once per finding |
| restart, deploy, a source down, a stack missing for a while | nothing |

Every message is kept and queued in one transaction with a fixed key: a stop between
sending and recording sends nothing twice. A weekly slot missed while the bot was down is
caught up until the next one.

A report has at most about 25 lines; the rest is `and n more: !updates`.

```
**Software updates** · 2 new, 8 open

**Security** (1)
- authentik 2026.8.7 → 2026.8.9 · GHSA-xxxx-xxxx-xxxx, high · [advisory](…)

**With the next update run** (4)
- grafana 13.3.2 → 13.3.4 · [notes](…) · new
- jitsi stable-11509-1 → stable-11510 · [notes](…) · ×4 · new
- postgres 19.0-alpine · rebuilt · 4 stacks

**Needs a decision** (2)
- nextcloud 35.0.3-fpm → 36.0.1-fpm · major · [notes](…)

Behind their branch: calendar-bot 3 commits

1 could not be checked · `!updates status`
```

"New" is a finding no earlier message showed. The bot remembers a finding by component,
slot and target, not by its row in the engine's database: either database may be lost or
restored alone without hiding something new or telling something old as new (a lost
`bot.sqlite` gives a first inventory again). A finding that ended (installed, gone) and
comes back is new again. Snoozed and ignored findings are left out and counted in the
footer; what could not be checked is only counted there.

## Commands

| Command | Who | What |
|---------|-----|------|
| `!updates [name]` | room members | what is open, in full; with a name: one component |
| `!updates status` | room members | rounds, sources, what could not be checked, stale inventory |
| `!updates ignored` | room members | what is snoozed or ignored |
| `!updates check [name]` | admins | a round now (one at a time) |
| `!updates snooze <name> <duration>` | admins | not in reports until then (`7d`, `4w`) |
| `!updates ignore <name> [version\|all]` | admins | never report this version, or the component |
| `!updates resume <name>` | admins | report it again (lifts snooze, ignore and 🔕) |

A name is a component key (`stack/service`), an image, its last segment, a group or a
stack; a change must name exactly one release. An urgent finding breaks through a snooze
or a version ignore. An admin's 🔕 on an urgent message means "seen, no more reminders"
(read again after the bot was away); `resume` takes it back, and a 🔕 given before the
resume does not count again. Decisions are kept in the engine database and show in
`--once` too.

## Metrics

Through the status file (`mxbot_common::status`): `components{state}`,
`open_findings{level}`, `oldest_open_finding_age_seconds`,
`last_complete_round_timestamp_seconds`, `source_up{host}`, `source_failed_checks{host}`,
`stale_stacks`, and `component{stack,component,installed,available,level}` for a table.

## Running

```
updates-bot config.toml                      # the bot
updates-bot --check-config config.toml       # check the config, print what it would do
updates-bot --once --software DIR --state DB [--fixtures DIR | --record DIR] [--json | --report] config.toml
```

`--once` runs one round without Matrix and prints the state (`--json`: the machine form,
`--report`: the report as the room would get it). `--record DIR` keeps every answer;
`--fixtures DIR` answers from such a recording and never goes to the network.

See `config.example.toml` for the settings and `DEPLOY.md` for the deployment.

## Development

```
tools/bots/bot-local.sh updates-bot quick updates   # from house-infra
tools/bots/bot-local.sh updates-bot all updates     # before a commit
```

The messages are `insta` snapshots in `src/snapshots/`; after a change of text, review them
with `cargo insta review` (or run with `INSTA_UPDATE=always` and read the diff).
