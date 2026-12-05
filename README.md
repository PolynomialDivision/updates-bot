# updates-bot

Tells a Matrix room which of the server's software has updates: what the next update run
will bring, what needs a decision, which security fixes are ready, and which devices and
operating systems need an update by hand. It reads the software directory the deploy writes
(one `<stack>.json` per stack: images, pins, digests) and, for devices, named queries at a
Prometheus proxy; it asks the registries and release pages, and keeps what it found in a
SQLite database.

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

**By hand** (2)
- Unraid 7.3.0 → 7.4.1 · [notes](…)
- UniFi U6 Lite 6.7.57.15670 ×6 · firmware update available

Behind their branch: calendar-bot 3 commits

1 could not be checked · `!updates status`
```

"New" is a finding no earlier message showed. The bot remembers a finding by component,
slot and target, not by its row in the engine's database: either database may be lost or
restored alone without hiding something new or telling something old as new (a lost
`bot.sqlite` gives a first inventory again). A finding that ended (installed, gone) and
comes back is new again. Snoozed and ignored findings are left out and counted in the
footer; what could not be checked is only counted there.

## Devices and operating systems

`[[observed]]` entries (contract 3, see `config.example.toml`) add components the software
directory does not know: `host/<id>`, or one per device (`host/<id>/<device>`) with `each`.
The installed version comes from a named query at the Prometheus proxy (`[prometheus]`,
only `GET <url>/named/<name>`), or is written into the entry (`installed = "1.2.3"`) for
what no query knows. What is newest comes from:

| `latest` | What it means |
|----------|---------------|
| `unraid-releases` | Unraid's release endpoint (not documented): only a clear answer is "current" or an update, anything else is "unknown" |
| `github-tags:<owner>/<repo>` | the repository's tags under the entry's `versioning`; a hotfix counter (`26.7.10_2`, the regex group `build`) counts only when the installed version has one too |
| `flag:<query>` | a named query with 1 (an update is there, its version unknown) or 0 per device |
| `none` | not checked, for the reason in `notes` (listed in `!updates status`, not counted as a failure) |

A query that fails changes nothing (the devices keep their findings and show as
unavailable); a device missing from a successful answer is away, kept 30 days. A flag ends
when the device reports another version. Devices of the same name and version share a line.
A stack file `host.json` is skipped: the name belongs to these components.

## Security advisories

The published repository advisories on GitHub of each component's source (the image's
`org.opencontainers.image.source` label, a rule's `source_repository`, or a rule's
`advisories = "<owner>/<name>"` for a repository of many products, with `advisory_package`
naming the product), read once a day per repository (`[advisories] every`). A device is
asked only when a rule names its repository; a build that follows a branch is not asked.

A finding is **confirmed** only when every entry of the advisory for the component's
package reads in a small strict grammar (see `engine/src/ranges.rs`: comparisons, comma
lists, Nextcloud's branches), the installed version is inside a branch and a fixed version
is named. It is urgent when an image with the fix is out and the advisory states a severity
of `urgent_from` (default high) or above; otherwise it waits for the weekly report under
Security. Everything else that might concern a component (a range not read, another
package of the repository, a version that is no plain version, no fixed version) is
**possible**: listed in `!updates security` with the reason, counted in reports, never sent.
A withdrawn advisory ends its finding. A list that could not be read (an error, or fewer
than `reserve` GitHub requests left in the hour) is "not read" in `!updates status`, a
gauge and a footer line, never "none"; what was found stays.

A rule's `security_notes` (a regex over the release notes, one line at a time) marks an
update "security fixes"; that is no finding.

`engine/tests/fixtures/advisories/ranges.txt` lists every range text of six recorded
repositories with what the parser reads.

## Commands

| Command | Who | What |
|---------|-----|------|
| `!updates [name]` | room members | what is open, in full; with a name: one component |
| `!updates status` | room members | rounds, sources, what could not be checked, advisories not read, stale inventory |
| `!updates security` | room members | security advisories: confirmed, possible (with why), not read or not compared |
| `!updates ignored` | room members | what is snoozed or ignored |
| `!updates check [name]` | admins | a round now (one at a time) |
| `!updates snooze <name> <duration>` | admins | not in reports until then (`7d`, `4w`) |
| `!updates ignore <name> [version\|all]` | admins | never report this version, or the component |
| `!updates resume <name>` | admins | report it again (lifts snooze, ignore and 🔕) |

A name is a component key (`stack/service`), an image, its last segment, a group, a
stack or a device's name (blanks allowed: `!updates snooze UniFi U6 Lite 4w`); a change
must name exactly one release. Ignoring a device's flag (it has no version) covers the
flag while the device reports the version it had then. `ignore <name> all` leaves the
component's advisories out of `!updates security` too. An urgent finding breaks through a snooze
or a version ignore. An admin's 🔕 on an urgent message means "seen, no more reminders"
(read again after the bot was away); `resume` takes it back, and a 🔕 given before the
resume does not count again. Decisions are kept in the engine database and show in
`--once` too.

## Metrics

Through the status file (`mxbot_common::status`): `components{state}`,
`open_findings{level}`, `oldest_open_finding_age_seconds`,
`last_complete_round_timestamp_seconds`, `source_up{host}`, `source_failed_checks{host}`,
`stale_stacks`, `advisories_unread_components`, `possible_advisories`, and
`component{stack,component,installed,available,level}` for a table.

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
