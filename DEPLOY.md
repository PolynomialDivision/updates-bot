# updates-bot: Deployment Guide

The bot runs like the other bots of the fleet: one container, its Matrix account and
session made by the deployment, its config rendered from a template and mounted read-only.
What is particular to it is the software directory it reads and the two databases it keeps.

## Step 1: Build the image

```bash
docker build -t <your-namespace>/updates-bot:<tag> .
```

The Dockerfile is the fleet's (cargo-chef, sccache, `cargo build --release --locked`): the
`Cargo.lock` must point at an `mxbot-common` that has the labelled gauges
(`mxbot_common::status::labelled_gauge`); after pushing a newer `mxbot-common`, run
`cargo update -p mxbot-common` here before building.

## Step 2: The room and the account

- A room for the reports. Its members may read (`!updates`, `status`, `ignored`); only
  `admin_users` may change (`check`, `snooze`, `ignore`, `resume`) and their 🔕 on an urgent
  message counts.
- The bot's account, invited to that room by someone in `allowed_inviters`; the room must
  be in `allowed_rooms`.

## Step 3: The config

Start from `config.example.toml`. Fill in `[matrix]` (or pass `MATRIX_ACCESS_TOKEN`),
`[security]`, `[updates] room`, and the `[[rules]]` your images need. Check it:

```bash
docker run --rm -v "$PWD/config.toml:/app/config/config.toml:ro" \
  <your-namespace>/updates-bot:<tag> updates-bot --check-config /app/config/config.toml
```

It prints the number of rules and observed entries, the platform, the interval and the
report time, or what is wrong (unknown keys included).

With `[[observed]]` entries that have a `query`, the bot must reach the Prometheus proxy
of `[prometheus] url` (the proxy answers `GET /named/<name>` only for the names in its own
configuration). An entry with `latest = "unraid-releases"` asks `releases.unraid.net`
once a round.

A GitHub token without any scope (`[check] github_token`) raises the limit for release
notes and followed branches from 60 to 5,000 requests an hour. Without one a round over a
house's worth of images may leave some notes out; nothing else changes.

## Step 4: Mounts

| In the container | What | Mode |
|------------------|------|------|
| `/app/config/config.toml` | the config | read-only |
| `/software` | the deploy's software directory, one `<stack>.json` per stack | read-only |
| `/app/store` | the Matrix store, `updates.sqlite` (findings, decisions), `bot.sqlite` (what was told, the outbox), `schedule.json` | read-write |
| `/app/status` | the status file (`MXBOT_STATUS_FILE=/app/status/status.json`) | read-write |

Keep `/app/store` in the backup. The two databases do not depend on each other's row ids:
a lost or older `updates.sqlite` loses snoozes, ignores and the cache (a 🔕 is read again
from its message), and the findings come back with the next round as they were told; a lost
`bot.sqlite` makes the next round send a first inventory again.

## Step 5: Try a round without Matrix

Before the bot joins the room, one round against the real directory shows what the first
inventory will say:

```bash
docker run --rm -v /path/to/software:/software:ro -v "$PWD:/work" \
  -v "$PWD/config.toml:/app/config/config.toml:ro" <your-namespace>/updates-bot:<tag> \
  updates-bot --once --software /software --state /work/try.sqlite --report /app/config/config.toml
```

Throw `try.sqlite` away afterwards: the bot starts with its own database.

## Step 6: Start

```bash
docker run -d --name updates-bot --restart unless-stopped \
  -e MXBOT_STATUS_FILE=/app/status/status.json \
  -v /path/to/config.toml:/app/config/config.toml:ro \
  -v /path/to/software:/software:ro \
  -v /path/to/store:/app/store \
  -v /path/to/status:/app/status \
  <your-namespace>/updates-bot:<tag>
```

The first complete round runs shortly after the start and ends with the first inventory in
the room. Rounds follow every `interval` (default 6 h), counted from the last round in the
database, so a restart does not start an extra one.

## Step 7: Verify

- `docker logs updates-bot` shows each round (`Round done`, with how many were checked).
- `!updates status` in the room: the last round, the sources, what could not be checked.
- `updates-bot --healthcheck` in the container answers from the status file.

## Troubleshooting

**No first inventory:** it needs a round that read the directory and checked at least one
component. `!updates status` names the sources that did not answer; while every source is
down the bot reports itself unavailable and says nothing.

**A component "could not be checked":** `!updates <name>` gives the reason (no rule for its
tags, a registry that refuses anonymous reads, a tag list over the page limit). A rule or a
`[[registries]]` login fixes most.

**"Advisories … not read since" in `!updates status`:** GitHub's anonymous limit (60 an
hour, shared with release notes and branches) was too low for every repository; the rest
are read in later rounds (each list once a day). A `github_token` without scopes in
`[check]` lifts it to 5,000. Findings stay meanwhile.

**"Inventory stale" in `!updates status`:** a stack's file could not be read; the last good
one is used until it can.
