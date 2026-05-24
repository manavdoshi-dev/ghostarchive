# ghostarchive

**Find what a site deleted — but the Internet Archive still remembers.**

Companies remove things from their sites all the time: a backup file, an old admin panel, a config endpoint, a `.bak` of a login page. They assume it's gone. It isn't — the Wayback Machine has a copy, and it's one URL away.

`ghostarchive` lists every URL the Wayback Machine has ever recorded for a domain, works out which ones are **now dead on the live site**, ranks the security-interesting deletions, and — with `--deep` — pulls the archived copy and scans it for secrets and endpoints the live site no longer exposes.

> Built for recon on targets you're authorized to test (bug bounty, your own attack surface). It only reads public data — the live site and the public Internet Archive.

---

## Why it's useful

A normal recon pass sees only what's live *now*. `ghostarchive` sees what *used to be there* — often the more interesting attack surface, because deleted ≠ inaccessible:

- A **`rootlogin.asp.bak`** that's 404 today but fully readable in a 2010 snapshot.
- An **`/admin.aspx`** panel removed from the live site but archived with real content.
- **API endpoints** referenced in old JS that have since been scrubbed from the site.

These are exactly the things teams *think* they deleted.

## How it works

```
Wayback CDX API ──► every URL ever archived for the domain (HTTP 2xx captures only)
        │
   score for interest  ──►  keep only candidates (backup/config/admin/api/secret-ish)
        │                    (we score BEFORE probing, so we hit the live site far less)
        │
   liveness check (polite, rate-limited) ──► which candidates are now GONE (404/410)
        │
   rank by interest score
        │
   --deep: fetch the archived copy of the top findings ──► scan for secrets + endpoints
```

Two design choices worth noting:
- **Score-then-probe.** URLs are scored for interest *before* any live request, so the tool only probes the handful that matter — fewer requests, politer to the target.
- **2xx captures only.** The CDX query filters to snapshots the archive captured with real content; a snapshot that only recorded a 404 has nothing to recover.

## Install

Requires Go 1.23+.

```sh
git clone https://github.com/manavdoshi-dev/ghostarchive
cd ghostarchive
go build -o ghostarchive ./cmd/ghostarchive
```

## Usage

```sh
ghostarchive scan example.com
```

Real output (against an intentionally-vulnerable test site):

```
querying Wayback Machine for zero.webappsecurity.com ...
archive knows 199 unique URLs
57 candidates scored >= 1; checking which are now gone ...

44 deleted-but-archived URL(s) of interest (from 199 archived):

  [score 8] http://zero.webappsecurity.com/rootlogin.asp.bak
    why      : backup file, auth path
    archived : https://web.archive.org/web/20100312141838/http://zero.webappsecurity.com/rootlogin.asp.bak (first seen 2010-03-12, archive status 200)

  [score 3] http://zero.webappsecurity.com/admin/help.cgi
    why      : admin path
    archived : https://web.archive.org/web/20031226003712/http://zero.webappsecurity.com/admin/help.cgi (first seen 2003-12-26, archive status 200)
```

That `.bak` of the login page is 404 on the live site today — and still readable in the archive.

### Deep mode — recover what was in the deleted files

```sh
ghostarchive scan example.com --deep --top 25
```

Fetches the archived copy of the top findings and scans them for secrets (AWS/GitHub/Slack/Stripe/Google keys, private keys) and endpoints (URLs and `/api/…` paths) that may exist nowhere on the live site anymore.

### Flags

| Flag | Purpose |
|---|---|
| `--limit N` | max archived URLs to pull from CDX (default 5000; 0 = no cap) |
| `--min-score N` | only report deleted URLs scoring at least N (default 1) |
| `--deep` | fetch + scan archived copies of top findings |
| `--top N` | with `--deep`, how many findings to fetch (default 25) |
| `--rps`, `--workers` | live-request rate and concurrency (politeness controls) |
| `--json` | machine-readable output |

## Interest scoring

URLs are scored by signals that suggest sensitive content: file extensions (`.env`, `.sql`, `.bak`, `.pem`, config/log files) and path keywords (`admin`, `login`, `backup`, `/api/`, `.git/`, `wp-config`, `actuator`, `graphql`, …). Higher score = pull this from the archive first.

## Roadmap

- Diff archived vs current **JS** specifically, to extract removed endpoints at scale.
- Pluggable scoring/rules (YAML), like the rule packs in its sibling tool [exhume](https://github.com/manavdoshi-dev/exhume).
- Snapshot selection (latest 2xx, not just first) and content-type-aware scanning.

## Disclaimer

For use against domains you own or are authorized to assess. `ghostarchive` only requests public resources (the live site and the public Wayback Machine), but liveness checks do send requests to the target — respect scope and rate limits.

## License

MIT (see `LICENSE`).
