# Claude Cache Audit

A local Python check for Sift-style page requests in Claude Desktop and selected Chromium browser caches on macOS. It separates a saved script URL from a page request with a matching cached response. **Keep your cache private.** A single request URL can contain a page title, a conversation link and persistent identifiers.

The scanner prints counts. It does not open Claude, contact a server, read your account configuration, query cookies, install anything or delete data. It checks saved HTTP records. It cannot tell you whether you were in a particular experiment or whether tracking is active now.

## If you already use Claude

1. Update from [Anthropic's download page](https://claude.com/download) or the official mobile store. You can do this without running this scanner.
2. On a Mac, start with the [read-only check](#run-the-scanner). Keep the results private. A new installation or a cleared cache may have little evidence.
3. Skip the optional hosts changes unless you understand their system-wide effects. They can interfere with sign-in and do not protect a separate phone.

### What about iPhone and Android?

[Anthropic's device-test notice](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) says both mobile apps included code for a similar fraud-prevention test. The company says it disabled the tests and is deleting associated data. This disclosure does not establish that every device participated or that separate Sift traffic stopped.

- **iPhone:** Go to Settings → Privacy & Security → App Privacy Report. If it was off, turn it on and use Claude normally. Under App Network Activity, select Claude if listed. [Apple explains](https://support.apple.com/en-us/102188) that this covers up to seven days after enabling it, including connections made by content inside apps. One [iPhone user](https://www.reddit.com/r/Anthropic/comments/1ywqa0v/claude_on_ios_is_contacting_sift_science_fraud/) reported seeing `api3.siftscience.com`. A domain entry cannot reveal the request body. No matching entry is inconclusive.
- **Android:** Use [Privacy dashboard](https://support.google.com/android/answer/13530434?hl=en) to review permission use, such as camera and microphone access. It does not provide the same domain log. Review Claude's permissions and disable any you do not need.

**A controlled iPhone check.** If App Privacy Report is already on, leave it on. Turning it off clears its history. Note the time and existing entries for Claude. Send a harmless text-only prompt without opening links, using voice or uploading files. Recheck Claude under App Network Activity and Data & Sensor Access. Repeat separately for ChatGPT if installed. Compare any microphone, camera, contacts, photos or location access with what you actually did. Review unexpected permissions under Settings → Privacy & Security.

Keep the full report and any exports private. If you need help, share only the app name, relevant public domain and approximate time. Skip personal or internal domains. No proxy, certificate, VPN profile or third-party scanner is needed. A new connection is a lead for review. Its timing alone cannot identify the payload or purpose.

This tool reads Mac caches only. A [public phone comparison](https://x.com/Eito_Miyamura/status/2138419657304686950) reports Sift on mobile. Its screenshot labels the URL and title finding as web traffic. It does not show that either mobile app sent chat contents.

**Avoid fake fixes.** [Malicious replies to Claude Code and Codex issues](https://www.bleepingcomputer.com/news/security/fake-fixes-in-openai-codex-claude-code-github-issues-push-malware/) have offered commands disguised as troubleshooting. Do not paste a command from a reply into a terminal or an agent. No browser extension, proxy certificate, skill or login is needed for this check.

**Already ran the first version?** Download the latest scanner and rerun it to include Claude Code session URLs in the conversation count. The original version included matching requests in the overall total but missed these paths in the subtotal. A Code page in a browser or Desktop cache does not identify the terminal client or T3 as the sender.

[Run the scanner](#run-the-scanner) | [Read the results](#read-the-results) | [Optional blocking](#optional-blocking-on-macos)

**Checking ChatGPT or Codex?** [Codex Privacy Audit](https://github.com/alberthuangtv13/codex-privacy-audit) checks local Desktop build information, Codex analytics settings and optional Git workspace exposure on macOS. It cannot establish whether a diff was uploaded.

## What about Claude Code in a terminal or T3?

A [video circulating on X](https://x.com/mark_k/status/2138677879877554253) raises a separate question about Claude Code. In the signed macOS 2.1.353 executable we found frustration-related phrases and field names such as `user_satisfaction_counts`, `has_env_file` and `has_secrets_manager_refs`. The two instructions we found about withholding a notice concerned outdated usage limits. The strings alone do not show whether an event fired, what left a computer or whether any secret values were read.

This cache scanner cannot test terminal telemetry. Check [Anthropic’s data usage controls](https://code.claude.com/docs/en/data-usage) for your client. Avoid replacement binaries, ZIP files and “verification” scripts offered in replies.

## Run the scanner

Use Python 3.9.2 or newer on macOS. Both scripts exit with status 2 on other operating systems. Prefer a supported, up-to-date Python. No packages or administrator privileges are needed. Review [audit.py](audit.py) first. From this folder, run the Desktop check.

```sh
python3 -I -B audit.py
```

To include Google Chrome, use the next command. Browser scans read HTTP cache keys across local Default and numbered profiles, including keys unrelated to Claude. Only use them on profiles you have permission to inspect.

```sh
python3 -I -B audit.py --chrome
```

You can combine `--chrome`, `--helium`, `--brave`, `--edge` and `--chromium`. Each adds a separate browser report alongside Claude Desktop. The extra browsers use standard Chromium layouts tested with synthetic profiles. Custom profiles, other cache formats and installation paths may be missed. A missing Desktop cache on a browser-only Mac still gives exit code 2. Check the browser's own coverage row.

To examine just one existing directory of Chromium `*_0` files, use `--cache-dir` with its local path. The following example selects the usual Desktop main cache. It omits partitions. Some installations use `Cache/Cache_Data` instead. Add `--json` to any run for structured counts.

```sh
python3 -I -B audit.py --cache-dir "$HOME/Library/Application Support/Claude/Cache.noindex/Cache_Data" --json
```

Use a trusted local directory, outside this repository. Close the app first if convenient. A running app can change entries during a scan. If macOS denies access, treat those results as incomplete. Do not disable system protections to run this check.

## Read the results

Start with **coverage** for each source. `missing` means the root was absent or no entries were found without a reported error. Access denials and symlinked cache roots give `partial` even when zero entries were read. `partial` means a directory, file or candidate response could not be fully checked. Known unsupported cache formats and skipped links also trigger this status, even when no entries could be read. `read` means at least one entry was examined without these errors in the discovered caches. It says nothing about files already evicted, unsupported stores or undiscovered profiles. Exit code 0 means all selected sources returned `read`, even if matches were found. Exit code 2 indicates limited coverage or invalid arguments. Code 1 indicates an unexpected failure and 130 indicates an interruption.

| Count | Interpretation |
| --- | --- |
| All keys naming s-cdn.anthropic.com | Counts every parsed request for the exact hostname, even if the paths or field names have changed. Some requests may be unrelated. |
| Script URLs | A cache key names a known Sift script path. This alone cannot show execution or a page report. |
| Page-view candidates | A URL has the observed group of query fields and points back to a Claude or Anthropic page. |
| Different host | The request key names a destination other than `s-cdn.anthropic.com`. This is shown for all candidates and again for the checked subset. Another service could use similar fields. |
| Without a matching response | The response was incomplete, damaged or outside the supported format. Compressed GIFs, missing checksums and unsupported metadata versions count here. |
| Checked 200 and 1x1 GIF signature | The cache pairs the request key with a successful HTTP status and a one-pixel GIF signature. Stronger evidence than a script reference alone. |
| Conversation path | The page URL of a checked match resembles an individual chat, conversation or Claude Code session. It says nothing about message content. |
| Claude Code session paths | Subset of conversation paths that start with `/code/session_` and an identifier. This excludes the Code landing page and URLs embedded in query strings. |
| Unfamiliar or blank title | The title differs from a short English list of standard screens. Translations and new screens also count. |
| Missing or empty ui | The user identifier field is absent or blank. Other fields can still identify a device. |
| Repeated ui | Number of checked entries in that source sharing a nonempty identifier with another checked entry on the same host. The tool cannot tell whose identifier it is. |
| Shared devices (`shared_devices`) | Number of distinct nonempty device identifiers (`uu`) seen with at least two different nonempty account identifiers (`ui`). Each device identifier counts once per destination host and source. Profiles within one browser are grouped. This alone cannot prove who used a device or how a service linked accounts. |

For example, a **synthetic** result with two script URLs, three candidates, one unverified response and two checked responses represents two matching records. Do not add the script count to the response count. The detail rows can overlap.

**Zero matches cannot rule out data collection.** The scanner cannot see POST bodies, deleted history, live network traffic, uncached requests or other clients. A cache record cannot establish who ultimately received data, when a script ran, whether the server retained anything or what a current release does. A cache file's modification time can reflect a rewrite.

## Compare fields after an update

If you already have an earlier private copy of a cache directory, compare it with the equivalent current directory. Point each option directly at the folder with the `*_0` files. Keep both outside the repository and never upload either one.

```sh
python3 -I -B audit.py --compare-fields "$HOME/Private/earlier/Cache_Data" --cache-dir "$HOME/Library/Application Support/Claude/Cache.noindex/Cache_Data"
```

The report counts distinct query field names added, removed and common to both sets of checked responses on `s-cdn.anthropic.com`. No names or values are printed or saved. Changes can reflect sign-in state, cache eviction or different pages. They do not establish new fingerprinting behavior. Both directories must have `read` coverage and at least one checked response on that host. Otherwise the comparison is omitted and the command exits with code 2. Use directory options separately from browser flags.

## How it works

- The default search starts under `~/Library/Application Support/Claude`. Browser flags select folders under `~/Library/Caches` named `Google/Chrome`, `net.imput.helium`, `BraveSoftware/Brave-Browser`, `Microsoft Edge` or `Chromium`. The scanner checks selected cache, partition and storage directories. It checks both flat cache directories and `Cache_Data` folders. It skips symlinks encountered during discovery. A standard `Cache` alias to a sibling `Cache.noindex` folder is counted only through the real folder. It ignores compiled JavaScript caches and browser history databases.
- It reads Chromium Simple Cache v5 keys with a 1 MiB limit. It expects Chromium's [HTTP cache key prefix](https://github.com/chromium/chromium/blob/main/net/http/http_cache.cc) and checks the isolation fields in supported partitioned keys. Other key layouts are reported as unsupported. Script matches require the exact host `s-cdn.anthropic.com` and either `/s.js` or a versioned path such as `/js/s-123.js`.
- It looks for the fields `t`, `u`, `uu`, `S`, `ua` and `bk` together. Known script paths are excluded from this check. The page in `u` must be on `claude.ai`, `claude.com`, `anthropic.com` or a subdomain. It checks hostname boundaries and considers other destinations without displaying them. Changed field names or encodings can evade this pattern.
- The account field `ui` is optional. The login request in [LiteLoaderCC's comparison](https://github.com/LiteLoaderCC/claude-risk-control-report) lacked this field. A second request after sign-in included it.
- For candidates up to 16 MiB, it checks both stream trailers, the two CRCs and the stored SHA-256 of the key. It reads the version 3 HTTP response status from the serialized header block and checks the GIF signature, logical dimensions and trailer. These checks detect many corrupt records. They cannot authenticate a cache, validate an entire image or prove a server's identity.
- Equality comparisons use temporary in-memory digests. No raw values, hashes, file paths or timestamps are in the report. Counts themselves can reveal usage. Inspect any output before sharing. Never post cache files, raw URLs, account files, cookies, logs or screenshots of your terminal history. Use fabricated examples for bug reports.

## Optional blocking on macOS

The [separate hosts utility](hosts.py) is optional. The scanner never calls it. You do not need to run a scan to use it.

**This change affects every user and app on this Mac.** Only these three exact names are included. There are no wildcards. The scanner looks for the page-request pattern described above. It does not measure Segment activity.

In one signed-in macOS test with all three names blocked, Claude Code in T3 ran a terminal command and returned its output. Fresh sign-in and token renewal were not tested. These rules do not disable all telemetry or block the [separate device-check route used by Glistening Summit](https://github.com/LiteLoaderCC/claude-risk-control-report) on a shared service.

| Host | Reason for inclusion |
| --- | --- |
| `s-cdn.anthropic.com` | Sift fraud detection scripts and page requests that can include device fingerprint data. Anthropic lists this host for Desktop. Blocking it may interfere with sign-in or fraud checks. |
| `a-api.anthropic.com` | Segment analytics requests in [reported client traffic](https://github.com/mkornreich/llm-desktop-electron/blob/main/docs/ANTHROPIC_ENDPOINTS.md). |
| `a-cdn.anthropic.com` | Segment settings and scripts in the same report. |

These rules change name resolution for new connections. Existing connections, custom DNS and remote proxies may bypass them. Cached code can still run. The rules do not filter shared services such as `api.anthropic.com` or delete any data. Some clients may treat the replacement addresses as local destinations. Avoid this option if you run local web services on ports 80 or 443, and never bypass certificate warnings.

### Check and preview

Run these commands from the reviewed source directory on a Mac you administer. If another utility manages your hosts file, avoid combining its rules with this one. The administrator commands require Apple's Xcode Command Line Tools or Xcode with Python 3.9.2 or newer available through `/usr/bin/python3`. Avoid running a user-writable Python interpreter as root.

```sh
python3 -I -B hosts.py status
python3 -I -B hosts.py block
```

Both are read-only. Status checks the managed section on disk. Preview prints the six proposed address mappings, never the rest of the hosts file. If the same block is already installed, it reports that and does nothing. If any target has a separate entry, or the marked section is damaged, it refuses the edit.

### Apply after review

**Read [hosts.py](hosts.py) before running it as administrator.** Use a trusted local copy in a directory that other users cannot edit. Do not pipe a download into a privileged shell. This explicit command changes `/private/etc/hosts` and requests a cache flush through `dscacheutil`. Do not run the scanner or tests with sudo.

```sh
sudo /usr/bin/python3 -I -B -S hosts.py block --apply
```

Each edit keeps a local backup in a new private directory beside the hosts file. Save the printed path privately. Backups can contain sensitive local names. The tool takes an advisory lock, stages the change, checks the original again and replaces it atomically. It locks both files through verification. The DNS cache refresh happens after the locks are released. Other editors can ignore the lock. Avoid concurrent edits. If you see an error, check status before retrying.

### Verify and undo

```sh
python3 -I -B hosts.py verify
```

Verify asks the system resolver for the three names. This may send DNS queries if the names are unblocked. It does not open connections to the services. Success requires both `0.0.0.0` and `::` and no other addresses for all three names. A disabled address family or a stale cache can cause an incomplete result. This check cannot tell whether a particular app uses a proxy or its own Secure DNS.

Restart affected apps when convenient and test your usual sign-in and a normal Claude Code request. To reverse the change, preview removal first.

```sh
python3 -I -B hosts.py unblock
```

After checking the preview, apply removal and check the file status.

```sh
sudo /usr/bin/python3 -I -B -S hosts.py unblock --apply
python3 -I -B hosts.py status
```

Removal deletes only the intact marked section. It preserves unrelated edits made since installation. Removing this repository alone leaves the rules in place. If a conflict prevents removal, compare the current file with the private backup and review the section between `# BEGIN Claude privacy - exact hosts` and `# END Claude privacy - exact hosts` manually. Avoid restoring a stale backup over newer edits.

Backups are private files with mode `0600` inside individual `/private/etc/.claude-cache-audit-*` directories. They stay on the Mac after removal. Never move one directly over the system hosts file. Preserve the original system permissions. Once you have verified recovery, review each saved path individually before retiring an old backup.

The hosts utility returns 0 for success or an unchanged state, 1 for an incomplete verification or failed operation, and 2 for invalid usage. A cache refresh error can occur after the file has changed.

## Context and sources

Anthropic's [fraud prevention test notice](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) describes a specific test. It does not establish the fate of separate cached Sift requests. Compare the [subprocessor list](https://trust.anthropic.com/subprocessors/), [Desktop network requirements](https://code.claude.com/docs/en/desktop#network-access-requirements) and [Claude Code network requirements](https://code.claude.com/docs/en/network-config). The model API also carries some telemetry. Blocking the entire API host breaks model access. Review the [Claude Code privacy controls](https://code.claude.com/docs/en/data-usage) separately.

The field pattern draws on public reporting by [David Bellamy](https://x.com/DavidRBellamy/status/2138458339247833340) and [Luke](https://x.com/iamlukethedev/status/2138454293552542013). The parser follows Chromium's [Simple Cache layout](https://github.com/chromium/chromium/blob/main/net/disk_cache/simple/simple_entry_format.h) and [response metadata](https://github.com/chromium/chromium/blob/main/net/http/http_response_info.cc). No captured requests or third-party scripts are distributed here.

Related work includes [Claude Privacy Watch](https://github.com/welcomematt78-code/claude-privacy-watch), which distinguishes cached scripts from pixel responses and offers a Sift rule, and [block-claude](https://github.com/tmanish/block-claude), a cross-platform Sift blocker. This project focuses on a small Python scanner, optional Chrome coverage, cache record integrity checks and a separate three-host control for macOS.

## Test without a real profile

The tests generate temporary synthetic entries. They cover response corruption, misleading hostnames, nested URLs, profile selection, missing data, file links and output redaction. The hosts tests use synthetic files and simulated resolver answers. They exercise backup, conflicts, preview, repeat runs and rollback without changing the system hosts file.

```sh
python3 -I -B -m unittest discover -s tests -v
```
