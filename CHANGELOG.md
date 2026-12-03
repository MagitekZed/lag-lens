# Changelog

All notable changes to Lag Lens are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and versions follow SemVer.

## [1.0.31] - 2026-12-02

### Fixed
- An episode's household-upload figure ("WAN tx", "host tx") was the highest reading anywhere in its window, so
  a few-second upload burst well away from the delay made a Comcast-side slowdown look self-inflicted, and the
  "household upload was low" test could miss it. The upload is now read at the moments the delay past the
  gateway peaked; a much larger burst elsewhere in the episode is still shown, labelled as such.
- A collector's latest reading was added to the upload figures whenever an episode was classified, even minutes
  after it ended; it now counts only while the episode is open or just closed.

## [1.0.30] - 2026-11-29

### Fixed
- Rebuilding the report of a session longer than about two hours (`--report`) filled the Tell-Comcast columns
  of its early episodes from their stored evidence lines instead of the samples (the replayed buffers keep only
  the last minutes and hours), so a column those lines lack (the Comcast gateway's "modem ms") read "n/a". The
  rebuild now reads the raw samples it already keeps around every episode.

## [1.0.29] - 2026-11-29

### Fixed
- The status pill said "packets lost past your gateway (cable line)" (and "packets lost in Comcast's network" /
  "on the internet side") for an episode that had only slowed down. It now says "delay past your gateway
  (cable line)" until packets are actually lost.
- The Tell-Comcast request asked for the node utilization 19:00–23:00 whatever the episodes' times; it now asks
  for it at the times listed.

### Added
- With the Xfinity gateway in router mode and your router passing IPv6 through, the IPv6 gateway Lag Lens pings
  is the Comcast gateway itself, the one box between your router and the first Comcast hop. It now counts as
  evidence: every episode lists "Comcast gateway (its LAN side, IPv6)" after your router, and the Tell-Comcast
  block adds its normal round trip, a "modem ms" column (worst 5 % / worst reply per episode) and says the
  gateway answered normally ("at worst 13 ms") while the first Comcast hop slowed down.

## [1.0.28] - 2026-11-29

### Fixed
- When this computer's own connection dropped for a moment (a USB Ethernet adapter resetting, a lost DHCP
  lease), macOS refused every send ("No route to host") to the router and the internet alike, and the episode
  could be blamed on Comcast's network with "call Comcast" as the next step. Sends this computer refuses are
  not network loss: when the router and a target past the home are refused together, the episode is now
  "this computer's network link", tagged `send_fail` and kept out of the Comcast evidence, and the evidence
  lines count the refused sends ("7 sends refused by this computer").
- Such a refusal to the router was also reported as a blocked macOS Local Network permission. That note now
  needs the internet to keep answering while the router is refused, and only the router can show it (another
  LAN device refusing is asleep or unplugged: "the device did not answer on the local network").
- The Tell-Comcast block called an Xfinity gateway in router mode (your own router behind it, double NAT)
  a modem "in bridge mode". It now says "in router mode (double NAT)" when the path shows the gateway as a hop
  past your router.

## [1.0.27] - 2026-11-28

### Fixed
- Behind an Xfinity gateway in router mode (your own router plugged into it, double NAT) the "first Comcast
  hop" was the gateway's own LAN address (10.0.0.1), one hop inside the home, so the Comcast evidence would
  have measured the home network. Hops past your router that belong to the ISP gateway are now skipped: the
  gateway admin address from `docsis.url`, the /24 of your router's private WAN address (UPnP) and, for IPv6,
  the home's /56. The skipped hop is listed as `isp_gw` with a note ("hop 2 10.0.0.1 is the ISP gateway in
  router mode (double NAT); the first ISP hop is 10.60.x.x").
- A network that hands out only a private IPv6 address (`fdxx::`, e.g. a router that gets no IPv6 prefix from
  a gateway in router mode) counted as having IPv6, so the IPv6 internet targets would have logged 100 % loss
  all session. Such a network now counts as having no IPv6: the IPv6 targets are switched off with the reason
  "no IPv6 internet on this network", switched back on when IPv6 returns mid-session, and the startup check
  explains that the first Comcast hop may go unmeasured (its IPv4 address ignores pings) and how to fix it.
- A gateway target that went away (no default route) stayed off when it came back with the same address.

## [1.0.26] - 2026-11-27

### Fixed
- Switching this computer between Wi-Fi and a cable mid-session broke the session: the host collector kept
  reading the adapter it started on, so after a switch to a cable the idle Wi-Fi adapter reported no carrier,
  the detector held its `link_down` span open and no episode was counted for the rest of the session (the
  IPv6 gateway, scoped to the old adapter, failed too). Now:
  - the host collector re-reads the default route every 10 s and follows a switch: host facts (adapter,
    Wi-Fi or not, LAN address), the gateway targets (`gw6` gets the new scope) and the counter baseline
    move to the new adapter, and an `iface_change` note records it ("network switched from en0 (Wi-Fi) to
    en7 (wired)"); an episode at the switch is "this computer's network link";
  - the Wi-Fi collector turns on and off with the adapter instead of deciding once at start;
  - `link_down` never opens or stays open while the gateway or an internet target is answering.
- `start.sh` found its own folder with the external `dirname`; with no usable PATH a newer bash then stopped
  at `cd ""` before printing the "needs Python 3.9" message. It now uses bash's own string handling.

## [1.0.25] - 2026-10-22

### Changed
- `comcast_evidence.txt` shows how bad each episode was, not only its packet loss (often 0% when the
  trouble is delay): new `hop ms` and `inet ms` columns give the round trip during the episode as p95/max,
  a "Normal round trip (session median)" line gives the router, Comcast hop and internet values to compare
  with, and the request names the worst Comcast-hop round trip. Old episodes are read from the 1 s rollups
  (2 h) or from their evidence lines, which now end in "(p95 N ms, max N ms)".

### Fixed
- An episode's "normal" was the 10 minutes before it, earlier episodes included, so after a long bad
  stretch the next episode's added delay read small or negative ("-109 ms" right after a 10-minute
  episode). Earlier episodes are now left out of that window, and of the detector's rolling baseline, as
  long as 30 s of quiet samples remain (looking back over the whole 15-minute raw ring if needed);
  otherwise the plain window is used, so a lasting change is still learned.

## [1.0.24] - 2026-10-21

### Fixed
- When this computer's own network link dropped (the cable or adapter disconnected), every send failed on
  this computer, and once the gateway was paused each failed retry looked like "gateway fine, everything
  past it dead": a 16-minute disconnect became 15 cable-line episodes in the verdict and the Comcast
  evidence. The detector now opens a `link_down` span while the probe interface has no carrier (from the
  last 10 s link poll before it was seen until 30 s after it is back, for DHCP and router adverts) and opens
  no episode inside it. An episode that touches the span is "this computer's network link" (confidence
  0.95), the status pill says "This computer's network link is down: not measuring", and the verdict says
  how long the link was down.
- The same disconnect raised a false "macOS blocked traffic to your local network" warning and paused the
  gateway and the Xbox: the internet had answered a moment before the gateway was refused. A Local Network
  block is now only diagnosed when the internet answers after the gateway sends started failing.

## [1.0.23] - 2026-10-20

### Changed
- Plex mode now follows the **Now:** activity instead of a saved switch: picking **Plex** turns it on
  (the server and player probes and the server status), picking anything else turns it off and pauses the
  Plex targets ("Plex mode off"). The Setup page keeps the server, players and token but no longer has the
  on/off checkbox, and `plex.enabled` is gone from the config. `--plex` now starts the session on the Plex
  activity. "Plex" joins an older config's activity list once a Plex server or token is set up.

## [1.0.22] - 2026-10-20

### Fixed
- Busy moments inside Lag Lens itself were recorded as network delay. A probe reply was timed when the
  engine thread read it, and while another thread held Python's GIL (most often the report rebuild, which
  grew to 1.7 s per build over a 10 h session) the reply waited unread: about 85% of the gateway RTT spikes
  over 20 ms in an overnight session fell inside a report build, and many "unclear" episodes came from them.
  Now:
  - ICMP replies are timed by the kernel's arrival stamp (`SO_TIMESTAMP`, macOS and Linux), and the send is
    stamped right before the `sendto`. A stamp that does not fit inside the read-time RTT (a wall-clock step)
    is ignored. The engine's collector entry says `rx_timestamps: kernel` (or `app` where the OS has none).
  - The monitor hands the GIL over after 1 ms instead of Python's 5 ms, which also shortens the waits of the
    TCP, DNS, NTP and Plex probes (measured: the median gateway RTT read beside a CPU-bound thread went from
    131 ms to 1.4 ms).
  - `report.html` is rebuilt every 5 minutes instead of every 30 s, and a closed episode triggers a rebuild
    at most every 2 minutes. Opening the report from the dashboard still rebuilds it when it is over 30 s old.
- The status pill listed Plex mode as "Degraded: plex (off …)" while Plex mode was simply off.

## [1.0.21] - 2026-10-18

### Changed
- The modem is named by its model instead of always "XB7": the hardware page's model is read
  (`CGM4981COM` → XB8, `TG4482A`/`CGM4331COM` → XB7, `TG3482G`/`CGM4140COM` → XB6, anything else by its
  own name) and used in the dashboard's modem panel, verdicts, evidence lines, modem messages and the
  Tell-Comcast header ("Modem: XB8 (CGM4981COM) in bridge mode"). Until a status page has been read the
  old "XB7" wording stays; texts that cannot know the model say "gateway" or "modem".

### Fixed
- A dashboard or phone page left open while Lag Lens restarted kept the old session's token: it showed
  UNREACHABLE during the restart and then looked connected while every press was refused. Pages now reload
  themselves when they see a new session.
- A test of the single-instance guard could check a freshly started fake monitor before it showed its own
  command line (intermittent on a busy machine); it now waits for it.

## [1.0.20] - 2026-10-18

### Fixed
- A gateway that refuses the admin login (a wrong `docsis.password`, for example after swapping the gateway)
  answers with an alert and `history.back()` rather than the login form, and Lag Lens took that for a
  successful login: it then fetched logged-out pages, fell back to page names the gateway does not serve
  (timeouts) and logged in again every minute, which kept the gateway's admin login locked after 3 failed
  attempts. The refusal is now recognised, no other login path is tried (each try counts as a failed
  attempt), and the modem reader pauses for 60 minutes with the gateway's own words and what to fix
  ("update docsis.password in config.json"). `--docsis-dump` says the same.

## [1.0.19] - 2026-10-18

### Fixed
- Send errors from an Xbox in rest mode (macOS refuses sends to a LAN host that does not answer ARP) no
  longer open "unclassified" episodes; like the console's silence, they are ignored until it is awake.

## [1.0.18] - 2026-10-18

### Fixed
- A sleeping or switched-off LAN device (an Xbox in rest mode, an idle Plex player) no longer reads as
  "macOS blocked traffic to your local network". macOS answers EHOSTUNREACH both for a Local Network
  permission block and for any LAN host that does not answer ARP; only a failure to reach the gateway,
  which always answers, now counts as a block. Before, a sleeping Xbox paused the gateway and every LAN
  target, and the once-a-minute retry made them flap.

## [1.0.17] - 2026-10-18

### Fixed
- Plex mode's per-poll history (`plex.jsonl`) was never written: the session store did not know the file
  name and the error was swallowed.
- Plex Web open on the computer running Lag Lens no longer adds that computer as a Plex player.
- When macOS blocks this app's traffic to the local network, blocked sends are no longer recorded as probe
  errors (they opened false "player dropped" and unclassified episodes), and a block that returns right
  after the once-a-minute retry lets a packet through is no longer re-announced: the warning and its note
  appear at most once per 30 minutes.

## [1.0.16] - 2026-10-18

### Added
- Plex mode (`bash start.sh --plex`, or Setup → Plex mode) for stutter streaming between two devices at
  home. Lag Lens finds the Plex Media Server on the LAN by GDM (or uses `plex.server`), watches it on
  port 32400 at 2 Hz (a TCP connect, so Windows' firewall dropping pings does not matter) and watches
  each player by ping (`plex.players`, plus every player seen in a session; a player that stops
  answering while it is not playing is taken as asleep).
- With the Plex token (`plex.token`, entered on the Setup page, write-only, kept in `config.json` and
  redacted like the XB7 password) it reads the server's sessions (Direct Play / Direct Stream /
  Transcode, transcoder speed and throttling, bitrate, local or remote), CPU and background tasks, and
  notes when a player reports buffering, when the transcoder falls under real time, CPU above 90 %, a
  background task starting, a stream leaving the LAN, and the server going offline.
- New episode classes: the Plex server alone, a player alone, and both together while the router is
  fine (the switch or cabling they share), with next steps. Episodes and "Lag happened" presses carry
  what Plex reported at that moment (for example "HTPC transcode at 0.7x; server CPU 96%"), the
  verdict adds a Plex summary sentence, and the dashboard has a Plex panel. "Plex" joins the
  activities, and the doctor checks the server and the token.

### Changed
- The TCP prober honours a faster rate when a target asks for one (the Plex server's 2 Hz); every
  other TCP target keeps one connect every 2 s.

## [1.0.15] - 2026-10-12

### Fixed
- Behind a router of your own (the XB7 in bridge mode), Lag Lens no longer calls that router "the XB7".
  Verdict sentences, the top bar, episode evidence, "Lag happened" summaries, next steps and doctor hints
  name it "your router", and a gateway that stops answering is reported as a home problem with router steps.
  The gateway counts as your own router when its address differs from the modem's admin address
  (`docsis.url`); with the XB7 as the router nothing changes.
- The Tell-Comcast evidence lists only episodes that point at Comcast's side (cable line, Comcast network,
  upload delay past the modem) and says how many others were left out. Home episodes (the Xbox's cable, a
  home upload, this computer, your own router) are no longer listed under a heading that says they are not
  caused by the home. Behind your own router it shows the router and "Modem: XB7 in bridge mode".
- When the modem hides its event log from the customer login (the XB7 on current firmware), the evidence
  says "T3/T4 not visible" instead of "T3 ×0, T4 ×0", which read as "no timeouts", and drops the log clock
  offset line. The request also asks Comcast for the modem's T3 timeouts and notes how many episodes were in
  the upload direction.

## [1.0.14] - 2026-10-12

### Fixed
- A gateway upload counter that failed a check stays untrusted for the rest of the session. Other devices'
  traffic can only add to what the counter shows, so an undercount is proof; a later upload that happened to
  overlap other devices' uploads (85 % of 1 MB on an Arris TG4482A whose self-check had counted 6 %) no
  longer flips the counter to trusted.
- A passing check must hold up after taking off what the counter adds on its own while this computer is
  quiet (other devices' uploads), and the one-time self-check still runs after a passive pass.
- The Tell-Comcast table read IPv6 targets' loss from the wrong part of the evidence line, showing
  figures like "2390%" in the internet column. The Comcast hop column now falls back to the IPv6 hop when
  the IPv4 hop does not answer, instead of "n/a".
- The load test's download phase moved nothing: speed.cloudflare.com now refuses 100 MB downloads (HTTP 403),
  so the test asked for 100 MB and was graded on the upload alone. Downloads are now 25 MB requests repeated
  for the phase; a refused request stops that worker instead of retrying in a tight loop, and a load phase
  that moves under 1 Mb/s is reported as failed (with the reason, also on the dashboard) and gets no grade.

## [1.0.13] - 2026-10-11

### Fixed
- Only one monitor runs per install folder: `bash start.sh` now says which session is already running
  (pid, session, dashboard port) and exits instead of starting a second copy that fights the first over
  the gateway login and the session pointers. A stale pidfile from a crash is ignored.
- A monitor's shutdown no longer deletes the pidfile of another monitor.

## [1.0.12] - 2026-10-11

### Added
- New episode class "upload delay past the modem": the XB7 answers normally while the first Comcast hop and
  everything past it slow down in the upload direction, and the household upload cannot be measured. It
  names both possible causes (a device at home uploading, such as a game clip, or Comcast's upstream) and
  the experiments that tell them apart. With a verified gateway counter showing low household upload, the
  same pattern is attributed to Comcast's upstream (`docsis_access/upstream`); with a high one, to upload
  saturation.
- The gateway's UPnP traffic counters are trusted only after they account for a known upload from this
  computer: passively (this computer uploaded at least 1 MB) or by a one-time 1.5 MB check at about 3 Mb/s,
  a minute after the gateway is found and never during an episode (`igd.verify_upload`, default on).

### Fixed
- When Comcast's first IPv4 hop ignores pings (the 10.60.x.x hop on Xfinity), the IPv6 Comcast hop is used
  for classification, so these episodes are no longer "unclear".
- Moving gateway counters are no longer taken as trustworthy: on the Arris TG4482A the upload counter
  moves but counts about 4 to 9 % of real traffic.
- Xbox discovery no longer sends discovery broadcasts when the computer has no LAN address.

## [1.0.11] - 2026-10-11

### Fixed
- After the Xbox address changes, the previous address's silence no longer shows up as a short
  "Xbox cable/port" episode: only samples sent to the new address count.
- Saving the same Xbox address again on the setup page no longer resets the console's awake state.

## [1.0.10] - 2026-10-11

### Added
- Xbox discovery asks every device on the local network (and the broadcast address) the same question
  the Xbox app uses to find consoles, so the console is found whatever its hardware prefix; the
  Microsoft-prefix list is now only the fallback.
- When the console at the known address goes quiet and a console answers at another address (its
  DHCP lease changed), Lag Lens follows it and saves the new address in `config.json`. An address given
  with `--xbox` is never overridden; Lag Lens logs the new address instead.

## [1.0.9] - 2026-10-11

### Changed
- Dashboard tiles use smaller text and pack a little tighter.
- Tile addresses appear only while hovering the tile (a strip over the name, clipped with "…"); the
  tooltip always has the full label and address. Long labels are clipped instead of overflowing.
- The phone page's big numbers no longer show addresses (long IPv6 addresses overflowed there).

## [1.0.8] - 2026-10-11

### Fixed
- No more "the Xbox stopped answering" / "Xbox cable/port" alarm in the first half minute when the
  console is off or in standby: only an awake console's losses count (as designed). A console that
  answers at least half of its probes is considered awake even if it never answers 10 in a row, so a
  bad cable is still caught.
- The doctor no longer reports the dashboard port as busy right after a previous run closed it.

## [1.0.7] - 2026-10-11

### Fixed
- XB7 log timestamps in the TG4482A's `2026/9/30 02:41:54` format are understood, and the trailing
  newlines the firmware appends to every log field are removed.
- `--docsis-dump` says plainly when the gateway's event or system log is empty (the TG4482A firmware
  does not show DOCSIS events to the admin login), instead of printing an empty count.

## [1.0.6] - 2026-10-11

### Added
- XB7 event and system logs (T3/T4 timeouts and other DOCSIS events) are read from the JSON endpoint the
  gateway's troubleshooting page loads by script: a week of history at start (kept as history, never
  turned into events), then today's lines every poll, including the lines from just before midnight.
- `bash start.sh --docsis-dump` fetches a month of event and system log, saves it as JSON and prints a
  summary with every T3/T4/ranging line.
- The gateway's clock offset is measured from its own "Local time" line (the TG4482A runs an hour behind).

### Fixed
- Firmware version is read from the TG4482A's "Download Version" field.
- The dump no longer fetches the `.jsp` page names once the `.jst` pages work.

## [1.0.5] - 2026-10-11

### Fixed
- XB7 login was reported as rejected even though it succeeded: logged-in pages on the Arris TG4482A
  contain a Logout link and an inactivity timer that mention `home_loggedout.jst`, which the
  logged-out check mistook for the redirect page. A page now counts as logged out only when it is the
  login form or a bare redirect script, and never when it carries the Logout link.
- The unused channel "0" column on the XB7's channel and codeword tables is ignored (DOCSIS channel
  ids start at 1).

## [1.0.4] - 2026-10-11

### Changed
- XB7 login: the username is lower-cased like the gateway's own login page does, a browser-like
  User-Agent is sent, and every login attempt is logged with the HTTP status and what the reply
  looked like. `bash start.sh --docsis-dump` now saves the login reply pages (`login_response_*.html`)
  and explains the usual causes of a rejection.

## [1.0.3] - 2026-10-11

### Fixed
- UPnP: a WAN byte counter that the gateway firmware clamps at the 32-bit maximum (the Arris TG4482A
  XB7 does this for the download direction) is reported as unavailable instead of a 0 Mb/s rate; the
  upload counter and the saturation witness keep working.

## [1.0.2] - 2026-10-11

### Changed
- `bash start.sh --update` now replaces the files inside the install folder instead of swapping the
  folder itself, so a terminal that is already in the folder (and the restart loop) keeps working
  right after the update. The previous files are still kept as `lag-lens.old-<version>`.

## [1.0.1] - 2026-10-11

### Fixed
- Dashboard target tiles no longer dim and brighten every second (a class was flipped on each tick).
- Phone page: the big button and the bottom sheet are clamped to the screen width; the status pill wraps.
- Episodes on a Wi-Fi probe host where the gateway degrades together with everything beyond it are
  classified as the probe host's Wi-Fi link instead of "unknown".
- The dashboard no longer polls the modem endpoint while the DOCSIS collector is disabled.

### Changed
- Setup page and README say exactly where the XB7 admin password goes (config.json, docsis.password).

## [1.0.0] - 2026-10-11

### Added
- Initial release: shared `State`/`Store` contracts, configuration, logging,
  thread supervisor, platform layer (Linux/macOS), target table, rollup
  engine, CLI and application wiring with a clean SIGINT/SIGTERM shutdown
  sequence.
- ICMP engine (v4+v6, 250 ms grid, ping-binary fallback), path discovery with
  hop roles and route-change events, DNS/TCP/NTP/CDN probes, Xbox presence.
- Host, Wi-Fi, WAN, DOCSIS (XB7) and UPnP IGD collectors; keep-awake; doctor.
- Detection engine: baselines, episodes, simultaneity matrix, classification
  rules, session verdict, Tell-Comcast block, health score, marks.
- Dashboard, phone page, sessions and setup pages; SSE; `report.html`;
  export packs; `sessions/index.html`; load test; ntfy/webhook notify;
  `--update`.
- Integration: NTP probe wired, Enter-to-mark in the terminal, doctor lines in
  the startup box, update check, session rotation after `rotate_hours`,
  Xbox IP chosen on `/setup` persisted to `config.json`, static sessions index
  rebuilt at every shutdown, `dns_gw` prefers the home gateway over a VPN
  resolver, IPv4-mapped AAAA answers rejected.
