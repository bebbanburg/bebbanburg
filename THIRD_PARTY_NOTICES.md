# Third-party notices

## Code and methods

- **JA4** (TLS client fingerprint), specification by FoxIO, BSD 3-Clause.
  Implemented from the spec in [fingerprint](https://github.com/bebbanburg/fingerprint).
- **JA4T** (TCP fingerprint), part of JA4+, covered by the
  [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md),
  which permits non-commercial use. If you run bebbanburg commercially, set
  `tcp_fingerprinting` to `0` or obtain a license from FoxIO.
- **CreepJS** lie probes, adapted in [challenge](https://github.com/bebbanburg/challenge)
  (native name, descriptor shape, illegal invocation, Proxy cycle).
  Copyright (c) 2021 abrahamjuliot, MIT License,
  https://github.com/abrahamjuliot/creepjs.
- **CrowdSec** ideas, MIT License, https://github.com/crowdsecurity:
  the CPU-architecture probe (sign of a WebAssembly NaN) in
  [challenge](https://github.com/bebbanburg/challenge), distinct-value leaky buckets in
  `internal/ratelimit`, and the trap and bad-bot lists fetched as feeds.

- **Anubis** ideas behind our own code: Open Graph passthrough (`internal/preview`), policy
  rules, the meta-refresh check for visitors without JavaScript, letting Google's
  user-triggered fetchers through, imprint links and a honeypot link inside a non-JavaScript
  `<script>` block.
  Copyright (c) 2025 Xe Iaso, MIT License, https://github.com/TecharoHQ/anubis.

## Data

bebbanburg ships no third-party lists. Feeds are downloaded at runtime, from the signed
bundle [bebbanburg/intel](https://github.com/bebbanburg/intel) republishes or directly from
their publishers; each source's license is recorded in the `feeds.license` column and in
intel's SOURCES.md.
Some (for example CC BY-SA sources) carry share-alike terms that apply if you
redistribute data exported from them, such as `/export/blocklist.txt`.

`seeds/recordings.jsonl` is our own recording of real browsers and client
libraries (see `tools/recorder`). `seeds/published.jsonl` holds Safari
fingerprints compiled from public captures (tls.peet.ws captures published in
open-source projects, the FoxIO JA4+ mapping, Scrapfly's JA4 statistics); each
row names its sources.
