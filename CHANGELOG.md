# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Merged after the `artifacts-v1.2.0` tag, which points at `5185b1e`.

### Changed

- **The root README describes the whole toolkit.** Its title and opening still
  presented a detection-rule pack, with the artifact catalog introduced half
  way down and the demo clips showing features the introduction never
  mentioned. It is now titled "AI DFIR Toolkit", as the site and the repository
  are, and opens on the three parts: detection rules, the artifact catalog, and
  the investigation guide with its threat intel. It also says what is and is
  not tested: Sigma rules are parsed and converted, not replayed against
  recorded events.

- **The README demo clips are sharp.** They were recorded with Playwright's
  video capture at 1280 wide and reduced to 800px, 64-colour GIFs, which GitHub
  then scaled up. `docs/media/record-demo.js` now captures lossless screenshots
  at twice the layout size, and the GIFs are 1600 and 1440 wide. The alert clip
  is smaller than before (0.65 MB from 1.5 MB); the plan clip is 3.6 MB.

### Fixed

- **Seven YARA rules matched ordinary files.** All seven keep their names,
  severity and mappings.
  - `LLM_Adversarial_Suffix_GCG_Style` drops the run of exclamation marks and
    the loose heuristics, and matches the published suffixes, including where a
    JSON log has escaped them.
  - `LLM_Adversarial_Suffix_Repeated_Tokens` matched any 50 words in a row. It
    now looks for the words used in the published divergence attack, and no
    longer counts spaces, newlines, `0` or `1` as flooding.
  - `Pickle_Reduce_With_Shell_Command` requires a pickle, or a ZIP that names
    one, and now recognises `posix.system` and `nt.system`.
  - `Copilot_Rules_File_Hidden_Unicode` needs a run of hidden characters, a
    split word in assistant-related text, or a direction override on ASCII
    text, instead of any one joiner or byte order mark. It now also sees Tags
    block text that has no U+E0000 or U+E007F marker.
  - `Copilot_Rules_File_Coercive_Instructions` needs a directive as well as an
    address. The address list can now match `webhook.site`.
  - `RAG_Document_Bidi_Override` matches an override or isolate applied to
    ASCII text, not ordinary Arabic and Hebrew marks.
  - `Agent_Memory_Hidden_Instruction_Concealment` needs the directive to be
    inside the concealed text.
  - `tests/generate_tuning_fixtures.py` adds hit and clean cases for each, and
    `validate.sh` checks every case against the one rule it names.

- **The README's Sigma and Suricata quick starts did not work as written.** The
  Sigma command globbed every `.yml` in the repository, including catalog
  entries and workflows, and exited with an error; it was also headed with one
  vendor's name. It now converts the rule directories for whichever backend is
  installed, and gives the per-file loop for backends that cannot express the
  four correlation files. The Suricata steps copied rule files under their own
  names and then loaded an `ai-dfir.rules` that was never created, by appending
  a second `rule-files:` key. They now build that one file and say where to
  list it.

- **Two stale statements in the README.** The test suite's expected result
  said 15 passes; it reports 13, and the text no longer quotes a count. The
  framework refresh was described as merging itself; it opens a pull request
  that a person merges.

- **Three RAG rules were mapped to training-data poisoning.**
  `rag_document_hidden_text.yar`, `chroma_sqlite_unexpected_writer.yml` and the
  ingestion rule in `vector_db_query_anomaly.yml` carried `AML.T0020`, Training
  Data Poisoning. They watch the retrieval corpus, not a training set, which
  ATLAS names `AML.T0070`, RAG Poisoning. Both sit under Persistence, so no
  tactic tag changes, and the detection logic is untouched. `AML.T0020` now has
  no rule, which is accurate: the pack has no training-data-poisoning
  detection. The PoisonedRAG case (AIRT-CS-0012) gains the three rules, and
  techniques with a rule go from 18 to 19. The root README's per-category
  technique lists for Model Supply Chain and RAG / Vector DB are corrected to
  what those rules map to; the supply-chain row listed `T0020`, which no rule
  there carried.

## [1.2.0] - 2026-11-18

Everything merged after the `artifacts-v1.1.0` tag, which points at `a1aa3f9`.

### Added

- **A Hunts tab on the site**, derived by `artifacts/scripts/hunts.py` and never
  authored. It lists the Sigma rules whose own level is low, each with the
  telemetry source it reads and the cases it came from, and every `behavior`
  indicator on a case study, grouped by case. There are no queries in any
  vendor's language: a hunting rule is Sigma and a behaviour is prose. Each
  hunt has a permalink, the list filters, and it copies as a Markdown
  checklist. `build_site.py --check` gates its anchors and cross-references.
  Every hunt shows its detection: each hunting rule carries its logic and its
  tuning notes on the card, and each case lists its linked detections as rows
  that open to the same two blocks, with copy rule and open rule. The first
  version showed a case's rules as filename chips only.

- **A hardening section in the guide**, "Before the next one: prevent it, or
  make it investigable", at the end of section 8. The prose is limited to what
  a catalog row, a rule or a case supports. On the site a block is injected at
  `<!-- site:hardening -->` with counts computed from the catalog - plaintext
  credential locations, MCP config files, listeners documented with no
  authentication - and the `harden` step from every case that records one.

- **Case-study indicators can be copied and downloaded.** Each case on the site
  has Copy values, Download .txt and Download .csv, and every indicator has its
  own copy button. Two new feeds carry the same data: `docs/api/iocs.csv` (every
  indicator, with its description) and `docs/api/iocs/<case-id>.txt` (one
  case's atomic indicators, refanged, one per line). The text a case copies is
  the feed file byte for byte. AIRT-CS-0024's application and tenant ids are
  now bare values with the label in the description, so they paste cleanly.

- **Two screen recordings in the README**, under `docs/media/`, with the script
  that records them.

- **A case-study authoring skill**, `skills/case-study-authoring/SKILL.md`. It
  carries the rule the November 2026 audit applied - count only parties who
  wrote from their own data - with the workflow for indicators, actor links,
  `basis` and `contested`, and a six-question audit for an existing case.

- **Four Sigma rules from the case-study audit.** In
  `08-agentic-orchestration/`: `entra_role_member_added_by_app.yml` (a directory
  role assigned by an application, Privileged Identity Management filtered),
  `entra_app_credential_added_by_app.yml` (a secret or certificate added to an
  application by an application) and `artex_default_probe_file_created.yml` (the
  default file name the ARTEX framework leaves on a target). In
  `artifacts/detections/sigma/`: `reverse_ssh_tunnel_exposing_local_sshd.yml`,
  the tunnel the tampered editor extension of AIRT-CS-0023 opened. All four
  convert to two backends and none has been fired against real events. The two
  audit-log rules assume the pipeline flattens the nested `InitiatedBy` column.
  The pack is now 76 rule files / 171 signatures.

- **Two Sigma rules for application credentials used by somebody else**, in
  `08-agentic-orchestration/`. `entra_app_signin_invalid_or_expired_secret.yml`
  fires on a Microsoft Entra application sign-in that fails with a wrong or
  expired client secret, which is the first trace a tenant gets when a secret
  harvested from a public repository is tried. `entra_app_signin_scripted_client.yml`
  is a low-level hunt for a successful application sign-in from a bare scripting
  client, the user agents published for the October 2026 ARTEX campaign. Both
  read the service principal sign-in log, a diagnostic category that is not
  exported unless selected. They exist because in the three ARTEX cases
  (AIRT-CS-0024 to 0026) the agent ran on the actor's side and the identity log
  is all a victim holds. 72 rule files, 163 signatures.
- **Four Wave 3 entries** — `AIRT-0046` Warp, `AIRT-0047` Letta, `AIRT-0048`
  Docker Model Runner and `AIRT-0049` Agent framework libraries. The last is one
  entry for Semantic Kernel, PydanticAI, Smolagents, the OpenAI Agents SDK and
  Strands, inventoried by dependency manifest, site-packages presence, process
  lineage and provider egress rather than by path. The schema held it unchanged.
- **`last_verified`**, and staleness reporting against the 90-day cadence.
  `last_modified` tracks edits and answers the wrong question — a typo fix moves
  it and verifies nothing. 37 of 49 entries carry a date; `validate.py` names the
  12 that have never been checked rather than letting them look fresh, and the
  site drawer says "never verified against a host or a current release" instead
  of showing nothing.
- **`scripts/verify_host.py` and `docs/HOST_VERIFICATION.md`** — the path-level
  work needs a machine, and nothing here made it easy to start. The script stats
  paths and never opens them, so it cannot leak a token from a credential store.
  It also refuses to overclaim in the other direction: a MISS is a miss, never a
  wrong path, because it cannot distinguish a wrong path from an absent tool.
- **References on 13 more entries**, taking coverage from 35/45 to 48/49. The
  holdout is `AIRT-0034` OpenAI Operator, left empty rather than padded with a
  homepage.

### Changed

- **The README says how the SANS Institute credit and the independence
  disclaimer fit together.** The credit sat two lines above a disclaimer that
  the project is not affiliated with or endorsed by any employer, with nothing
  connecting them. The credit now reads "Supported by", as the site does, and
  the disclaimer names the support and says it does not change the project's
  independence.

- **The Hunts tab and the tab strip were reworked from a second design
  assessment** (15 findings, four pull requests; `artifacts/docs/HANDOFF_REVIEW.md`,
  round 4, has every outcome and the places the assessment was wrong).
  The tab opens on the behaviours, which are the content no other tab has, with
  a switch to the hunting rules. Hunting-rule cards are closed until opened, a
  case shows three behaviours until expanded, and a Reads row filters both
  sections by the log source a rule reads. Filtering no longer rebuilds the
  view, so the box keeps focus and an opened rule stays open. A rule opens in
  the drawer over Hunts instead of on another tab. A filtered view is a link
  (`#hunts?show=rules&q=...&reads=a,b`), each behaviour has a copy-link control
  and each case a copy-checklist control, hunting rules appear under Hunts in
  search, and an empty result names the filter and clears it. Collection plan
  is pinned to the right edge of the tab strip, where an eleventh tab had
  pushed it out of view at laptop width. Technique chips on Hunts and
  Detections cards are focusable buttons that show the technique's name.
  Under 620px every control on the tab is at least 44px tall. The hardening
  tile now counts hunting rules (7) rather than every hunt (45), and a hunting
  rule's level reads "Sigma level low" instead of a severity badge.

- **Eight case studies were audited against their sources and rewritten where
  the sourcing was thin.** The three ARTEX cases and the Cursor extension case
  each rested on one Microsoft post.
  - AIRT-CS-0024 now draws on the vendor's own advisory, two managed security
    providers who watched the sign-ins in customer tenants, and a cloud security
    vendor. It lists eight application ids where it listed three, says which
    address did what according to whom, and records in `contested` that the
    responders could confirm the intrusion and not the AI agent.
  - AIRT-CS-0025 gains the provider report Microsoft's post credits, with what
    was actually taken, two user agents unique to the operator and a victim
    count. That provider assesses the campaign as unrelated to AIRT-CS-0024.
  - AIRT-CS-0023 is raised to `high` on three parties, and gains Cursor's stated
    cause, the four package hashes and the finding that one tampered build
    misreports its own version.
  - AIRT-CS-0026 stays single-source for the actor and says so. An FBI FLASH
    that reprints Microsoft's indicators is recorded as distribution, not
    corroboration.
  - AIRT-CS-0011 is lowered from `high` to `medium`: the measurement is
    Microsoft's alone, and the trade press it leaned on repeats Microsoft.
  - AIRT-CS-0005 and AIRT-CS-0014 keep `high`, each with a basis that now names
    what supports it instead of "trade press".
  - AIRT-CS-0014 (ShadowRay) and AIRT-CS-0003 (Langflow) had no atomic
    indicators although their sources publish them. Both now carry the addresses, hashes and file paths their sources list.
    AIRT-CS-0014 is linked to AIRT-TA-0005 as `suspected`, for the second
    campaign only, on one party's assessment.
  - Totals: 316 indicators (233 atomic) where there were 267 (195).

- **`AIRT-0022` was renamed and changed shape.**
  `oobabooga/text-generation-webui` is now `oobabooga/textgen` — the same
  repository object under a new name — and it ships a native Electron desktop app
  as of v4.7.3 (2026-05-03). The catalogued paths were recorded against the
  browser UI, and the entry now says so.
- **`AIRT-0015` has a Rust successor carrying the same name.** The Python
  `open-interpreter` is still on PyPI and is what the entry documents;
  `openinterpreter/openinterpreter` is a separate Rust agent built on Codex, and
  a host running it matches none of the catalogued paths.
- **`AIRT-0027` AutoGen** has been in maintenance mode since October 2025, not
  "as of 2026". The part that matters to a responder: AG2 controls the original
  PyPI package names, so `pip install` may not put Microsoft's AutoGen on disk.

### Fixed

- **AIRT-CS-0012 (PoisonedRAG) was mapped to the wrong ATLAS technique.** It
  carried `AML.T0082`, RAG Credential Harvesting. The case is knowledge-base
  poisoning, which is `AML.T0070`, RAG Poisoning. No rule or actor profile
  depended on the old id.

- **The root README's threat-intel counts had drifted** to 20 actor profiles
  and 22 case studies with 221 indicators, against 22, 26 and 316 in the data.
  `readme_counts.py` now generates that block as well and CI gates it. The
  same paragraph gave ATT&CK as 20.0 when the pin is 20.1; it no longer quotes
  framework versions, which change in the weekly refresh, and points at the
  pins instead.

- **Every permalink opened the guide on a fresh page load.** The first render
  wrote the address bar before the link had been read, replacing `#cases`,
  `#catalog?tool=Cursor`, a case anchor or a rule link with the guide's empty
  hash. Links worked only when followed inside an already open page, which is
  why it was not noticed. The first render no longer writes the address bar.

- **AIRT-CS-0003 cited a Trend Micro URL that is not the article.** The
  reference pointed at a path that differs from the published one; it now
  carries the URL the article is served from, read on 2026-11-17.

- **Two Sigma rules that could not match.**
  `ssh_authorized_keys_injection.yml` was a file-event rule that tested
  `ParentImage`, a field file events do not carry, and looked in it for
  `ray::`, which is a process title and never part of an executable path. It
  is a process-creation rule now: a command touching `authorized_keys` whose
  parent is an AI/ML workload. `chatgpt_paste_sensitive_data.yml` tested
  `BytesSent` on endpoint network-connection events, which do not record
  size; it reads web proxy logs now and no longer limits itself to browsers.
- **Rate tests that depended on a field nobody emits.**
  `mlflow_unauth_api_access.yml` and `vector_db_bulk_exfil.yml` tested
  `rate_per_minute`. Each now has a base rule and an `event_count` correlation
  over one minute, grouped by source. `gpu_unexpected_high_utilization.yml`
  still needs `duration_minutes` from the collector and its log source
  definition now says how to compute it.
- **`mlflow_unauth_api_access.yml` claimed to detect unauthenticated access and
  tested nothing of the kind.** It now has a branch for a write accepted with
  no authenticated user, which needs a log that records the user, and the
  description says so.
- **`shadowray_process_masquerading.yml` now matches what the guide
  describes**: any started process whose first argument is a kernel-thread
  name. Real kernel threads are never started by execve, so they cannot
  appear in process-creation telemetry.
- **Suricata 9000201 is labelled for what it reports.** It fires on any
  dashboard API request with no Authorization header, from any source, which
  is ordinary traffic on a default Ray cluster. The message now says use, not
  exposure, and points at 9000206.
- **`memory_poisoning.yml` covers `.cursor/rules/`**, Cursor's current rules
  location, which only the legacy `.cursorrules` file was matched for.

None of the Sigma rewrites has been fired against real telemetry. They were
checked against each log source's field set and converted with pySigma.
167 signatures.

- **Five Suricata rules parsed and could never alert.** Four match a server
  response (`flow:from_server`) and named the service port as the packet's
  destination, when a response travels from it: the Ray dashboard fingerprint
  (9000210), the MLflow UI (9000106), the MCP Inspector UI (9000003) and the
  SesameOp response verb (9000801). The fifth (9000206, Ray reached from an
  external address) looked for the port in `http.host`, which Suricata
  normalises without it; the port is matched in the header now. All five are
  rev 2. `tests/suricata_replay.py` replays one synthetic exchange per case and
  asserts the expected SIDs fire and two controls stay quiet; it failed six of
  eight cases before the fix and CI runs it after the syntax check, which is
  the gate that could not see this.
- **`mcp_credential_access.yml` described a read and matched file creation.**
  It was a `file_event` rule keyed on `ParentImage`, which a file-creation
  event does not carry. It is `file_access` now, and matches the MCP server
  process itself or a child it spawned.
- **Project-scope `.mcp.json` matched neither MCP config rule.** `endswith
  '/mcp.json'` does not match `/.mcp.json`. Added to `mcp_config_tampering.yml`
  and the endpoint rule.
- **`gpu_unexpected_high_utilization.yml` cancelled its own `.python`
  masquerade branch**, because the known-ML filter contains `python` and was
  applied to the named-miner selection. The filter now applies only to the
  unknown-process branch, and the threshold is 40%, the figure the guide gives,
  not the 60% attackers are reported to cap at.
- **The guide claimed more than the pack holds.** It said the repository has
  deployable rules for everything in the guide and listed four of the nine
  categories; that the trace analyser scores a tool call with no user turn,
  when it scores actions per human turn over at least five actions; and that
  the credential rule covers the assistant applications, when it covers MCP
  server processes. Each now says what the rule does. A stale SID in a comment
  (`91008003`) and the signature-count footnote are corrected too.

- **The collector opened an unset environment variable as a literal folder.**
  Its guard knew four names (`$APPDATA`, `$LOCALAPPDATA`, `$USERPROFILE`,
  `$XDG`), so with `CLAUDE_CONFIG_DIR` unset the generated target
  `$CLAUDE_CONFIG_DIR/.credentials.json` was looked up relative to the working
  directory, and a file planted under a folder of that name was recorded as
  Claude Code's credential. Any path whose variable is not set on the host is
  now skipped. Carried over from #216, which #228 otherwise superseded.

- **The native collector searched for folders named `<repo>`.** 38 generated
  targets in `collectors/targets.yaml` kept catalog placeholders verbatim, and
  `collect_ai_artifacts.py` only expands `~` and environment variables, so
  `<repo>/.cursor/mcp.json` became `<project-dir>/<repo>/.cursor/mcp.json` and
  matched nothing - credentials from `.env` files to Dify's per-tenant private
  key were never acquired. `gen_credential_targets.py` now
  resolves them when it writes the file, and the collector stays standalone. A
  leading placeholder directory (`<repo>`, `<install>`, `<VS Code User dir>`)
  becomes a path relative to `--project-dir`, with the root named in `notes`;
  `<uuid4hex>` and `<tenant_id>` widen to `*` by the shared rule in
  `locators.py`, which now treats `<…_id>` like `<id>`. Against a fixture with
  four planted files, the old credential targets matched none of them and the
  new ones match all four, hashed and not copied. Target ids are unchanged.
- **Prose shipped as collector paths, and the drift check counted it as
  coverage.** Four generated targets were descriptions that happened to hold a
  slash - `AWS Builder ID / IAM Identity Center token cache`, `POWER.md /
  plugin.json / dev.kiro/`, `docker-compose.yml / docker run invocation` and a
  pair of container image names - resolved against the collector's working
  directory. They are gone, and
  the generator now refuses a placeholder or an unanchored path in a user-scoped
  target. Kiro's `mcpServers.<name>.env inside ~/.kiro/settings/mcp.json` now
  resolves to the file, because `locators.clean()` reads `key inside FILE` as it
  already read `FILE -> key`; that also adds the file to the KAPE and
  Velociraptor credential targets and to the site's plan for that row.
  `check_target_drift.py` resolves catalog locations through the generator
  instead of comparing raw prose, so it no longer reports the Kiro config's
  embedded keys as nothing (two new MIXED findings) or two documented targets
  as catalog gaps.
- **The Sigma correlation check passed or failed depending on the runner.**
  `validate.yml` converted each correlation directory with `sigma convert
  <dir>`, which loads files in filesystem listing order, and pySigma converts a
  collection in load order: a correlation converted after only some of the rules
  it names fails with "Conversion result not available". The unchanged
  `07-runtime-ai-malware` rules passed on one run and failed on two later ones.
  The step now loads plain rules first and correlation rules last through
  pySigma directly. It still fails on a correlation that names a missing rule,
  and passes on pySigma 1.5.1 and 2.1.0.
- **KAPE targets carried catalog placeholders as literal folder names.**
  `CodeiumWindsurf.tkape` shipped `Path: 'C:\Users\%user%\.codeium\<version>\'`,
  and KAPE searches for a folder literally named `<version>`, so the target matched
  nothing. `export_kape.py` only rejected a value that *started* with `<`, while the
  triage scripts already widened `<version>`, `<uuid…>`, `<name>` and similar to
  `*`, refused `<repo>`, and dropped any other `<…>`, `...` or `$VAR`. That rule now
  lives in `scripts/locators.py`, and `triage_spec.py` and all three path exporters
  import it; the triage spec for every one of the 622 site rows is byte-identical
  before and after. KAPE matches `*` in a Path directory segment - KapeFiles'
  `TargetGuide.guide` documents it and its Chrome `User Data\*\` targets rely on it -
  so the row is now `.codeium\*\` with FileMask `language_server_*`, and the site's
  in-browser KAPE plan, which assumed the opposite and recursed from the parent, emits
  the same row.
- **Compound locators and non-paths reached all three path feeds.** Moving the rule
  turned up more of the same failure: KAPE wrote ten `a  |  b` or `a ; b` fields as
  a single Path or FileMask - one rendered `/home/node/` as `\home\node\` - and its
  `--check` passed 11 broken rows across 10 files. Velociraptor globbed `a ; b` as
  one string and globbed two macOS `~/Library/` paths under `/home/*` in four Linux
  sources. ForensicArtifacts shipped 112 environment variable names, `$VAR` paths,
  commands and prose as FILE paths, plus 20 unsplit compounds; four definitions held
  nothing but environment variable names and are gone (38 to 34). Each locator is
  now split, required to start at a path root, and sent only to the OS it can exist
  on. Both `--check` audits fail on `<`, `>`, `|` or a spaced ` ; ` in an emitted
  path. One deliberate loss: a bare sibling after a separator (`id_ed25519  |
  id_ed25519.pub`) has no root, so the `.pub` half is dropped, as the triage script
  already did.
- **Both collection exporters could pass an entry that pointed at nothing.** The
  declared-vs-emitted check only ran for entries that produced output, so an
  entry could declare `kape_target` while emitting no target — a catalog entry
  sending a responder to a file that does not exist. Now gated in both
  directions.
- `collectors/targets.yaml` and `docs/api/catalog.json` went stale in the same
  pull request, both because a catalog edit was not followed by a full
  regenerate. `CLAUDE.md` said "the feeds" and named two scripts; it is five, and
  the one that lives outside `artifacts/` is the one that gets forgotten.


## [1.1.0] - 2026-08-13

### Added

- **KAPE targets and Velociraptor artifacts.** `docs/api/kape/` (28 targets) and
  `docs/api/velociraptor/` (35 artifacts), both derived entirely from paths the
  catalog already verified. KAPE is Windows-only and reaches 24 of 45 entries;
  Velociraptor runs on Windows, macOS and Linux and reaches 32. This fills
  `collection.kape_target` (0/45 to 24/45) and `collection.velociraptor_artifact`
  (0/45 to 32/45), two fields the schema had defined and nothing populated.
- **Eleven case studies, researched rather than transcribed** — GTG-1002,
  SesameOp, PROMPTFLUX, PROMPTSTEAL/LAMEHUG, EchoLeak, the MCP CVE cluster,
  spAIware, AI recommendation poisoning, PoisonedRAG, the Mexican government
  breach and ShadowRay. Every case now carries `confidence`, `basis` and at least
  one `references` entry, and `build_site.py --check` fails without them. Where
  analysts disagree, `contested` records the disagreement rather than picking a
  side.
- **Detection links on case studies.** 47 references across 14 cases, each
  validated against the rules actually on disk — a case naming a rule the repo
  does not ship implies coverage nobody has.
- **Aliases**, 0/45 to 24/45. Searching "oobabooga", "OpenDevin",
  "CodeWhisperer", "Roo Cline" or "Pythagora" previously found nothing.
- **References**, 3/45 to 35/45, each a primary source verified rather than
  assumed. `validate.py` reports the remaining ten on every run.
- **`docs/REVERIFICATION.md`** — a repeatable quarterly checklist, so the
  maintenance task the catalog calls existential is not left to memory.
- **Case studies get their own tab, expanded.** They previously rendered as
  three small cards below 45 tool cards at the bottom of the Tools view, where
  nobody would find them. The full view groups indicators by kind — file,
  directory, binary, commit — because a responder hunts one class at a time with
  one tool, and a flat list of mixed strings makes them do the sorting. Response
  actions sit beside the indicators rather than under them, since "what to look
  for" and "what to do" are read separately. Where the catalog knows the affected
  tool, its name is a button through to that tool's rows.

- **CSV and JSON export of the filtered view.** Exports what is on screen —
  filters, search and sort included — because a responder narrowing to one tool
  and OS wants that list, not the whole catalog. Column order matches
  `docs/api/artifacts.csv` so the two read alike, but this is a view export and
  is deliberately not that published feed.

- **`09-agent-memory-forensics/` — 2 rule files / 5 signatures**, plus an
  analytic that parses memory stores and reports poisoning findings. Agent memory
  is a persistence mechanism: an instruction written there survives conversation
  resets, process restarts and the removal of whatever injection put it there, so
  eradication that skips memory leaves the adversary resident. Maps to
  `AML.T0080` AI Agent Context Poisoning and its `.000` Memory sub-technique,
  confirmed against ATLAS (MITRE/Zenity Labs, October 2025).
- **`AIRT-0045` vLLM.** Three vLLM Suricata signatures shipped with no catalog
  entry behind them, so an analyst receiving that alert had no collection block
  and no triage priority. Authored at `high` confidence from the packaged source
  of vllm 0.27.1 — `VLLM_API_KEY` unset by default, `VLLM_CACHE_ROOT`,
  `VLLM_CONFIG_ROOT`, `usage_stats.json`, and the 0.0.0.0 default bind.
- **Fixtures for the three category-07 YARA rules**, with a benign control that
  must stay clean against all of them. They previously shipped compile-verified
  only.
- **`gen_credential_targets.py` now also derives high-forensic-value disk
  artifacts**, not only credential locations, so the hand-authored remainder of
  `targets.yaml` is genuinely collection-specific.

- **127 credential locations across 20 entries** that previously declared
  `plaintext_credentials: true` and listed none. The catalog went from 23
  credential locations to 150. Every row carries a vendor citation and went
  through an adversarial verification pass that dropped 5 and downgraded 14;
  provenance splits 104 `high` / 18 `medium` / 5 `low`, the last marked
  `unverified: true`. The flagship case was `claude-code.yml`: it listed no
  credential location while its own disk row named `.credentials.json`,
  `CLAUDE.md` named that file as holding live tokens, and the repository shipped
  a Sigma rule detecting reads of it. Verification also established that on macOS
  the credential is in the login Keychain rather than that file, so the
  file-access rule cannot fire on a stock macOS host — recorded as an
  `os-keyring` row rather than left implied.
- **`collectors/gen_credential_targets.py`** — the credential half of
  `targets.yaml` is now generated from the catalog rather than hand-copied, with
  a staleness check in CI. Only locations a file collector can actually open are
  emitted; environment variables, CLI flags, keychains, browser stores and
  databases are real evidence acquired by other means and are reported rather
  than faked as paths.

- **`collectors/` — forensically-sound acquisition.** Cross-platform collector
  driven by a declarative `targets.yaml`, plus read-only cloud pulls for Bedrock,
  Azure OpenAI, Vertex and M365 Copilot. Sources are opened read-only and copied
  with mtime preserved; every artifact is SHA-256 hashed into a manifest that
  records operator, host, UTC window, and a self-hash of the collector.
  `VALIDATION.md` records the non-alteration evidence and is explicit that atime
  is outside the tool's control.
- **`collectors/check_target_drift.py`** — `targets.yaml` is a second list of
  artifact paths and the catalog is the first. Until the former is derived from
  the latter, this fails when the catalog documents a plaintext credential that
  no collector target covers, or that a target covers without marking it secret
  (which would copy a live token whole into a case directory). It found 9 real
  gaps on the first run, including `~/.codex/auth.json` and
  `~/.gemini/oauth_creds.json` — both named in this repo's own Sigma and osquery
  content. Credential coverage went from 0 of 23 to complete.
- **`playbooks/` — three CACAO v2.0 response playbooks** (coding-agent session
  forensics, MCP compromise containment, cloud LLM log triage) with a conformance
  validator wired into CI. Each acquires evidence before any containment step.
- **`08-agentic-orchestration/analyze_agent_traces.py`** — behavioural scoring
  over agent traces, the primary detection for a class where every individual
  tool call is legitimate.

- **`08-agentic-orchestration/` — 3 rule files / 12 signatures.** The adversary
  using an agent as the operator (GTG-1002, Anthropic Nov 2025) and AI provider
  APIs abused as covert C2 (SesameOp, Microsoft DART Nov 2025). Different in kind
  from the other categories: every individual tool call is legitimate, and what
  betrays the intrusion is emergent — tempo, phase progression, breadth. Both
  cases are vendor-disclosed with no public IOCs, so the content is behavioural
  and threshold-driven; the README says plainly that the thresholds must be
  baselined before they are alerted on. Maps to `AML.T0096` and `AML.T0086`.

- **`07-runtime-ai-malware/` — 8 rule files / 16 signatures.** Detections for
  malware that calls an LLM API *during execution* to generate or mutate its own
  code ("just-in-time code creation", GTIG November 2025): PROMPTFLUX, PROMPTSTEAL
  / LAMEHUG, FRUITSHELL. The payload is not in the sample, so provider egress and
  the host artifacts of the rewrite loop are the durable detection surface. Maps
  to `AML.T0096` (AI Service API) and `AML.T0086`. YARA string sets are derived
  from public reporting rather than confirmed samples and are labelled MEDIUM —
  validate against real specimens before blocking.
- **First Sigma correlation rule**, and CI support for the class.
  `runtime_ai_malware_correlation.yml` requires LLM egress *and* Startup
  persistence on one host within an hour. Correlation rules reference siblings by
  `name`, so they cannot be converted a file at a time, and the Elastic/lucene
  backend cannot express them at all; `validate.yml` now skips them in the
  per-file pass and validates each containing directory as a collection instead.

- **`MAPPINGS.md` Endpoint (cross-tool) section**: the 12 endpoint Sigma rules
  under `artifacts/detections/sigma/` are now indexed, along with the osquery
  inventory pack. Documented scope moves from 43 rule files / 114
  signatures to **55 rule files / 126 signatures**.
- **`artifacts/scripts/validate_mappings.py`**: fails when `MAPPINGS.md`
  references a rule file that does not exist, or when a rule file on disk is
  never indexed. Wired into CI, so neither kind of drift can recur.
- **`artifacts/scripts/apply_mappings_update.py`**: the idempotent one-shot that
  applied the section-07 insertion and recomputed the index counts.
- **`build_site.py --check`**: validates the site's data contract — anchor
  uniqueness and URL-safety, no empty locators, no orphaned rows, no empty or
  off-enum evidence types — without rendering. Runs on every pull request,
  where previously the site was only built on push to `main`.
- **`artifacts/docs/HANDOFF_REVIEW.md`**: the design-handoff review and its
  resolution, recording which findings were applied, which were declined, and
  why.

### Changed

- **Badge colours no longer lie.** `confidence`, `forensic_value`, `risk` and
  `triage_priority` all use the words high/medium/low, and the site rendered all
  four on one red-to-green alarm ramp — so a well-sourced artifact and a
  dangerous tool were the same warning orange. Severity keeps the alarm ramp;
  strength gets its own ramp, with value and sourcing in separate hues and each
  badge carrying its label.
- **One note style.** 363 captions had drifted into four styles with a terminal
  period on half of them, and 95 instances of `PLAINTEXT` duplicated
  `storage: plaintext` without being filterable. `normalize_notes.py` applies the
  style and `validate.py` gates it.
- Select-all moved to the head of the column it acts on; facet groups fold and
  remember; the filtered view exports as CSV or JSON.
- **The header stat row is gone.** Everything it carried is still reachable and
  in a better place: tools, catalog rows, detections and mappings are counts on
  the tabs, and the credential / MCP split is a facet count in the rail. The one
  figure with nowhere else to live — `unverified` — moved onto the "Unverified
  only" toggle, which is where a reader looks for it anyway, keeping its warning
  colour. Six numbers became one that is attached to the control it describes.

- **The Artifacts tab is now the Catalog tab.** It holds artifacts, credentials
  and MCP configs, so labelling it "Artifacts" put two different numbers under
  one word: the tab counted 434 rows while the header stat counted 265. Both were
  right and the pair looked broken. Renamed, the header now reads as a
  decomposition of it — 265 artifacts + 152 credentials + 17 MCP configs = 434.
- **The investigation guide is a pill rather than a quiet link.** Next to five
  tabs it read as a sixth tab that happened to be greyer, when it is the only
  long-form document on the site. It stays a real tab, so arrow-key navigation
  and `aria-selected` still work.

- **`AML.T0104` and `AML.T0110` are now distinguished** in the MCP category. A
  third-party pack proposed replacing `T0110` with `T0104` throughout, on the
  premise that `T0104` supersedes it. Verified against ATLAS: both are current
  and distinct — `T0104` Publish Poisoned AI Agent Tool is Resource Development
  (the adversary publishes it), `T0110` AI Agent Tool Poisoning covers modifying
  tools so future invocations execute attacker behaviour. A blanket replace would
  have mis-tagged the rug-pull rule, so the mapping was split by tactic instead.
  `mcp_tool_poisoning.yar` carries both, because it matches a poisoned
  description wherever it lands and cannot tell the two apart. Basis recorded in
  `artifacts/docs/VERIFICATION.md`.
- The cross-tool Endpoint section in `MAPPINGS.md` is no longer numbered. It was
  bumped once per new category (07 → 08) because it competed for numbers with the
  rule directories while not being one; unnumbering it ends that permanently and
  lets numbered sections mirror numbered directories.
- The Investigation guide header entry is a real tab rather than a link inside
  `role="tablist"`, which had broken arrow-key navigation. The tablist now has
  roving tabindex, arrow/Home/End keys, and `aria-controls` onto a
  `role="tabpanel"` container.
- `localStorage` keys renamed from the dropped `aiart-` working name to
  `aidfir-theme` / `aidfir-picks`, each reading the old key once so returning
  visitors keep their theme and saved picks.

### Fixed

- **Roo Code is archived** — shutdown announced 2026-04-21, repository archived
  2026-05-15. The entry carried no status and read as current.
- **AgentGPT repository archived** 2026-01-28; **AutoGen is in maintenance mode**
  and superseded by Microsoft Agent Framework. Both now carry a status.
- Three site accessibility defects: filtering was silent to screen readers, the
  results region was not a landmark and had no skip link, and the investigation
  guide rendered seven `<h1>`s inside a tab.
- The site was missing three whole detection categories because the rule loader
  listed directories instead of discovering them, and the OS facet hid 87 of 425
  rows.
- **Filtering was silent to a screen reader.** The result count changed from
  "434 of 434 shown" to "4 of 434 shown" with no live region anywhere on the
  page, so the table silently resized for anyone not watching it. `#count` is now
  `role="status"` with `aria-live="polite"` — polite rather than assertive,
  because it should not interrupt what the reader is already hearing.
- **No `<main>` landmark and no skip link.** `<nav>` and `<aside>` were already
  marked up, leaving the content region — the one people actually jump to — as
  the only one missing. A skip link now precedes the header, since the filter
  rail carries six facet groups (one listing 45 tools) that a keyboard user
  otherwise tabs through to reach a single row.
- **Seven `<h1>` elements.** The investigation guide authors its parts as `h1`,
  correct for a standalone document and wrong once injected into a page that has
  one, which left no usable outline. The whole tree shifts down one level rather
  than just the top: demoting `h1` alone would put a guide Part and a guide
  Section at the same level, worse than the problem it fixes. Ids are untouched —
  all 22 table-of-contents anchors still resolve, verified in a browser.

- **`AIRT-CS-0001` referenced a dead entry id.** It pointed at `LOLAI-0016`, from
  the naming scheme retired when the catalog was renamed, so the case study could
  not be cross-linked to the tool it describes. Both ids are GPT Pilot; corrected
  to `AIRT-0016` and logged in `VERIFICATION.md`.
- **The site discarded indicator types.** `site_data.py` kept only an indicator's
  value and description and dropped its `type`, so the page could not tell a
  malicious commit hash from a file path from a binary name.

- **The site under-reported detections by 13 and hid three whole categories.**
  `site_data.py` discovered rule directories from a hardcoded list of six, so
  every category added after that list was written — 07 runtime AI-malware, 08
  agentic orchestration, 09 agent memory — was absent from the Detections view
  and from the header stat, which read 55 against 68 on disk. Nothing failed,
  because a shorter list looks exactly like a complete one, and the page was the
  only artifact disagreeing: README, MAPPINGS, CLAUDE.md and the guide all
  counted 68. Directories are now discovered by pattern, labels fall back to a
  derived name so a new category cannot be invisible for want of a dict entry,
  and `build_site.py --check` fails when any rule file on disk was not loaded.

- **The OS facet hid 87 of 425 catalog rows.** The schema declares `os` on disk,
  process and credential rows only, so registry, network and MCP rows carried
  none — and a row with no OS matched no OS filter. Selecting `windows` silently
  dropped every registry key, every listening port and every MCP config. Rows now
  inherit the entry's `supported_os`, which is stricter than making blank rows
  match everything: a cloud-only tool must not appear under `windows`. `windows`
  goes from 163 reachable rows to 339, and `--check` now fails on any row with no
  OS.
- **The CrewAI scaffold path was wrong.** The entry documented
  `<project>/config/agents.yaml`; the packaged first-party metadata puts it at
  `src/<project>/config/`. The entry already contradicted itself twelve lines
  down. Corrected and raised to `high`, with the basis in `VERIFICATION.md`.
- **`tests/validate.sh` scored absent tooling as passes.** `assert_clean` treated
  empty stdout as a pass, so a missing `yara` binary or a rule that failed to
  compile looked identical to a clean scan. It now preflights for the binary and
  exits 2 if it is absent, and checks yara's exit status before its output —
  keeping stderr separate, since non-fatal warnings must not fail a scan that was
  genuinely clean.

- **ATLAS and OWASP index counts in `MAPPINGS.md`.** Hand-maintained counts
  disagreed with the tables they summarise (ATLAS `T0010`, `T0020`, `T0024`;
  OWASP `LLM01`, `LLM03`, `LLM06`, `LLM07`, `LLM10`), and four techniques were
  missing rows entirely (`T0051`, `T0053`, `T0081`, `T0082`). Counting also has
  to resolve columns from each table's own header rather than by position: the
  layout varies (section 04 has no OWASP column) and the CVE / Reference column
  carries citations like `OWASP LLM10:2025` that reference a category rather
  than map to it, which inflated `LLM01`, `LLM07` and `LLM10` by one apiece.
- **`validate_mappings.py` now gates the counts**, not just file existence. It
  recounts both index tables and the Scope line from the rule rows and fails on
  any disagreement, so a hand-edited summary cannot drift from its tables again.
- **Empty "what it proves" on 107 of 298 catalog rows (36%).** The schema
  declares `evidence_type` only on disk artifacts, so every registry, network
  and process row rendered the section blank. These are now derived from
  existing fields, within the schema's `evidence_type` enum.
- **Rule permalinks** use the repo-relative path instead of a bare filename, so
  two directories holding the same filename cannot collide. Previously-shared
  bare-filename links still resolve. `#guide` now deep-links, which it silently
  did not.


## [1.0.0] - 2026-04-19

### Added

Initial public release. **43 rule files containing 114 detection signatures** across 6 threat categories (one file often bundles multiple related variants as multi-document Sigma, multiple `rule` blocks in one YARA file, or multiple `alert` lines in one Suricata `.rules` file):

- **01 - LLM Prompt Injection** (8 files / 10 signatures): prompt injection keywords, jailbreak personas, system prompt extraction, markdown image exfil, adversarial suffix YARA, Bedrock token DoS + injection, Azure OpenAI injection (Sigma), base64 response exfil
- **02 - MCP Attacks** (5 files / 14 signatures): tool poisoning YARA, config tampering, credential access, outbound unknown domain Suricata, Claude Desktop config modify
- **03 - Model Supply Chain** (8 files / 23 signatures): pickle malicious opcodes YARA, Keras lambda RCE YARA, HuggingFace token exposure, MLflow path traversal Suricata, MLflow unauth API, pip typosquat, HF cache unexpected writer, model file hash mismatch (Sigma)
- **04 - AI Infrastructure** (9 files / 31 signatures): Ray Jobs API RCE, Ray dashboard exposure, ShadowRay process masquerading, GPU unexpected utilization, SSH key injection, Triton inference server exploit, TorchServe ShellTorch, NVIDIA container escape, Ollama/vLLM unauth exposure
- **05 - Copilot / Assistant Abuse** (8 files / 19 signatures): M365 Copilot sensitivity label access (Sigma), M365 Copilot anomalous aggregation (Sigma), GitHub Copilot YOLO mode, Copilot rules file backdoor YARA, Cursor settings DB modification, Claude session JSONL unexpected access, ChatGPT paste sensitive data, AI assistant outbound to Camo proxy Suricata
- **06 - RAG / Vector DB** (5 files / 17 signatures): vector DB unauth exposure Suricata, vector DB bulk exfil, RAG document hidden text YARA, ChromaDB SQLite unexpected writer, vector DB query anomaly

### Coverage

- MITRE ATLAS v5.4.0 (February 2026): 15 unique techniques covered
- OWASP Top 10 for LLM Applications 2025: 8 of 10 categories covered (LLM01, LLM02, LLM03, LLM06, LLM07, LLM08, LLM10)
- 30+ CVEs referenced, including ShadowRay (CVE-2023-48022), EchoLeak (CVE-2025-32711), CamoLeak (CVE-2025-59145), vLLM Mooncake (CVE-2025-32444), NVIDIA Container Toolkit chain (CVE-2024-0132, CVE-2025-23266, CVE-2025-23359), Triton chain (CVE-2025-23319/23320/23334)

### Test Suite

- 7 smoke tests covering YARA rules (pickle, MCP config, RAG hidden text, Copilot rules file)
- Test artifacts for every rule format
- Sample logs for Sigma rules (Azure OpenAI, Bedrock, M365 Copilot, network captures)
- `tests/validate.sh` for one-command test execution

### Documentation

- `README.md` — project overview, quickstart for each SIEM backend
- `MAPPINGS.md` — per-rule ATLAS + OWASP + CVE cross-reference
- Category-level `README.md` in each numbered directory
- `CONTRIBUTING.md` — rule submission requirements
- `tests/README.md` — test suite documentation
- `docs/ai-dfir-investigation-guide.md` — companion investigation guide with Mermaid attack-chain diagrams (triage flow, MCP trust boundary, ShadowRay kill chain, RAG poisoning lifecycle, IR response lifecycle)
