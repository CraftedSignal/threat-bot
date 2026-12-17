# Shared feed contracts

These packages are the canonical IOC, MITRE ATT&CK lookup and public-feed
validation implementation for Threat Bot. A feed consumer can import
`github.com/craftedsignal/threat-bot/pkg/ioc`, `pkg/mitre` and `pkg/publicfeed`
from a released Threat Bot version. Keep wire identities, validation semantics
and append-only revision behavior compatible; changes require fixtures and a
migration review across producer and consumer.

The implementation and tests were copied from the committed CraftedSignal
threat-feed tree at `8805c49b470aec2f2e214d3d5add49f0828dcb28`.
`provenance.json` records original and imported hashes. Intentional later changes
have separate adapted hashes; new first-party package files have their own local
inventory. The original import and upstream license identities remain intact.
The public-feed wrapper
was replaced by its real implementation, moved from `internal/publicfeed`;
its MITRE import now names this module. No sibling checkout, alternate module
replacement or duplicated validator is required. The upstream lookup table
identifies its source as MITRE ATT&CK Enterprise v16.

The feed-site STIX bundle and sitemap checks omitted from the first import were
added in `pkg/publicfeed/site.go` and `site_test.go`, copied from ti-bot commit
`29f0a557799f4771124df0fab13faf8d177b64aa` and listed in the local-file origin
inventory. They back `cmd/feedcheck`, so the feed's deploy gate runs the same
rules that write the briefs.

The Software Extensions identities were corrected against the official MITRE
pages on 2026-12-12: [T1176 Software Extensions](https://attack.mitre.org/techniques/T1176/),
[T1176.001 Browser Extensions](https://attack.mitre.org/techniques/T1176/001/) and
[T1176.002 IDE Extensions](https://attack.mitre.org/techniques/T1176/002/).
The original catalog identities remain recorded in the import hashes; separate
adapted hashes bind this correction and its regression tests. Other historical
identifiers remain available. Identifier existence does not establish that a
source documents the corresponding behavior.

Technique-to-tactic relationships were added separately on 2026-12-12 from
[MITRE's ATT&CK Enterprise v18.1 STIX bundle](https://github.com/mitre-attack/attack-stix-data/blob/b4eb2b84c02b84bb4cceb71c97ae05cb2f33ab38/enterprise-attack/enterprise-attack-18.1.json),
pinned to commit `b4eb2b84c02b84bb4cceb71c97ae05cb2f33ab38`. The exact
50,713,170-byte source has SHA-256
`f857d8f78f2f0c0b7db321a711a39fba98546c1e3076a657684850c83d0962fb`.
Only `attack-pattern.kill_chain_phases` entries with `kill_chain_name` equal to
`mitre-attack` are extracted; phase names resolve to tactic IDs using the same
bundle's `x-mitre-tactic` objects. The generated table covers exactly the 658
identifiers already in the local catalog, including its retained historical
identifiers. No technique/tactic IDs or names are refreshed, added or removed.
All original import and existing adaptation hashes remain unchanged; the
generator, relationship data, helper and tests have separate local-file hashes.

For example, the pinned data associates T1489 with TA0040, consistent with the
official [Service Stop page](https://attack.mitre.org/techniques/T1489/). This is
taxonomy identity only. A source supporting the mapped behavior need not print
the ATT&CK IDs or names. A canonical association does not establish that behavior
occurred, nor an actor's objective, observed outcome or impact; those claims
still need evidence from the original source. Catalog metadata is excluded from
source quotes and completeness evidence.

To reproduce the relationship file offline after obtaining the exact pinned
bundle, run:

```sh
python3 pkg/mitre/generate_tactic_data.py /path/to/enterprise-attack-18.1.json \
  | gofmt > /tmp/technique_tactics_data.go
cmp pkg/mitre/technique_tactics_data.go /tmp/technique_tactics_data.go
```

The generator rejects a different source hash, unresolved tactics, duplicate
technique rows, or coverage that differs from the existing local catalog. It
does not download data or infer behavioral facts.

The upstream commit includes a GNU Affero General Public License, Version 3
`LICENSE` file, verified directly with `git show` against the full repository.
Its SHA-256 is recorded in `provenance.json`; the initial sparse audit checkout
had omitted that file. The project retains its root AGPL license and original
attribution.

ATT&CK is a registered trademark of The MITRE Corporation. The lookup uses
MITRE ATT&CK identifiers, names, and metadata under the
[MITRE ATT&CK terms of use](https://attack.mitre.org/resources/terms-of-use/).
Use does not imply MITRE endorsement.

Only the brief contract and its required helpers are imported here. The feed's
unused STIX/sitemap site validators assumed a particular deployment hostname;
they are intentionally outside this package. The existing publisher owns
Threat Bot's configurable STIX export and validation.

The shared public-feed contract also owns deterministic narrative and action-plan
readiness checks used by the pipeline and publisher. These first-party adaptations
are recorded separately from the original feed import. Their tests use authored
fictional inputs; captured production briefs are excluded. Structural/editorial
readiness does not establish that an intelligence claim is true.
