<!--
Thanks for contributing. Fill out the sections below before requesting review.
The CI pipeline (lint + vuln + test + smoke + journeys + fuzz + docker) must be green to merge.
-->

## Summary

<!-- One-paragraph description of what changes and why. Link the issue this closes. -->

Closes #

## What changed

<!-- Bullet list of the substantive changes. Skip for trivial PRs. -->

-

## Test plan

<!--
How did you verify this works? Be specific.
For bug fixes: include a regression test in the diff and reference it here.
For features: list the tests you added (unit / with a database / journey).
If none apply (docs/CI-only changes): leave the boxes unticked and write N/A with a reason.
-->

- [ ] Added or updated unit tests
- [ ] Added or updated journeys (`tests/ways`, `-tags=e2e`) for what a caller can see
- [ ] Added or updated tests with a database (`internal/store/storetest`) if behavior depends on storage
- [ ] Documented public-facing changes in `docs-site/`

## Risk

<!-- What could break? What's the blast radius? Multi-replica considerations? -->

## Backward compatibility

<!-- Does this change a wire format, env var, schema, or public API? If yes, describe migration. -->

## Engineering rules checklist

See [AGENTS.md](../AGENTS.md). The following must be true:

- [ ] No patch fixes / shims / compatibility layers - wrong shapes are fixed, not wrapped
- [ ] No dead code left behind from a refactor
- [ ] No half-finished implementations (impl + tests + wiring all land together)
- [ ] Bug fixes ship with regression tests
- [ ] Commit messages are imperative, no AI attribution, no inaccessible-context references
- [ ] General and safe to publish (§13): no client- or deployment-specific features, neutral examples (`acme`, `example.com`, `example.test`), no private names, hosts, infrastructure or secrets in the code, docs, commits or this description

## Contributor License Agreement

First-time contributors will see a CLA status check on this PR. To sign,
read [CLA.md](../CLA.md) and comment on this PR with exactly:

> I have read the CLA Document and I hereby sign the CLA

The check turns green once your signature is recorded. Returning
contributors are remembered automatically; sign once.
