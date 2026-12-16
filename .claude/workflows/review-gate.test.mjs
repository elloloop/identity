// Stubbed-harness tests for the single-agent optional review-gate logic.
//
// Run: `node .claude/workflows/review-gate.test.mjs`.

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import assert from 'node:assert/strict'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'review-gate.js'), 'utf8').replace(/^export\s+const\s+meta\s*=/, 'const meta =')
const raw = readFileSync(join(here, 'review-gate.js'), 'utf8')

async function run({ result, args = 154 } = {}) {
  const calls = []
  const logs = []
  const harness = {
    args,
    phase: () => {},
    log: (m) => logs.push(m),
    agent: async (prompt, opts) => {
      calls.push({ label: opts.label, prompt, opts })
      return result !== undefined ? result : approve
    },
  }
  const fn = new Function(...Object.keys(harness), `return (async () => { ${src}\n })()`)
  const out = await fn(...Object.values(harness))
  const by = Object.fromEntries(calls.map((c) => [c.label, c]))
  return { ...out, calls, logs, labels: calls.map((c) => c.label), by }
}

const approve = { verdict: 'APPROVE', summary: 's', posted: true, comment_url: 'https://gh/review/1', findings: [] }
const finding = (blocking, severity = blocking ? 'blocker' : 'major') => ({ severity, blocking, title: 't', detail: 'd' })
const blocked = { verdict: 'REQUEST_CHANGES', summary: 's', posted: true, comment_url: 'https://gh/review/2', findings: [finding(true)] }
const nonBlockingOnly = { verdict: 'APPROVE', summary: 's', posted: true, findings: [finding(false)] }

const SELF_CONTRADICTIONS = {
  'no result': null,
  'no findings array': { verdict: 'APPROVE', posted: true },
  'REQUEST_CHANGES with nothing blocking': { verdict: 'REQUEST_CHANGES', summary: 's', posted: true, findings: [finding(false)] },
  "a 'blocker' not marked blocking": { verdict: 'APPROVE', summary: 's', posted: true, findings: [finding(false, 'blocker')] },
  'SKIPPED': { verdict: 'SKIPPED', skipReason: 'lens does not apply', posted: true, findings: [] },
}

const tests = {
  async 'meta declares gate optional and single-agent'() {
    assert.match(raw, /Optional — run ONLY when explicitly requested/)
    assert.match(raw, /single-agent PR or issue review gate/)
  },
  async 'PR mode runs exactly ONE reviewer agent and approves cleanly'() {
    const r = await run()
    assert.equal(r.calls.length, 1)
    assert.deepEqual(r.labels, ['review'])
    assert.deepEqual(r.ran, ['Unified Review'])
    assert.equal(r.gate, 'APPROVED')
    assert.equal(r.posted, true)
    assert.equal(r.blockingFindings, 0)
    assert.equal(r.structuralGaps, 0)
    assert.equal(r.target, 'pr')
    assert.equal(r.number, '154')
    assert.equal(r.by.review.opts.effort, 'high')
    assert.equal(r.nextStep, 'Merge once CI is green.')
  },
  async 'non-blocking findings alone -> APPROVED'() {
    const r = await run({ result: nonBlockingOnly })
    assert.equal(r.gate, 'APPROVED')
    assert.equal(r.blockingFindings, 0)
  },
  async 'blocking finding -> BLOCKED'() {
    const r = await run({ result: blocked })
    assert.equal(r.calls.length, 1)
    assert.equal(r.gate, 'BLOCKED')
    assert.equal(r.blockingFindings, 1)
    assert.match(r.nextStep, /Fix each blocking finding/)
  },
  async 'self-contradictory or missing result fails closed -> BLOCKED'() {
    for (const [name, result] of Object.entries(SELF_CONTRADICTIONS)) {
      const r = await run({ result })
      assert.equal(r.gate, 'BLOCKED', name)
      assert.equal(r.structuralGaps, 1, name)
      assert.equal(r.verdicts[0].verdict, 'BLOCKED', name)
      assert.equal(r.verdicts[0].blockingFindings, 1, name)
    }
  },
  async 'single reviewer covers security, disclosure, history, correctness, and neutrality'() {
    const r = await run()
    const prompt = r.by.review.prompt
    assert.match(prompt, /MATERIAL TO REVIEW/)
    assert.match(prompt, /--json commits/)
    assert.match(prompt, /closingIssuesReferences/)
    assert.match(prompt, /never quote a sensitive value verbatim/i)
    assert.match(prompt, /DISCLOSED PRIVATE DETAILS/)
    assert.match(prompt, /CLIENT- OR DEPLOYMENT-SPECIFIC/)
    assert.match(prompt, /Do not spawn sub-agents/)
    const history = /`(gh api graphql [^`]*)`/.exec(prompt)?.[1] ?? ''
    assert.match(history, /-F n=154 /)
    assert.match(history, /pullRequest\(number:\$n\)\{userContentEdits\(first:100\)/)
    assert.match(history, /comments\(first:100\)\{pageInfo\{hasNextPage\} nodes\{author\{login\} body userContentEdits/)
    assert.match(history, /reviews\(first:100\)\{pageInfo\{hasNextPage\} nodes\{author\{login\} body userContentEdits/)
    assert.match(history, /reviewThreads\(first:100\)\{pageInfo\{hasNextPage\} nodes\{comments\([^)]*\)\{pageInfo\{hasNextPage\} nodes\{author\{login\} path body userContentEdits/)
    assert.match(history, /HEAD_REF_FORCE_PUSHED_EVENT[^']*beforeCommit\{oid\} afterCommit\{oid\}/)
    assert.match(history, /RENAMED_TITLE_EVENT[^']*RenamedTitleEvent\{previousTitle\}/)
    assert.equal((history.match(/first:/g) ?? []).length, (history.match(/pageInfo\{hasNextPage\}/g) ?? []).length)
    assert.match(prompt, /hasNextPage is true[^.]*finding; an unread list is never clean/)
    assert.match(prompt, /the code it directly touches or calls/)
    assert.match(prompt, /at most 5 non-blocking ones, most important first/)
    assert.match(prompt, /gh pr review 154 --comment --body-file/)
    assert.doesNotMatch(prompt, /gh issue comment/)
  },
  async 'issue mode runs single Neutrality & Disclosure reviewer and comments on issue'() {
    const r = await run({ args: 'issue:42' })
    assert.equal(r.calls.length, 1)
    assert.equal(r.target, 'issue')
    assert.equal(r.number, '42')
    assert.deepEqual(r.labels, ['issue-disclosure'])
    assert.deepEqual(r.ran, ['Neutrality & Disclosure'])
    assert.equal(r.by['issue-disclosure'].opts.effort, 'low')
    assert.equal(r.gate, 'CLEAN')
    const prompt = r.by['issue-disclosure'].prompt
    assert.match(prompt, /gh issue view 42 --comments/)
    assert.match(prompt, /gh issue comment 42 --body-file/)
    assert.doesNotMatch(prompt, /gh pr /)
  },
  async 'issue mode: blocking or self-contradictory result flags the issue'() {
    const f1 = await run({ args: 'issue:42', result: blocked })
    assert.equal(f1.gate, 'FLAGGED')
    assert.equal(f1.blockingFindings, 1)
    for (const [name, result] of Object.entries(SELF_CONTRADICTIONS)) {
      const f2 = await run({ args: 'issue:42', result })
      assert.equal(f2.gate, 'FLAGGED', name)
      assert.equal(f2.structuralGaps, 1, name)
    }
  },
  async 'malformed args are refused'() {
    for (const args of [null, '', 'abc', 'issue:', 'issue:4x', 'pr:12', '-1', 'issue: 12', 'security:12', 'general:12']) {
      await assert.rejects(run({ args }), /review-gate: pass a PR number/, String(args))
    }
  },
  async 'failed post is surfaced (posted=false), gate still computed'() {
    const r = await run({ result: { ...approve, posted: false } })
    assert.equal(r.gate, 'APPROVED')
    assert.equal(r.posted, false)
    assert.ok(r.logs.some((l) => /FAILED to post/.test(l)))
  },
}

let failed = 0
for (const [name, fn] of Object.entries(tests)) {
  try {
    await fn()
    console.log(`ok   - ${name}`)
  } catch (e) {
    failed++
    console.error(`FAIL - ${name}\n       ${e.message}`)
  }
}
console.log(`\n${Object.keys(tests).length - failed}/${Object.keys(tests).length} passed`)
process.exit(failed ? 1 : 0)
