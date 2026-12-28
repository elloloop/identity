#!/usr/bin/env bash
#
# disclosure-collect.sh — print the text the Disclosure check matches for
# one GitHub event (AGENTS.md §13). The output goes to disclosure-check.sh.
#
# Usage:
#   GITHUB_EVENT_PATH=event.json GH_REPO=owner/repo disclosure-collect.sh <kind>
#
# kind is one of:
#   pr              title, description, branch name; then, for every commit,
#                   its message and each changed file's name and added lines
#   merge-group     the same for the commits the merge queue is about to land
#   issue           title and description
#   comment         an issue or PR conversation comment
#
# Everything is read as data: the event through jq, the list of commits
# through `gh api`, the commits themselves through git, in a repository of
# their own. Nothing from the event or a commit is ever checked out or run.
#
# Commits are read one by one rather than as the PR's net diff, so a term
# added in one commit and removed in a later one is still found: the earlier
# commit stays public under refs/pull/<n>/head. A commit is read whole, a
# binary file and any number of files included.
#
# Only items whose author has write access to the repository (admin,
# maintain or write) are collected: the PR's, issue's or comment's author,
# whoever triggered the event. So a writer's PR is read in
# full on every event, and an outsider's never is, even when a maintainer
# pushes to it or edits it. The threat is our own accidental leak; matching
# anyone else's text would let them confirm guesses against the secret term
# list one public check at a time. Write access is read from the repository
# permission API, because an event's author_association shows org
# membership only when it is public. A lookup that fails, or answers
# anything but a known permission, fails the check (exit 2, nothing
# printed): it never matches the text. An app's bot account is checked like
# a writer, since only an installed app can post as one.
#
# AGENTS.md §13 says what covers the rest, reviews among it.
#
# Exit status:
#   0   the text is on stdout
#   2   bad usage, or a read failed (the check must fail, not pass)
#   10  not collected: the item's author has no write access (stdout empty)
#   11  past what the API lists; part of it may have been printed
#
# The statuses past 2 are ones jq and gh never return, so a tool failure
# cannot pass for one of them. AGENTS.md §13 says what each means for a
# contributor. Needs bash, jq, gh, git, awk and tr.

set -euo pipefail

readonly outside=10 too_big=11

# Seconds to wait before the one retry of a failed permission lookup.
readonly retry_after=1

# The pull request commits API lists at most 250 commits; past them, part of
# a PR would go unread.
readonly max_commits=250

die() {
  echo "disclosure-collect: $*" >&2
  exit 2
}

[[ $# -eq 1 ]] || die "usage: disclosure-collect.sh <pr|merge-group|issue|comment>"
kind="$1"
[[ -n "${GITHUB_EVENT_PATH-}" ]] || die "GITHUB_EVENT_PATH is not set"
[[ -n "${GH_REPO-}" ]] || die "GH_REPO is not set"
event="$GITHUB_EVENT_PATH"
repo="$GH_REPO"

ev() { jq -r "$1" "$event" || die "could not read $1 from the event"; }

# permission_of prints login's permission on the repository: admin,
# maintain, write, triage, read or none. A lookup that fails twice, or any
# other answer (an empty or unknown permission, a deleted account's 404, a
# rate limit), exits 2 instead: the check fails and is re-run, and no text
# is matched for an author whose access is unknown.
permission_of() {
  local path permission
  path="repos/$repo/collaborators/$(jq -rn --arg l "$1" '$l | @uri')/permission"
  if ! permission="$(gh api "$path" --jq '.permission // ""')"; then
    sleep "$retry_after"
    permission="$(gh api "$path" --jq '.permission // ""')" ||
      die "could not read a permission (an API failure, often the hourly limit); re-run the check"
  fi
  case "$permission" in
    admin | maintain | write | triage | read | none) echo "$permission" ;;
    *) die "the permission API answered no known permission; re-run the check" ;;
  esac
}

# require_writer exits $outside unless the author of the item at $1 (an
# event object with .user) can write to the repository. It runs before
# anything is printed, and only the author counts: the event's sender
# never does, so another person's action cannot turn an outsider's text
# into matched text, nor a writer's into unchecked text.
require_writer() {
  local type author permission
  type="$(ev "$1.user.type // \"\"")"
  [[ "$type" != Bot ]] || return 0
  author="$(ev "$1.user.login // \"\"")"
  [[ -n "$author" ]] || die "the event names no author"
  permission="$(permission_of "$author")"
  case "$permission" in
    admin | maintain | write) ;;
    *)
      echo "disclosure-collect: not checked, the item's author has no write access" >&2
      exit "$outside"
      ;;
  esac
}

# commits_text prints, for the commits listed (as {sha, message, parents}
# objects) on stdin: every message, then for each commit the name of every
# file it changed and every line it added.
#
# The commits come through git, as the commits API lists 3000 files of a
# commit at most and leaves out the lines of a large one. They are fetched
# into a bare repository, so nothing of them is checked out and no hook or
# attribute of theirs applies.
#
# A merge commit's files are not read. Against its first parent, merging the
# base branch in would read all of the base branch's changes as this PR's;
# and what it brings is either the branch's own commits, read one by one
# here, or the base branch's, checked when they landed. What it adds itself
# (a conflict resolution) is read only if it survives into the net diff the
# merge queue's run sees; §13 lists that gap.
commits_text() {
  local commits shas sha store
  commits="$(cat)"
  jq -r '.message' <<<"$commits" || die "could not read the commit messages"
  shas="$(jq -r 'select(.parents < 2) | .sha' <<<"$commits")" || die "could not read the commit list"
  [[ -n "$shas" ]] || return 0
  store="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/disclosure.XXXXXX")" || die "could not make a repository"
  git init --quiet --bare "$store" || die "could not make a repository"
  # Depth 2: each commit, and the one before it to compare it with.
  # shellcheck disable=SC2086 # One argument for each commit.
  git -C "$store" fetch --quiet --no-tags --depth=2 "${GITHUB_SERVER_URL:-https://github.com}/$repo" $shas ||
    die "could not fetch the commits"
  for sha in $shas; do
    changes_of "$sha" --name-only -z | tr '\000' '\n' || die "could not read the file names of commit $sha"
    # NULs would cut the matcher's lines short; nothing in them is text. Only
    # a line after a file's first "@@" is one of its lines: the "+++" before
    # it is the diff's own.
    changes_of "$sha" --patch --text --unified=0 --no-color --no-ext-diff --no-textconv | tr -d '\000' |
      LC_ALL=C awk '/^diff --git /{head = 1} /^@@ /{head = 0} !head && /^\+/{print substr($0, 2)}' ||
      die "could not read the lines of commit $sha"
  done
}

# changes_of prints what the commit $1 changed, in the form the options after
# it ask for. A renamed file is a new one here, so it is read whole.
changes_of() {
  git -C "$store" diff-tree --root -r --no-commit-id --no-renames "${@:2}" "$1"
}

# listing is the jq that turns a commit list into commits_text's input.
readonly listing='{sha, message: .commit.message, parents: (.parents | length)}'

case "$kind" in
  pr)
    require_writer '.pull_request'
    commits="$(ev '.pull_request.commits // 0')"
    if ((commits > max_commits)); then
      echo "disclosure-collect: the PR has $commits commits; the API lists at most $max_commits" >&2
      exit "$too_big"
    fi
    # Every run reads every commit, an edit of the title included: each run
    # reports the Disclosure check on the head anew, so one that read less
    # would replace a failing result with a passing one.
    ev '.pull_request | .title, (.body // ""), .head.ref'
    number="$(ev '.pull_request.number')"
    listed="$(gh api "repos/$repo/pulls/$number/commits" --paginate --jq ".[] | $listing")" ||
      die "could not list the commits of PR $number"
    count="$(jq -s 'length' <<<"$listed")" || die "could not count the commits of PR $number"
    if ((count < commits)); then
      echo "disclosure-collect: the PR has $commits commits and the API listed $count" >&2
      exit "$too_big"
    fi
    commits_text <<<"$listed"
    ;;
  merge-group)
    # Only someone with write access queues a PR (nothing auto-merges), so
    # the queue's run is never an outsider's oracle. The queue squashes:
    # each queued PR is one commit.
    range="$(ev '.merge_group | "\(.base_sha)...\(.head_sha)"')"
    compared="$(gh api "repos/$repo/compare/$range" --paginate \
      --jq "{total: .total_commits, commits: [.commits[] | $listing]}")" ||
      die "could not compare $range"
    total="$(jq -se 'first.total | numbers' <<<"$compared")" || die "could not read the commit count of $range"
    listed="$(jq -c '.commits[]' <<<"$compared")" || die "could not read the commits of $range"
    count="$(jq -s 'length' <<<"$listed")" || die "could not count the commits of $range"
    if ((count < total)); then
      echo "disclosure-collect: the merge group has $total commits and the API listed $count" >&2
      exit "$too_big"
    fi
    commits_text <<<"$listed"
    ;;
  issue)
    require_writer '.issue'
    ev '.issue | .title, (.body // "")'
    ;;
  comment)
    require_writer '.comment'
    ev '.comment.body // ""'
    ;;
  *)
    die "unknown kind $kind"
    ;;
esac
