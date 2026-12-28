#!/usr/bin/env bash
# Runs one part of the journeys (tests/ways). Together the parts run every
# journey once, each on a machine of its own:
#
#   <i>/<n>       a share of the journeys
#   accounts      what an answer, and the time it takes, tell of who has an
#                 account. It measures, so no journey runs beside it
#   stops:<i>/6   the service cut off between any two writes: 1 and 2 are its
#                 longest calls, the others the work a server does by itself
#   twice:<i>/4   every call that changes something, sent twice
#
# A part has thirty minutes, and is meant to take fifteen: a machine of the runner
# is slower on some days. Where one takes much longer than the others, cut it.
#
# Usage: scripts/run-journeys.sh <part>
#        scripts/run-journeys.sh --print <part>   says what it would tell go test
set -euo pipefail
source "$(dirname "$0")/shard-names.sh"

print=false
if [[ "${1:-}" == --print ]]; then
  print=true
  shift
fi
part="${1:?name the part}"

accounts=TestGuessingWhoHasAnAccount
stops=TestTheServiceStopsBetweenTwoWrites
twice=TestEveryChangingCallIsSentTwice

case "$part" in
  accounts) pick=(-run "^$accounts\$") ;;
  stops:1/6) pick=(-run "^$stops\$/^a ") ;;
  stops:2/6) pick=(-run "^$stops\$" -skip "^$stops\$/^(a |the work)") ;;
  stops:3/6) pick=(-run "^$stops\$/^the work .* [12] of") ;;
  stops:4/6) pick=(-run "^$stops\$/^the work .* [34] of") ;;
  stops:5/6) pick=(-run "^$stops\$/^the work .* [56] of") ;;
  stops:6/6) pick=(-run "^$stops\$/^the work" -skip "^$stops\$/^the work .* [1-6] of") ;;
  twice:1/4) pick=(-run "^$twice\$/^A") ;;
  twice:2/4) pick=(-run "^$twice\$/^[RV]") ;;
  twice:3/4) pick=(-run "^$twice\$/^[S-U]") ;;
  twice:4/4) pick=(-run "^$twice\$" -skip "^$twice\$/^[AR-V]") ;;
  [0-9]*/[0-9]*)
    # The longest first, so that no share gets two of them more than another.
    names="$(shard_test_names "tests/ways/*_test.go" "${part%/*}" "${part#*/}" \
      TestTheDayMovesOn \
      TestEachOlderCallKeepsTheRulesOfTheNewerOne \
      TestAThousandRemovalsCrossAThousandOpenings \
      TestTwoPeopleProveOneAddressAtOnce \
      TestARecordIsAvoided \
      TestACompanyWithItsOwnSignInAndDirectory \
      TestARuleTightensWhilePeopleEnter \
      TestADirectorySendsJoinersAndLeavers \
      TestSomebodyIsInFiveCompanies \
      TestSomebodyMakesAHeldAccountTheirOwn \
      TestAProgramIsEndedWhileItRenews \
      TestTwoAnswersToOneRequest \
      TestTheDatabaseRestarts \
      TestACodeOrAnswerIsUsedTwice \
      TestColleaguesTalkWithoutNames \
      TestWhatEndsAProgram \
      TestSessionsEndWithoutAReason \
      TestAFounderGetsADomainLater \
      TestACompanySaysWhichProgramsItTakes \
      TestMailTellsOfPrograms \
      TestAListenerNeverAnswers \
      TestTheChangeIsMadeAndNobodyIsTold \
      TestNewsIsReadInAMailboxAnotherCompanyRuns \
      TestAGivenOrBorrowedPhoneIsUsedForMore \
      TestEveryMessageSentIsOnTheList)"
    pick=(-run "^($names)\$" -skip "^($accounts|$stops|$twice)\$")
    ;;
  *)
    echo "there is no part $part" >&2
    exit 1
    ;;
esac

if [[ "$print" == true ]]; then
  printf '%s\n' "${pick[@]}"
  exit
fi
go test -tags=e2e -count=1 -timeout=25m "${pick[@]}" ./tests/ways/
