#!/usr/bin/env bash
# Weekly rebase of our leanVM patch branches onto upstream leanEthereum/leanVM main.
#
# For each branch in BRANCHES, on the fork trilitech/leanVM:
#   1. rebase it onto upstream main (never merge), or, for a branch stacked on another (PARENT), onto that
#      branch's new tip, carrying only its own commits; a stacked branch is skipped if its parent failed;
#   2. run the branch's checks (fmt, clippy -D warnings, tests);
#   3. if all pass, force-push it (with lease) and tag the new state <branch>-YYYY-MM-DD;
#      otherwise push the attempt to <branch>-rebase-failed and open (or comment on) an issue on trilitech/tzel.
#
# Run by cron on a developer machine (a GitHub Action cannot do this: its GITHUB_TOKEN may not push commits that
# touch .github/workflows, and upstream's commits often do). Needs git push access and an authenticated `gh`.
set -euo pipefail

FORK=trilitech/leanVM
ISSUES=${LEANVM_REBASE_ISSUES:-trilitech/tzel}  # the fork has issues disabled
UPSTREAM_URL=https://github.com/leanEthereum/leanVM
SRC=${LEANVM_SRC:-$HOME/src/trilitech/leanVM}           # a clone whose `origin` is the fork
WORK=${LEANVM_REBASE_WORK:-$HOME/src/trilitech/leanVM-rebase}
LOGDIR=${LEANVM_REBASE_LOGS:-$HOME/.cache/leanvm-rebase}
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.99.0}
export CARGO_TARGET_DIR=$WORK/target
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}
DATE=$(date -u +%Y-%m-%d)

# Branch -> crates its checks cover.
declare -A CRATES=(
  [zk-mode]="verifier stable_pcs stable_lean_vm_core leanvm-bench fiat_shamir_prover"
  [prepared-bytecode]="verifier"
  [zk-agg]="aggregation verifier zkdsl_compiler"
)
# Stacked branch -> the branch it sits on (which must come earlier in BRANCHES).
declare -A PARENT=(
  [zk-agg]=zk-mode
)
BRANCHES=(${LEANVM_REBASE_BRANCHES:-zk-mode zk-agg prepared-bytecode})
declare -A NEW=() FAILED=()

mkdir -p "$LOGDIR"
exec 9>"$LOGDIR/lock"
flock -n 9 || { echo "another rebase run holds $LOGDIR/lock"; exit 0; }

if [ ! -d "$WORK" ]; then
  git -C "$SRC" worktree add --detach "$WORK" >/dev/null
fi
cd "$WORK"
git fetch -q origin
git fetch -q "$UPSTREAM_URL" main
UPSTREAM=$(git rev-parse FETCH_HEAD)

report_failure() { # branch, stage, log
  local b=$1 stage=$2 log=$3 title="Weekly rebase of $1 onto upstream main fails"
  local body
  body=$(printf 'The weekly rebase of `%s` (trilitech/leanVM) onto upstream main %s failed at: %s.\n\nThe attempt (if any) is on branch `%s-rebase-failed`. Last lines of the log (%s):\n\n```\n%s\n```\n' \
    "$b" "${UPSTREAM:0:10}" "$stage" "$b" "$log" "$(tail -n 60 "$log")")
  local num
  num=$(gh issue list -R "$ISSUES" --state open --search "\"$title\" in:title" --json number -q '.[0].number' || true)
  if [ -n "$num" ]; then
    gh issue comment -R "$ISSUES" "$num" --body "$body" >/dev/null || echo "could not comment on issue $num" >>"$log"
  else
    gh issue create -R "$ISSUES" --title "$title" --body "$body" >/dev/null || echo "could not open an issue" >>"$log"
  fi
}

status=0
for b in "${BRANCHES[@]}"; do
  log="$LOGDIR/$DATE-$b.log"
  : >"$log"
  old=$(git rev-parse "origin/$b")
  p=${PARENT[$b]:-}
  if [ -n "$p" ]; then
    if [ -n "${FAILED[$p]:-}" ]; then
      echo "$b: skipped, its parent $p failed" | tee -a "$log"
      report_failure "$b" "parent $p failed" "$log"; status=1; FAILED[$b]=1; continue
    fi
    onto=${NEW[$p]:-$(git rev-parse "origin/$p")}
    what="$p ${onto:0:10}"
    # The branch's own commits are those not in the parent's old tip.
    base=$(git merge-base "$old" "origin/$p")
  else
    onto=$UPSTREAM
    what="upstream ${UPSTREAM:0:10}"
    base=$(git merge-base "$old" "$UPSTREAM")
  fi
  NEW[$b]=$old
  if git merge-base --is-ancestor "$onto" "$old"; then
    echo "$b: already on $what" | tee -a "$log"
    continue
  fi
  git checkout -q --detach "$old"
  if ! git rebase -q --onto "$onto" "$base" >>"$log" 2>&1; then
    git rebase --abort || true
    report_failure "$b" "rebase conflict" "$log"; status=1; FAILED[$b]=1; continue
  fi
  pkgs=(); for c in ${CRATES[$b]}; do pkgs+=(-p "$c"); done
  stage=""
  { cargo fmt --check "${pkgs[@]}" || stage="cargo fmt --check"; } >>"$log" 2>&1
  [ -z "$stage" ] && { cargo clippy --release "${pkgs[@]}" --all-targets -- -D warnings || stage="cargo clippy"; } >>"$log" 2>&1
  [ -z "$stage" ] && { cargo test --release "${pkgs[@]}" || stage="cargo test"; } >>"$log" 2>&1
  if [ -n "$stage" ]; then
    git push -q --force origin "HEAD:refs/heads/$b-rebase-failed" >>"$log" 2>&1 || true
    report_failure "$b" "$stage" "$log"; status=1; FAILED[$b]=1; continue
  fi
  git push -q --force-with-lease="refs/heads/$b:$old" origin "HEAD:refs/heads/$b" >>"$log" 2>&1
  NEW[$b]=$(git rev-parse HEAD)
  tag=$b-$DATE
  if git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null; then
    tag=$b-$DATE-$(git rev-parse --short=10 HEAD)
  fi
  git tag -f -a "$tag" -m "$b rebased on $what" HEAD
  git push -q origin "refs/tags/$tag" >>"$log" 2>&1
  echo "$b: rebased onto $what, checks pass, pushed and tagged $tag" | tee -a "$log"
done
git checkout -q --detach "$UPSTREAM"
exit $status
