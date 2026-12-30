#!/bin/sh
# no_mac.sh RUN ATTEMPT - the tests on a Mac didn't pass: is it only that GitHub had none? Then 0. GitHub shows
# such a job as cancelled, but ends the run as failed; only its note on the job tells it from one that was stopped.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
set -eu
job=$(gh api --paginate "repos/$GH_REPO/actions/runs/$1/attempts/$2/jobs" \
    --jq '.jobs[] | select(.name == "macos") | "\(.id) \(.conclusion) \(.steps | length)"')
if [ "${job#* }" = "cancelled 0" ] &&
    note=$(gh api "repos/$GH_REPO/check-runs/${job%% *}/annotations" --jq '.[].message') &&
    echo "$note" | grep -q "^The job was not acquired by Runner"; then
    echo "::warning::no tests on a Mac: GitHub had none"
    exit 0
fi
echo "::error::the tests on a Mac didn't pass (${job:-no such job}): nothing is published"
exit 1
