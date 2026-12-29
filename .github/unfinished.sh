#!/bin/sh
# unfinished.sh - a release job that was stopped may leave a tag with no release, and the next one would
# find nothing new. Takes such a tag away again, so that it is made once more. Only the last one, only if
# this job made it, and only if GitHub does say what is published.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
set -eu
tag=$(python3 .github/release.py tag)
all=$(gh api --paginate "repos/$GH_REPO/releases" --jq '.[] | "\(.draft) \(.tag_name) \(.id)"')
echo "$all" | grep -q '^false v' || {
    echo "no release at all? Nothing is touched"
    exit 1
}
if echo "$all" | grep -q "^false $tag "; then
    exit 0
fi
if [ "$(git log -1 --format="%an: %s" "$tag")" != "github-actions[bot]: qupdate ${tag#v}" ]; then
    echo "::warning::$tag has no release, and wasn't made here: it stays"
    exit 0
fi
echo "::warning::$tag was never published: once more"
echo "$all" | sed -n "s/^true $tag //p" | while read -r id; do
    gh api -X DELETE "repos/$GH_REPO/releases/$id"
done
gh auth setup-git
git push origin ":refs/tags/$tag"
git tag -d "$tag"
