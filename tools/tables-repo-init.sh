#!/usr/bin/env bash
# The shared tables repository, made ready in a new folder: the template of
# packaging/tables-repo with a first commit. Nothing is created on GitHub and
# nothing is pushed; the last lines say how the owner does that.
#
#   tools/tables-repo-init.sh DEST [--author "Name <mail>"]
set -euo pipefail
cd "$(dirname "$0")/.."
dest="${1:?usage: tools/tables-repo-init.sh DEST [--author \"Name <mail>\"]}"
author=""
[ "${2:-}" = "--author" ] && author="${3:?--author needs \"Name <mail>\"}"
[ -e "$dest" ] && { echo "tables-repo-init: $dest exists already" >&2; exit 1; }
mkdir -p "$dest"
cp -a packaging/tables-repo/. "$dest"/
if [ -n "$author" ]; then
    name="${author%% <*}"; mail="${author##*<}"; mail="${mail%>}"
    git -C "$dest" init -q -b main
    git -C "$dest" add -A
    git -C "$dest" -c user.name="$name" -c user.email="$mail" commit -q -m "The shared tables list: its README, checks and an empty list"
fi
echo "tables-repo-init: the repository is in $dest ($(find "$dest" -type f -not -path '*/.git/*' | wc -l) files)"
echo "To publish it (the owner's step):"
echo "  gh repo create wolfyrion/Wolf-CE-tables --public --description 'Cheat tables for Wolf CE, shared by their authors' --source '$dest' --push"
echo "  then on GitHub: Settings > General > Features: Discussions on; Settings > Actions: require approval for first-time contributors"
