#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Run the ProVerif models and FAIL unless
#   - every security query is proven ("... is true"), and
#   - every non-vacuity query on a `sanity_*` event is REACHABLE
#     ("not event(sanity_...) is false").
# A query that ProVerif "cannot prove" fails the check, and so does a model in
# which a role silently stops reaching its acceptance point (VV-04).
#
# Usage: formal/check.sh [model.pv ...]   (default: every formal/*.pv)
# Set PROVERIF to override the command, e.g. PROVERIF="docker run --rm -i img proverif".
set -euo pipefail

cd "$(dirname "$0")"
models=("$@")
[ ${#models[@]} -eq 0 ] && models=(*.pv)
PROVERIF=${PROVERIF:-proverif}

status=0
for m in "${models[@]}"; do
    echo "== ${m}"
    if [[ "$PROVERIF" == docker* ]]; then
        out=$($PROVERIF sh -c 'cat > /tmp/m.pv; proverif /tmp/m.pv' < "$m" 2>&1) || true
    else
        out=$($PROVERIF "$m" 2>&1) || true
    fi
    results=$(grep '^RESULT' <<<"$out" || true)
    if [ -z "$results" ]; then
        echo "  FAIL: no results (ProVerif error?)"
        grep -iE 'error' <<<"$out" | head -5 | sed 's/^/  /'
        status=1
        continue
    fi
    while IFS= read -r line; do
        if [[ "$line" == *sanity_* ]]; then
            [[ "$line" == *" is false." ]] && ok=1 || ok=0
        else
            [[ "$line" == *" is true." ]] && ok=1 || ok=0
        fi
        if [ "$ok" -eq 1 ]; then echo "  ok   ${line#RESULT }"; else echo "  FAIL ${line#RESULT }"; status=1; fi
    done <<<"$results"
done
exit $status
