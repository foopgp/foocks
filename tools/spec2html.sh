#!/bin/bash
# spec2html.sh - SPEC.md as the page foocksd serves (spec.html): its
# sections anchored by number (spec.html#5.3), every "§ N" a link to its
# section. With cmark-gfm, or pandoc when it is not there.
#
# Usage: spec2html.sh SPEC.md OUT.html
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

in=$1 out=$2

if command -v cmark-gfm >/dev/null ; then
    body=$(cmark-gfm --extension table --extension autolink --extension strikethrough --to html "$in")
elif command -v pandoc >/dev/null ; then
    body=$(pandoc --from gfm --to html "$in")
else
    printf "spec2html.sh: Error: neither cmark-gfm nor pandoc\n" >&2
    exit 1
fi

# Headings "N." / "N.N" get their number as id; "§ N.N" links to its
# section when there is one -- not "[draft] § N", "RFC N § N" nor "§ N
# of the draft", another document's.
body=$(perl -0777 -pe '
    s{<h([23])[^>]*>(\d+(?:\.\d+)*)(\.?\s)}{<h$1 id="$2">$2$3}g;
    my %id = map { $_ => 1 } m{<h[23] id="([^"]+)"}g;
    s{((?:\]|RFC \d+)\s*(?:<[^>]*>)?\s*)?§(\s|&nbsp;)(\d+(?:\.\d+)*)(?!\d|\.\d| of)}
     {defined $1 || !$id{$3} ? "$1§$2$3" : "<a href=\"#$3\">§ $3</a>"}ge;
' <<< "$body")

{
    cat <<'HEAD'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="/favicon.ico" type="image/x-icon">
<link rel="stylesheet" href="/foocks.css">
<style>
  h2[id]:target, h3[id]:target { background: var(--card); border-radius: 4px; }
  code          { white-space: pre-wrap; }
  pre code      { white-space: pre; }
</style>
<title>foocks — specification</title>
</head>
<body>
<div class="container">
HEAD
    printf '%s\n' "$body"
    cat <<'FOOT'
</div>
<script src="/foocks.js"></script>
</body>
</html>
FOOT
} > "$out"
