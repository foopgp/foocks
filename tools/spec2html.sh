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
<link rel="stylesheet" href="/javascript/milligram/milligram.min.css">
<style>
  body          { font-size: 1.5em; line-height: 1.5; }
  .container    { max-width: 90rem; padding: 0 2rem; }
  h1            { font-size: 2.6rem; margin-top: 1.5rem; }
  h2            { font-size: 2rem; margin-top: 2.5rem; }
  h3            { font-size: 1.6rem; margin-top: 1.8rem; }
  h2[id]:target, h3[id]:target { background: #f4eefa; }
  table         { display: block; overflow-x: auto; }
  pre           { overflow-x: auto; }
  code          { white-space: pre-wrap; }
  pre code      { white-space: pre; }
  .site-footer  { margin: 2.5rem 0 1rem; padding-top: 1rem; border-top: 1px solid #ddd;
                  text-align: center; font-size: .85em; }
  .site-footer a, .site-footer span { margin: 0 .35em; }
  .site-footer .here { opacity: .55; }
  @media (max-width: 600px) { body { font-size: 1.4em; } .container { padding: 0 1rem; } }
</style>
<title>foocks — specification</title>
</head>
<body>
<div class="container">
HEAD
    printf '%s\n' "$body"
    cat <<'FOOT'
<footer class="site-footer">
  <a href="/">🏠 Home</a>·
  <a href="/pks/">🔍 Search</a>·
  <a href="/faq.html">❓ FAQ</a>·
  <span class="here">📄 Specification</span>
</footer>
</div>
</body>
</html>
FOOT
} > "$out"
