#!/bin/sh
# Makes the fonts in assets/fonts smaller: scripts/fonts.sh NEXT.ttf MONO.ttf PHOSPHOR.ttf
# Needs fonttools. The first two are the variable fonts from github.com/google/fonts, the third is Phosphor 2.1.1.
# A character that is not kept here comes from the system's fonts.
set -eu
out=$(cd "$(dirname "$0")/../assets/fonts" && pwd)
text=U+0020-007E,U+00A0-017F,U+2010-2015,U+2018-201E,U+2020-2022,U+2026,U+2030,U+2039,U+203A,U+20AC,U+2122,U+2212,U+2264,U+2265
# Every icon named in src/gui/theme.rs.
icons=$(grep -o "u{e[0-9a-f]*}" "$(dirname "$0")/../src/gui/theme.rs" | tr -d 'u{}' | sort -u | sed 's/^/U+/' | paste -sd,)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fonttools varLib.instancer "$1" wght=400:650 -o "$tmp/ui.ttf" -q
fonttools varLib.instancer "$2" wght=400 -o "$tmp/mono.ttf" -q
pyftsubset "$tmp/ui.ttf" --unicodes="$text" --layout-features=kern,ccmp,locl,mark --no-hinting --output-file="$out/ui.ttf"
pyftsubset "$tmp/mono.ttf" --unicodes="$text" --layout-features=ccmp,locl,mark --no-hinting --output-file="$out/mono.ttf"
pyftsubset "$3" --unicodes="$icons" --layout-features= --no-hinting --desubroutinize --output-file="$out/icons.ttf"
ls -l "$out"
