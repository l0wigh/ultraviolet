#!/bin/sh
# Sondes réelles : formes exactes des sorties rizin utiles à la parité.
BIN=${BIN:-/bins/ls-rz}
probe() {
  label="$1"; shift
  echo "===== $label ====="
  rizin -q0 -B 0x400000 -c 'aaa' "$@" "$BIN" 2>&1 | tr -d '\000' | head -c 900
  echo
}
echo "===== iij (imports) ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'iij' "$BIN" 2>&1 | tr -d '\000' | head -c 600; echo
echo "===== iEj (exports) ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'iEj' "$BIN" 2>&1 | tr -d '\000' | head -c 400; echo
echo "===== iSSj (segments) ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'iSSj' "$BIN" 2>&1 | tr -d '\000' | head -c 800; echo
echo "===== iSj (sections) ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'iSj' "$BIN" 2>&1 | tr -d '\000' | head -c 800; echo
echo "===== isj (symboles) ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'isj' "$BIN" 2>&1 | tr -d '\000' | head -c 500; echo
echo "===== axtj @ main ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'axtj @ 0x406aa0' "$BIN" 2>&1 | tr -d '\000' | head -c 300; echo
echo "===== ij (info) ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'ij' "$BIN" 2>&1 | tr -d '\000' | head -c 500; echo
