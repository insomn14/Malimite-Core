#!/usr/bin/env bash
# Builds the Java bridge bundle that the runner prepends to every Frida 17 session.
# Frida 17 no longer exposes `Java` as a global, so the bridge (frida-java-bridge) must ship inside
# the script. The versions are pinned; the output is not committed to the repository.
#
# Usage: runner/tools/build-java-bridge.sh [output-file]
# Requires: node and npm. Output defaults to ./java-bridge.js in the current directory.
set -euo pipefail

BRIDGE_VERSION="7.1.0"
COMPILE_VERSION="19.1.0"
OUT="${1:-$PWD/java-bridge.js}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/entry.js" <<'EOF'
import Java from "frida-java-bridge";

globalThis.Java = Java;
EOF

npm --prefix "$WORK" install --silent "frida-java-bridge@$BRIDGE_VERSION" "frida-compile@$COMPILE_VERSION"

# frida-java-bridge 7.1.0 calls GetFieldID(cls, 'x', 'Z') in ensureClassInitialized() for every wrapped
# class (frida/frida-java-bridge#422). Under Android 16 QPR1+ / 17 ART (com.android.art >= 361153460),
# FinishArrayClassSetup gives array classes a non-null empty ifields_ array while dex_cache_ stays null,
# so FindInstanceField dereferences 0x10 (SIGSEGV) on e.g. StackTraceElement[]. Array classes have no
# static initializer anyway, so skip ensureClassInitialized when the class descriptor starts with '['.
python3 - "$WORK/node_modules/frida-java-bridge/lib/class-factory.js" <<'EOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text(encoding="utf-8")
old = "      ensureClassInitialized(env, classHandle);"
new = "      if (name[0] !== '[') {\n        ensureClassInitialized(env, classHandle);\n      }"
if new not in text:
    assert text.count(old) == 1, f"expected 1 ensureClassInitialized call in {p}, found {text.count(old)}"
    p.write_text(text.replace(old, new, 1), encoding="utf-8")
EOF

(cd "$WORK" && ./node_modules/.bin/frida-compile entry.js -o bundle.js >/dev/null)

# frida-compile prints a banner and appends a source map after a ✄ separator. Keep only the code.
python3 - "$WORK/bundle.js" "$OUT" <<'EOF'
import sys
src, out = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
start = text.index("var ") if "var " in text else 0
end = text.rindex("✄") if "✄" in text else len(text)
open(out, "w", encoding="utf-8").write(text[start:end])
EOF

node --check "$OUT"
echo "wrote $OUT (frida-java-bridge $BRIDGE_VERSION, frida-compile $COMPILE_VERSION)"
