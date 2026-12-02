#!/usr/bin/env bash
# Builds the crypto lab APK without Gradle: javac -> d8 -> aapt2 -> zipalign -> apksigner.
# Usage: tools/dast-lab-app/build.sh [output.apk]
# Needs: a JDK, and ANDROID_HOME (default ~/Android/Sdk) with a platform and build-tools installed.
# The signing key is a throwaway made in the build folder; the APK is for test devices only.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
BT="$(ls -d "$SDK"/build-tools/*/ | sort -V | tail -1)"
PLATFORM="$(ls -d "$SDK"/platforms/android-*/ | sort -V | head -1)"
ANDROID_JAR="$PLATFORM/android.jar"
OUT="${1:-$HERE/build/malimite-crypto-lab.apk}"
WORK="$HERE/build"

rm -rf "$WORK/classes" "$WORK/dex" "$WORK/unsigned.apk" "$WORK/aligned.apk"
mkdir -p "$WORK/classes" "$WORK/dex" "$(dirname "$OUT")"

javac --release 11 -classpath "$ANDROID_JAR" -d "$WORK/classes" $(find "$HERE/src" -name '*.java')
"$BT/d8" --min-api 24 --lib "$ANDROID_JAR" --output "$WORK/dex" $(find "$WORK/classes" -name '*.class')
"$BT/aapt2" link -o "$WORK/unsigned.apk" --manifest "$HERE/AndroidManifest.xml" -I "$ANDROID_JAR" \
  --min-sdk-version 24 --target-sdk-version 33
(cd "$WORK/dex" && zip -q -j "$WORK/unsigned.apk" classes.dex)
"$BT/zipalign" -f -p 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"

KS="$WORK/lab.keystore"
[ -f "$KS" ] || keytool -genkeypair -keystore "$KS" -storepass labpass -keypass labpass -alias lab \
  -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=Malimite Lab" >/dev/null 2>&1
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:labpass --key-pass pass:labpass --out "$OUT" "$WORK/aligned.apk"
"$BT/apksigner" verify "$OUT"
echo "wrote $OUT"
