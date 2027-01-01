#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"

# Prefer newest installed compile SDK (android-37.0 -> 36 -> 35 -> 34) while targeting --min-api 26.
ANDROID_JAR=""
for api in android-37.0 android-37 android-36 android-35 android-34; do
  if [ -f "$SDK/platforms/$api/android.jar" ]; then
    ANDROID_JAR="$SDK/platforms/$api/android.jar"
    break
  fi
done
if [ -z "$ANDROID_JAR" ]; then
  echo "error: no android.jar found under $SDK/platforms" >&2
  exit 1
fi

D8=""
for bt in 36.0.0 35.0.0 34.0.0; do
  if [ -x "$SDK/build-tools/$bt/d8" ]; then
    D8="$SDK/build-tools/$bt/d8"
    break
  fi
done
if [ -z "$D8" ]; then
  echo "error: no d8 found under $SDK/build-tools" >&2
  exit 1
fi

JAVAC="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
OUT_DIR="$ROOT/build"
CLASSES_DIR="$OUT_DIR/classes"

rm -rf "$CLASSES_DIR"
mkdir -p "$CLASSES_DIR" "$ROOT/../crates/papz-mobile-adb/assets"

"$JAVAC" --release 11 \
  -cp "$ANDROID_JAR" \
  -d "$CLASSES_DIR" \
  "$ROOT/src/com/gtfostudios/papzhelper"/*.java

"$D8" --min-api 26 --output "$OUT_DIR" "$CLASSES_DIR"/com/gtfostudios/papzhelper/*.class
cp "$OUT_DIR/classes.dex" "$ROOT/../crates/papz-mobile-adb/assets/papz-helper.dex"
ls -lh "$ROOT/../crates/papz-mobile-adb/assets/papz-helper.dex"
