#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
ANDROID_JAR="$SDK/platforms/android-35/android.jar"
D8="$SDK/build-tools/35.0.0/d8"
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
