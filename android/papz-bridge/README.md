# papz-bridge (Optional Debug-Only Jetpack Compose QA Bridge)

`papz-bridge` is a lightweight, **debug-only** Android library module that lets any Jetpack Compose app expose:

1. **Deterministic UIAutomator resource IDs** (`PapzTestTagsRoot` + `Modifier.papzTag(...)`) so `uiautomator dump` and `papz-mobile` snapshots resolve stable tags instead of fragile coordinates.
2. **Zero-socket QA hooks** (`PapzBridgeRegistry` + `PapzBridgeReceiver`) for synthetic camera frames, PCM audio injection, state dumps, and runtime QA feature flags over local `adb shell am broadcast` ordered broadcasts.

## Play Store & Release Safety

- **Zero bytes in release / Play builds:** add the library strictly via `debugImplementation` and keep a tiny no-op facade in `src/release/` (or `src/play/`) so neither bytecode nor manifest entries ever enter production APKs/AABs.
- **No Play-restricted permissions:** `src/main/AndroidManifest.xml` declares zero permissions and zero exported components.
- **Debug-only receiver:** `PapzBridgeReceiver` is registered exclusively in `src/debug/AndroidManifest.xml` and enforces `ApplicationInfo.FLAG_DEBUGGABLE != 0` at runtime before reading any intent extras.
- **Zero open network ports:** commands arrive over local ADB ordered broadcasts and return deterministic JSON via `resultData`.

## 1. Add `:papz-bridge` to Your Gradle Project

In `settings.gradle.kts`:

```kotlin
include(":papz-bridge")
```

In your app module's `build.gradle.kts`:

```kotlin
dependencies {
    debugImplementation(project(":papz-bridge"))
}
```

## 2. Keep Release Builds 100% Bridge-Free (Debug/Release Facade)

Create a tiny 10-line wrapper in your app's `src/debug/` and `src/release/` source sets so your shared Compose code stays clean while `release` / `play` builds compile with zero bridge dependency:

`app/src/debug/kotlin/com/example/myapp/QaBridgeHooks.kt`:

```kotlin
package com.example.myapp

import androidx.compose.foundation.layout.BoxScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import com.gtfostudios.papz.bridge.PapzBridgeRegistry
import com.gtfostudios.papz.bridge.PapzTestTagsRoot
import com.gtfostudios.papz.bridge.papzTag

@Composable
fun QaRoot(modifier: Modifier = Modifier, content: @Composable BoxScope.() -> Unit) =
    PapzTestTagsRoot(modifier = modifier, content = content)

fun Modifier.qaTag(tag: String): Modifier = papzTag(tag)

fun registerQaBridgeHooks(
    onCameraFrame: (ByteArray) -> Unit,
    onAudioPcm: (ByteArray) -> Unit,
    stateJson: () -> String,
) {
    PapzBridgeRegistry.registerCameraInjector(onCameraFrame)
    PapzBridgeRegistry.registerAudioInjector(onAudioPcm)
    PapzBridgeRegistry.registerStateProvider("app", stateJson)
}
```

`app/src/release/kotlin/com/example/myapp/QaBridgeHooks.kt`:

```kotlin
package com.example.myapp

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier

@Composable
fun QaRoot(modifier: Modifier = Modifier, content: @Composable BoxScope.() -> Unit) =
    Box(modifier = modifier, content = content)

fun Modifier.qaTag(tag: String): Modifier = this

fun registerQaBridgeHooks(
    onCameraFrame: (ByteArray) -> Unit,
    onAudioPcm: (ByteArray) -> Unit,
    stateJson: () -> String,
) = Unit
```

## 3. Wrap Root Content & Tag Interactive Nodes

```kotlin
setContent {
    MyAppTheme {
        QaRoot(modifier = Modifier.fillMaxSize()) {
            Button(
                onClick = onSubmit,
                modifier = Modifier.qaTag("checkout_submit_button"),
            ) {
                Text("Pay Now")
            }
        }
    }
}
```

With `PapzTestTagsRoot`, Compose sets `testTagsAsResourceId = true`, so `checkout_submit_button` appears directly as `resource-id="checkout_submit_button"` in `uiautomator dump` and `papz-mobile` snapshots.

## 4. Invoke Bridge Hooks via `adb shell am broadcast`

Always scope broadcasts with `-p <your.debug.package>` so only the target debug app responds. Android prints the synchronous JSON reply in `data="..."`:

### Ping & Capability Discovery

```bash
adb shell am broadcast \
  -a com.gtfostudios.papz.BRIDGE_CMD \
  -p com.example.myapp.debug \
  --es op ping
```

Example reply:

```json
{"ok":true,"op":"ping","bridge":"papz-compose-bridge","protocol":1,"package":"com.example.myapp.debug","capabilities":{"audio_inject":true,"camera_inject":true,"set_flag":true,"state_dump":true},"state_providers":["app"],"flags_count":0}
```

### Dump App State & QA Flags

```bash
adb shell am broadcast \
  -a com.gtfostudios.papz.BRIDGE_CMD \
  -p com.example.myapp.debug \
  --es op state_dump
```

Optionally filter to a single registered state provider with `--es name app`.

### Set a Runtime QA Flag

```bash
adb shell am broadcast \
  -a com.gtfostudios.papz.BRIDGE_CMD \
  -p com.example.myapp.debug \
  --es op set_flag \
  --es key mock_network \
  --es value offline
```

Read it from app code via `PapzBridgeRegistry.getFlag("mock_network")` or observe updates with `PapzBridgeRegistry.registerFlagListener { key, value -> ... }`.

### Inject a Synthetic Camera Frame

Pass either an on-device file path (recommended for frames > 256 KB to stay under Android's Binder intent limit) or a Base64 string (`data:image/jpeg;base64,...` or raw Base64):

```bash
adb shell am broadcast \
  -a com.gtfostudios.papz.BRIDGE_CMD \
  -p com.example.myapp.debug \
  --es op camera_inject \
  --es data /sdcard/Download/test_qr.jpg \
  --es mimeType image/jpeg
```

### Inject Synthetic Audio (PCM)

Mirrors Flutter's `ext.papz.audio.inject` parameters (`sampleRate`, `channels`, Base64 or file path):

```bash
adb shell am broadcast \
  -a com.gtfostudios.papz.BRIDGE_CMD \
  -p com.example.myapp.debug \
  --es op audio_inject \
  --es data /sdcard/Download/test_voice.pcm \
  --ei sampleRate 16000 \
  --ei channels 1
```
