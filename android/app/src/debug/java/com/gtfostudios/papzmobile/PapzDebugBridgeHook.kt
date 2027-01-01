package com.gtfostudios.papzmobile

import android.content.Context
import com.gtfostudios.papz.bridge.PapzBridgeRegistry
import com.gtfostudios.papzmobile.service.CompanionState
import org.json.JSONObject

/**
 * Debug-only Compose QA bridge hook registering non-secret app mode and JNI diagnostics with
 * `:papz-bridge`. Never compiled into release or Play Store builds.
 */
object PapzDebugBridgeHook {
    fun init(@Suppress("UNUSED_PARAMETER") context: Context) {
        PapzBridgeRegistry.registerStateProvider("papz_companion") {
            val st = CompanionState.snapshot()
            JSONObject().apply {
                put("app_mode", st.appMode.wire)
                put("running", st.running)
                put("paused", st.paused)
                put("local_test_active", st.localTestActive)
                put("require_lease", st.requireLease)
                put("paired_hosts_count", st.pairedHosts.size)
                put("managed_targets_count", st.managedTargets.size)
                put("allowed_cidrs_count", st.allowedCidrs.size)
                put("jni_loaded", st.rustEngineLoaded)
                put("jni_status", st.rustEngineInfo)
                put("jni_version", st.rustEngineVersion)
                put("jni_abi_contract", st.rustEngineAbi)
                if (!st.rustEngineError.isNullOrBlank()) {
                    put("jni_error", st.rustEngineError)
                }
            }.toString()
        }
    }
}
