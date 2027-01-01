package com.gtfostudios.papzmobile

import android.content.Context

/** Release no-op stub so production and Play builds ship zero bytes of `:papz-bridge`. */
object PapzDebugBridgeHook {
    fun init(@Suppress("UNUSED_PARAMETER") context: Context) = Unit
}
