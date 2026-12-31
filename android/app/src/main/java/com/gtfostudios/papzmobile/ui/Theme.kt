package com.gtfostudios.papzmobile.ui

import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.graphics.Color

/**
 * Papz Mobile — Tactical M3 dark palette derived from Stitch Option B (Security Console)
 * with strictly zero brown/yellow accents: slate-obsidian surfaces, 1dp hairlines,
 * electric cyan primary/approval states, emerald active indicators, and deep crimson Kill Switch.
 */
object PapzColors {
    val SurfaceObsidian = Color(0xFF0F1418)
    val SurfaceLowest = Color(0xFF0A0F12)
    val SurfaceLow = Color(0xFF171C20)
    val SurfaceMid = Color(0xFF1B2024)
    val SurfaceHigh = Color(0xFF252B2E)
    val SurfaceHighest = Color(0xFF303539)

    val Hairline = Color(0xFF2B343A)
    val OutlineStrong = Color(0xFF3E484F)

    val PrimaryCyan = Color(0xFF8ED5FF)
    val PrimaryCyanBright = Color(0xFF38BDF8)
    val OnPrimaryDark = Color(0xFF00354A)
    val SecondaryContainer = Color(0xFF214B61)
    val OnSecondaryContainer = Color(0xFFC4E7FF)

    val SuccessEmerald = Color(0xFF34D399)
    val SuccessContainer = Color(0xFF064E3B)
    val OnSuccessContainer = Color(0xFFA7F3D0)

    val DangerContainer = Color(0xFF93000A)
    val OnDangerContainer = Color(0xFFFFDAD6)
    val DangerSoft = Color(0xFFFFB4AB)

    val TextPrimary = Color(0xFFDEE3E8)
    val TextMuted = Color(0xFF94A3B0)
}

val PapzDarkColorScheme = darkColorScheme(
    primary = PapzColors.PrimaryCyan,
    onPrimary = PapzColors.OnPrimaryDark,
    primaryContainer = PapzColors.PrimaryCyanBright,
    onPrimaryContainer = PapzColors.OnPrimaryDark,
    secondary = Color(0xFFA4CCE6),
    onSecondary = Color(0xFF023449),
    secondaryContainer = PapzColors.SecondaryContainer,
    onSecondaryContainer = PapzColors.OnSecondaryContainer,
    error = PapzColors.DangerSoft,
    onError = Color(0xFF690005),
    errorContainer = PapzColors.DangerContainer,
    onErrorContainer = PapzColors.OnDangerContainer,
    background = PapzColors.SurfaceObsidian,
    onBackground = PapzColors.TextPrimary,
    surface = PapzColors.SurfaceObsidian,
    onSurface = PapzColors.TextPrimary,
    surfaceVariant = PapzColors.SurfaceLow,
    onSurfaceVariant = PapzColors.TextMuted,
    outline = PapzColors.OutlineStrong,
    outlineVariant = PapzColors.Hairline,
)
