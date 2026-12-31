package com.gtfostudios.papzmobile.ui.zinc

import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.graphics.Color

/**
 * Mobile Dark Zinc — Reusable OLED pitch-black & shadcn/ui-aligned Jetpack Compose color tokens.
 *
 * Strictly neutral Zinc surfaces (zero blue-slate tint, zero brown/yellow/amber):
 * - Pitch-black `#000000` canvas
 * - `#121214` grouped inset cards with `1dp` `#242428` borders and `#1F1F23` inset row dividers
 * - `#2563EB` / `#3B82F6` electric blue primary actions & switches
 * - `#4ADE80` emerald active indicators
 * - `#DC2626` / `#F04A4A` red reserved exclusively for destructive & emergency controls
 */
object ZincColors {
    val Canvas = Color(0xFF000000)
    val Surface = Color(0xFF09090B)
    val Card = Color(0xFF121214)
    val Control = Color(0xFF1A1A1E)
    val ButtonNeutral = Color(0xFF1E1E22)
    val SwitchOffTrack = Color(0xFF2A2A30)

    val BorderCard = Color(0xFF242428)
    val BorderDivider = Color(0xFF1F1F23)
    val BorderHighlight = Color(0xFF3B82F6)

    val TextPrimary = Color(0xFFF4F4F5)
    val TextSecondary = Color(0xFFA1A1AA)
    val TextMuted = Color(0xFF8E8E93)

    val PrimaryBlue = Color(0xFF2563EB)
    val AccentBlue = Color(0xFF3B82F6)
    val OnPrimary = Color(0xFFFFFFFF)

    val SuccessEmerald = Color(0xFF4ADE80)
    val SuccessPillBg = Color(0xFF121F17)

    val DestructiveRed = Color(0xFFDC2626)
    val DestructiveText = Color(0xFFF04A4A)
    val OnDestructive = Color(0xFFFFFFFF)
}

val ZincDarkColorScheme = darkColorScheme(
    primary = ZincColors.PrimaryBlue,
    onPrimary = ZincColors.OnPrimary,
    primaryContainer = ZincColors.AccentBlue,
    onPrimaryContainer = ZincColors.OnPrimary,
    secondary = ZincColors.TextSecondary,
    onSecondary = ZincColors.Surface,
    secondaryContainer = ZincColors.ButtonNeutral,
    onSecondaryContainer = ZincColors.TextPrimary,
    error = ZincColors.DestructiveText,
    onError = ZincColors.OnDestructive,
    errorContainer = ZincColors.DestructiveRed,
    onErrorContainer = ZincColors.OnDestructive,
    background = ZincColors.Canvas,
    onBackground = ZincColors.TextPrimary,
    surface = ZincColors.Canvas,
    onSurface = ZincColors.TextPrimary,
    surfaceVariant = ZincColors.Card,
    onSurfaceVariant = ZincColors.TextSecondary,
    outline = ZincColors.BorderCard,
    outlineVariant = ZincColors.BorderDivider,
)
