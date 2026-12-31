package com.gtfostudios.papzmobile.ui.zinc

import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.gtfostudios.papzmobile.R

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

/**
 * Mobile Dark Zinc typography built on bundled offline variable fonts:
 * - Google Sans Flex v6.000 (SIL OFL-1.1, axes: opsz 1..144, wdth 25..151, wght 1..1000, ROND 0..100, slnt -10..0, SPAC 0..100)
 * - Google Sans Code v7.001 (SIL OFL-1.1, axes: wght 300..800, MONO 0..1)
 *
 * Upstream Google Sans Flex v5.000+ removed the GRAD axis; only active fvar axes are set.
 * minSdk = 26 guarantees native API 26+ variable font axis support.
 */

/** OpenType tabular numerals feature for aligned timestamps, counts, and version strings in [ZincSansFamily]. */
const val ZincTabularFeature: String = "tnum"

/** Applies tabular (fixed-width) figures to a [TextStyle] without switching to monospace. */
fun TextStyle.withTabularNumbers(): TextStyle = copy(fontFeatureSettings = ZincTabularFeature)

private val ZincVariableWeights = listOf(
    FontWeight.Light,
    FontWeight.Normal,
    FontWeight.Medium,
    FontWeight.SemiBold,
    FontWeight.Bold,
    FontWeight.ExtraBold,
)

/**
 * Builds a Google Sans Flex [FontFamily] pinned to a specific optical size and roundness across
 * standard weights (300..800) so Compose never falls back to synthetic faux-bolding.
 */
@OptIn(ExperimentalTextApi::class)
fun zincSansFamily(
    opticalSizeSp: Float = 16f,
    roundness: Float = 0f,
): FontFamily = FontFamily(
    ZincVariableWeights.map { weight ->
        Font(
            resId = R.font.google_sans_flex,
            weight = weight,
            variationSettings = FontVariation.Settings(
                FontVariation.weight(weight.weight),
                FontVariation.opticalSizing(opticalSizeSp.sp),
                FontVariation.Setting("ROND", roundness),
            ),
        )
    },
)

/** Primary proportional UI font family (Google Sans Flex, body optical size 16sp, architectural ROND=0). */
val ZincSansFamily: FontFamily = zincSansFamily(opticalSizeSp = 16f, roundness = 0f)

private val ZincDisplaySansFamily: FontFamily = zincSansFamily(opticalSizeSp = 40f, roundness = 0f)
private val ZincHeadlineSansFamily: FontFamily = zincSansFamily(opticalSizeSp = 28f, roundness = 0f)
private val ZincTitleSansFamily: FontFamily = zincSansFamily(opticalSizeSp = 18f, roundness = 0f)
private val ZincLabelSansFamily: FontFamily = zincSansFamily(opticalSizeSp = 14f, roundness = 0f)

/**
 * Monospace technical font family (Google Sans Code, MONO=1 across weights 300..800).
 * Use strictly for machine tokens: IPs, ports, TLS pins, pairing codes, CLI commands, serials, and CIDRs.
 */
@OptIn(ExperimentalTextApi::class)
val ZincCodeFamily: FontFamily = FontFamily(
    ZincVariableWeights.map { weight ->
        Font(
            resId = R.font.google_sans_code,
            weight = weight,
            variationSettings = FontVariation.Settings(
                FontVariation.weight(weight.weight),
                FontVariation.Setting("MONO", 1f),
            ),
        )
    },
)

/**
 * Material 3 [Typography] scale tuned for Mobile Dark Zinc with optical-size-matched Google Sans Flex,
 * tight negative tracking on display/headline/title tiers, and crisp high-density line heights.
 */
val ZincTypography: Typography = Typography(
    displayLarge = TextStyle(
        fontFamily = ZincDisplaySansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 57.sp,
        lineHeight = 64.sp,
        letterSpacing = (-0.5).sp,
    ),
    displayMedium = TextStyle(
        fontFamily = ZincDisplaySansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 45.sp,
        lineHeight = 52.sp,
        letterSpacing = (-0.5).sp,
    ),
    displaySmall = TextStyle(
        fontFamily = ZincDisplaySansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 36.sp,
        lineHeight = 44.sp,
        letterSpacing = (-0.4).sp,
    ),
    headlineLarge = TextStyle(
        fontFamily = ZincHeadlineSansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 32.sp,
        lineHeight = 38.sp,
        letterSpacing = (-0.4).sp,
    ),
    headlineMedium = TextStyle(
        fontFamily = ZincHeadlineSansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 34.sp,
        letterSpacing = (-0.35).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = ZincHeadlineSansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.3).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = ZincTitleSansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.25).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = ZincTitleSansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 17.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleSmall = TextStyle(
        fontFamily = ZincTitleSansFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        letterSpacing = (-0.15).sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = ZincSansFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 24.sp,
        letterSpacing = 0.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = ZincSansFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp,
        letterSpacing = 0.sp,
    ),
    bodySmall = TextStyle(
        fontFamily = ZincSansFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.1.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = ZincLabelSansFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.1.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = ZincLabelSansFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 19.sp,
        letterSpacing = 0.15.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = ZincLabelSansFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 18.sp,
        letterSpacing = 0.15.sp,
    ),
)
