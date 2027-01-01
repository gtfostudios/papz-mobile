package com.gtfostudios.papzmobile.ui.zinc

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Reusable Mobile Dark Zinc primitives (zero app-specific coupling).
 * Designed as a clean drop-in template across Compose Android apps.
 */

@Composable
fun ZincCircleIconButton(
    icon: ImageVector,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    tint: Color = ZincColors.TextPrimary,
) {
    // 48dp accessibility touch target housing the crisp 38dp visual circle per Mobile Dark Zinc.
    Box(
        modifier = modifier
            .size(48.dp)
            .clip(CircleShape)
            .semantics(mergeDescendants = true) {
                this.contentDescription = contentDescription
            }
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            shape = CircleShape,
            color = if (enabled) ZincColors.Control else ZincColors.Control.copy(alpha = 0.5f),
            border = BorderStroke(1.dp, ZincColors.BorderCard),
            tonalElevation = 0.dp,
            shadowElevation = 0.dp,
            modifier = Modifier.size(38.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (enabled) tint else ZincColors.TextMuted,
                    modifier = Modifier.size(19.dp),
                )
            }
        }
    }
}

@Composable
fun ZincSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    trailing: (@Composable RowScope.() -> Unit)? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Medium,
            color = ZincColors.TextMuted,
            maxLines = 1,
        )
        if (trailing != null) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                content = trailing,
            )
        }
    }
}

@Composable
fun ZincGroupedCard(
    modifier: Modifier = Modifier,
    borderColor: Color = ZincColors.BorderCard,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = ZincColors.Card,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Column(modifier = Modifier.fillMaxWidth(), content = content)
    }
}

@Composable
fun ZincInsetDivider(modifier: Modifier = Modifier) {
    HorizontalDivider(
        modifier = modifier.padding(horizontal = 16.dp),
        thickness = 1.dp,
        color = ZincColors.BorderDivider,
    )
}

@Composable
fun ZincStatusDot(color: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .size(8.dp)
            .clip(CircleShape)
            .background(color),
    )
}

@Composable
fun ZincRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    subtitleMonospace: Boolean = false,
    leadingIcon: ImageVector? = null,
    leadingIconTint: Color = ZincColors.TextSecondary,
    leadingDotColor: Color? = null,
    trailingText: String? = null,
    trailingTextColor: Color = ZincColors.TextMuted,
    trailingMonospace: Boolean = false,
    trailingTabular: Boolean = false,
    showChevron: Boolean = false,
    destructive: Boolean = false,
    trailingContent: (@Composable RowScope.() -> Unit)? = null,
    onClick: (() -> Unit)? = null,
) {
    val rowMod = if (onClick != null) {
        modifier.fillMaxWidth().clickable(onClick = onClick)
    } else {
        modifier.fillMaxWidth()
    }
    Row(
        modifier = rowMod.padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (leadingDotColor != null) {
            ZincStatusDot(color = leadingDotColor)
            Spacer(Modifier.width(12.dp))
        } else if (leadingIcon != null) {
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = if (destructive) ZincColors.DestructiveText else leadingIconTint,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(14.dp))
        }

        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Medium,
                color = if (destructive) ZincColors.DestructiveText else ZincColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = if (subtitleMonospace) ZincCodeFamily else ZincSansFamily,
                    color = ZincColors.TextMuted,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (!trailingText.isNullOrBlank()) {
            Spacer(Modifier.width(8.dp))
            val baseTrailingStyle = MaterialTheme.typography.bodySmall
            Text(
                text = trailingText,
                style = if (!trailingMonospace && trailingTabular) baseTrailingStyle.withTabularNumbers() else baseTrailingStyle,
                fontFamily = if (trailingMonospace) ZincCodeFamily else ZincSansFamily,
                color = trailingTextColor,
                maxLines = 1,
            )
        }
        if (trailingContent != null) {
            Spacer(Modifier.width(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically, content = trailingContent)
        }
        if (showChevron) {
            Spacer(Modifier.width(4.dp))
            Icon(
                imageVector = Icons.Outlined.ChevronRight,
                contentDescription = null,
                tint = ZincColors.TextMuted,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
fun ZincValueRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    monospace: Boolean = true,
    tabular: Boolean = false,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 13.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = ZincColors.TextMuted,
            maxLines = 1,
        )
        Spacer(Modifier.width(12.dp))
        val baseValueStyle = MaterialTheme.typography.bodyMedium
        Text(
            text = value,
            style = if (!monospace && tabular) baseValueStyle.withTabularNumbers() else baseValueStyle,
            fontFamily = if (monospace) ZincCodeFamily else ZincSansFamily,
            fontWeight = FontWeight.Medium,
            color = ZincColors.TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun ZincToggleRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    description: String? = null,
    enabled: Boolean = true,
    switchTestTag: String? = null,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Medium,
                color = ZincColors.TextPrimary,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(12.dp))
            val switchModifier = Modifier
                .semantics { contentDescription = title }
                .let { base -> if (switchTestTag != null) base.testTag(switchTestTag) else base }
            Switch(
                checked = checked,
                onCheckedChange = onCheckedChange,
                enabled = enabled,
                modifier = switchModifier,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = Color.White,
                    checkedTrackColor = ZincColors.AccentBlue,
                    checkedBorderColor = Color.Transparent,
                    uncheckedThumbColor = ZincColors.TextSecondary,
                    uncheckedTrackColor = ZincColors.SwitchOffTrack,
                    uncheckedBorderColor = ZincColors.BorderCard,
                ),
            )
        }
        if (!description.isNullOrBlank()) {
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = ZincColors.TextMuted,
            )
        }
    }
}

/**
 * Reusable high-contrast QR Pairing Card (Mobile Dark Zinc standard).
 */
@Composable
fun ZincQrPairCard(
    title: String,
    statusRight: String,
    statusHighlight: Boolean,
    qrBitmap: ImageBitmap?,
    codeSpaced: String?,
    onGenerate: () -> Unit,
    onCopyCli: () -> Unit,
    onCopyLink: () -> Unit,
    onCancel: () -> Unit,
    canCopyLink: Boolean,
) {
    ZincGroupedCard {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = ZincColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = statusRight,
                    style = MaterialTheme.typography.labelSmall.withTabularNumbers(),
                    fontFamily = ZincSansFamily,
                    color = if (statusHighlight) ZincColors.AccentBlue else ZincColors.TextMuted,
                    maxLines = 1,
                    softWrap = false,
                )
            }

            if (codeSpaced != null) {
                if (qrBitmap != null) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(16.dp))
                            .background(Color.White)
                            .padding(12.dp),
                    ) {
                        Image(
                            bitmap = qrBitmap,
                            contentDescription = "TLS-pinned pairing QR code",
                            modifier = Modifier.size(180.dp),
                        )
                    }
                }

                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = "6-Digit Pairing Code",
                        style = MaterialTheme.typography.labelSmall,
                        color = ZincColors.TextMuted,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = codeSpaced,
                        fontSize = 32.sp,
                        letterSpacing = 4.sp,
                        fontFamily = ZincCodeFamily,
                        fontWeight = FontWeight.Bold,
                        color = ZincColors.AccentBlue,
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = onCopyCli,
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, ZincColors.BorderCard),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = ZincColors.ButtonNeutral,
                            contentColor = ZincColors.TextPrimary,
                        ),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 12.dp),
                        modifier = Modifier.weight(1f).height(48.dp).testTag("btn_qr_copy_cli"),
                    ) {
                        Icon(Icons.Outlined.Terminal, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Copy CLI", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }

                    Button(
                        enabled = canCopyLink,
                        onClick = onCopyLink,
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ZincColors.PrimaryBlue,
                            contentColor = ZincColors.OnPrimary,
                        ),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 12.dp),
                        modifier = Modifier.weight(1f).height(48.dp).testTag("btn_qr_copy_link"),
                    ) {
                        Icon(Icons.Outlined.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Copy Link", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }

                TextButton(
                    onClick = onCancel,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    modifier = Modifier.testTag("btn_qr_cancel"),
                ) {
                    Text(
                        text = "Cancel Code",
                        style = MaterialTheme.typography.labelLarge,
                        color = ZincColors.TextMuted,
                    )
                }
            } else {
                Text(
                    text = "Generate a one-time 6-digit code and TLS-pinned QR code to pair a computer CLI or personal Controller phone.",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextMuted,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = onGenerate,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.PrimaryBlue,
                        contentColor = ZincColors.OnPrimary,
                    ),
                    modifier = Modifier.fillMaxWidth().height(48.dp).testTag("btn_qr_generate"),
                ) {
                    Text("Generate 6-Digit Pairing Code", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}
