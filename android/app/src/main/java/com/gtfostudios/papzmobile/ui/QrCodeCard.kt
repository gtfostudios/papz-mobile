package com.gtfostudios.papzmobile.ui

import android.graphics.Bitmap
import android.net.Uri
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

data class PairDeepLink(
    val hostIp: String,
    val port: Int,
    val code: String,
    val fpPrefix: String = "",
) {
    fun toUriString(): String = buildString {
        append("papz-mobile://pair?ip=")
        append(Uri.encode(hostIp))
        append("&port=")
        append(port)
        append("&code=")
        append(Uri.encode(code))
        if (fpPrefix.isNotBlank()) {
            append("&fp=")
            append(Uri.encode(fpPrefix))
        }
    }

    companion object {
        fun parse(raw: String?): PairDeepLink? {
            if (raw.isNullOrBlank()) return null
            val trimmed = raw.trim()
            val uri = runCatching { Uri.parse(trimmed) }.getOrNull() ?: return null
            if (!uri.scheme.equals("papz-mobile", ignoreCase = true)) return null
            if (!uri.host.equals("pair", ignoreCase = true)) return null
            val ip = uri.getQueryParameter("ip")?.trim().orEmpty()
            val port = uri.getQueryParameter("port")?.trim()?.toIntOrNull() ?: 8466
            val code = uri.getQueryParameter("code")?.filter { it.isDigit() }?.take(6).orEmpty()
            val fp = uri.getQueryParameter("fp")?.trim()?.lowercase().orEmpty()
                .filter { it in '0'..'9' || it in 'a'..'f' }
            if (ip.isBlank() || code.length != 6 || port !in 1..65535) return null
            return PairDeepLink(hostIp = ip, port = port, code = code, fpPrefix = fp)
        }
    }
}

object QrCodeRenderer {
    fun render(content: String, sizePx: Int = 512): ImageBitmap? = runCatching {
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8",
        )
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val w = matrix.width
        val h = matrix.height
        val pixels = IntArray(w * h)
        for (y in 0 until h) {
            val rowOffset = y * w
            for (x in 0 until w) {
                pixels[rowOffset + x] = if (matrix.get(x, y)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
            }
        }
        Bitmap.createBitmap(pixels, w, h, Bitmap.Config.ARGB_8888).asImageBitmap()
    }.getOrNull()
}
