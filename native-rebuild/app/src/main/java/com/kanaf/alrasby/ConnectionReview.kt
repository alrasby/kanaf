package com.kanaf.alrasby

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag

/** A snapshot of the default connection as reported by Android. */
@Composable
internal fun ConnectionReview(arabic: Boolean, ink: Color, secondary: Color) {
    val context = LocalContext.current
    var snapshot by remember { mutableStateOf<KanafMessage?>(null) }
    fun tr(ar: String, en: String) = if (arabic) ar else en
    Text(tr("مراجعة الاتصال", "Connection review"), color = ink,
        style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag("connection_review"))
    OutlinedButton(onClick = { snapshot = connectionSnapshot(context) },
        modifier = Modifier.fillMaxWidth().testTag("review_current_connection")) {
        Text(tr("مراجعة الاتصال الحالي", "Review current connection"))
    }
    snapshot?.let {
        Text(tr(it.ar, it.en), color = secondary, style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.testTag("connection_review_result"))
    }
}

private fun connectionSnapshot(context: Context): KanafMessage {
    val manager = context.getSystemService(ConnectivityManager::class.java)
    val caps = runCatching { manager.getNetworkCapabilities(manager.activeNetwork) }.getOrNull()
        ?: return KanafMessage("تعذّر الحصول على حالة اتصال نشط.", "No active connection status was available.")
    val transport = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> KanafMessage("اتصال عبر VPN", "VPN connection")
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> KanafMessage("اتصال Wi‑Fi", "Wi-Fi connection")
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> KanafMessage("بيانات الهاتف", "Mobile data")
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> KanafMessage("اتصال سلكي", "Wired connection")
        else -> KanafMessage("نوع اتصال آخر", "Other connection")
    }
    val reachability = when {
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) ->
            KanafMessage("أندرويد رصد بوابة تسجيل دخول. تحقّق من اسم الشبكة قبل إدخال بياناتك.",
                "Android detected a sign-in portal. Check the network name before entering credentials.")
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ->
            KanafMessage("أندرويد تحقّق من الوصول إلى الإنترنت.", "Android verified internet access.")
        else -> KanafMessage("لم يؤكد أندرويد الوصول إلى الإنترنت.", "Android has not verified internet access.")
    }
    return KanafMessage.combine(listOf(transport, reachability))
}
