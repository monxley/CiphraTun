package app.ciphratun.net

import java.net.HttpURLConnection
import java.net.URL

/** Fetches a subscription URL body (call from Dispatchers.IO). */
object SubscriptionFetcher {

    fun fetch(url: String, timeoutMs: Int = 15000): String {
        val connection = URL(url).openConnection() as HttpURLConnection
        return try {
            connection.connectTimeout = timeoutMs
            connection.readTimeout = timeoutMs
            connection.instanceFollowRedirects = true
            connection.setRequestProperty("User-Agent", "CiphraTun/0.1")
            val code = connection.responseCode
            if (code !in 200..299) {
                throw java.io.IOException("subscription server answered HTTP $code")
            }
            connection.inputStream.bufferedReader().use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }
}
