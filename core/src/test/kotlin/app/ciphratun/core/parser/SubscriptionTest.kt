package app.ciphratun.core.parser

import org.junit.Assert.assertEquals
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class SubscriptionTest {

    private val links = listOf(
        "vless://uuid-1@a.example.com:443?type=tcp&security=tls&sni=a.example.com#one",
        "trojan://pw@b.example.com:443#two",
    )

    @Test
    fun `decodes base64 subscription body`() {
        val body = Base64.getEncoder().encodeToString(
            links.joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        )
        val result = Subscription.decode(body)
        assertEquals(2, result.profiles.size)
        assertEquals("one", result.profiles[0].name)
        assertEquals("two", result.profiles[1].name)
        assertEquals(0, result.rejected.size)
    }

    @Test
    fun `decodes plain text subscription body`() {
        val result = Subscription.decode(links.joinToString("\n"))
        assertEquals(2, result.profiles.size)
    }

    @Test
    fun `collects rejects without failing the batch`() {
        val body = links.joinToString("\n") + "\nvless://broken-no-at-sign:443\n# comment\n"
        val result = Subscription.decode(body)
        assertEquals(2, result.profiles.size)
        assertEquals(1, result.rejected.size)
    }
}
