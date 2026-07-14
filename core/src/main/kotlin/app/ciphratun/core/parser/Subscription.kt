package app.ciphratun.core.parser

import app.ciphratun.core.model.Profile
import java.nio.charset.StandardCharsets

/**
 * Decodes a subscription payload — the body served at a subscription URL —
 * into profiles.
 *
 * Providers ship either a base64-encoded list of share links (the de-facto
 * v2ray subscription format) or a plain newline-separated list. Both are
 * accepted; unparseable lines are collected, not fatal.
 */
object Subscription {

    data class Result(
        val profiles: List<Profile>,
        /** Lines that looked like links but failed to parse, with reasons. */
        val rejected: List<Pair<String, String>>,
    )

    fun decode(body: String): Result {
        val text = decodeMaybeBase64(body)
        val profiles = mutableListOf<Profile>()
        val rejected = mutableListOf<Pair<String, String>>()

        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
            if (!line.contains("://")) continue
            try {
                profiles.add(ShareLink.parse(line))
            } catch (e: Exception) {
                rejected.add(line to (e.message ?: e.javaClass.simpleName))
            }
        }
        return Result(profiles, rejected)
    }

    private fun decodeMaybeBase64(body: String): String {
        val trimmed = body.trim()
        // A plain-text subscription starts with a link scheme already.
        if (trimmed.contains("://")) return trimmed
        return try {
            String(ShareLink.decodeBase64(trimmed.replace(" ", "")), StandardCharsets.UTF_8)
        } catch (_: Exception) {
            trimmed
        }
    }
}
