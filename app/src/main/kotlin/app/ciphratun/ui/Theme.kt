package app.ciphratun.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Teal = Color(0xFF4FD1C5)
private val Ink = Color(0xFF0B1020)

private val DarkColors = darkColorScheme(
    primary = Teal,
    onPrimary = Ink,
    background = Ink,
    surface = Color(0xFF141A2E),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F766E),
)

@Composable
fun CiphraTunTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkColors else LightColors,
        content = content,
    )
}
