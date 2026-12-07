package com.glaude.tvproxy

import android.content.Context
import android.content.SharedPreferences
import android.util.Log

enum class ProxyType { HTTP, SOCKS5 }

/** Какие приложения заворачивать в прокси. */
enum class AppMode { ONLY_SELECTED, ALL_EXCEPT_SELECTED }

data class Config(
    val type: ProxyType = ProxyType.SOCKS5,
    val host: String = "",
    val port: Int = 1080,
    val user: String = "",
    val pass: String = "",
    val dnsServer: String = "1.1.1.1",
    val dnsViaProxy: Boolean = true,
    val appMode: AppMode = AppMode.ONLY_SELECTED,
    val apps: Set<String> = emptySet(),
    val autostart: Boolean = false,
    val udpViaSocks: Boolean = true,
) {
    val hasAuth get() = user.isNotEmpty()

    companion object {
        private const val PREFS = "config"
        private const val TAG = "TvProxy.Config"
        /** Пароль в открытом виде (версия 1.0). Только читается для миграции. */
        private const val KEY_PASS_LEGACY = "pass"
        /** Пароль, зашифрованный ключом Android Keystore ([SecretBox]). */
        private const val KEY_PASS_ENC = "pass_enc"

        @Synchronized
        fun load(ctx: Context): Config {
            val p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            return Config(
                type = runCatching { ProxyType.valueOf(p.getString("type", null)!!) }.getOrDefault(ProxyType.SOCKS5),
                host = p.getString("host", "")!!,
                port = p.getInt("port", 1080),
                user = p.getString("user", "")!!,
                pass = loadPassword(p),
                dnsServer = p.getString("dns", "1.1.1.1")!!,
                dnsViaProxy = p.getBoolean("dnsViaProxy", true),
                appMode = runCatching { AppMode.valueOf(p.getString("appMode", null)!!) }.getOrDefault(AppMode.ONLY_SELECTED),
                apps = p.getStringSet("apps", emptySet())!!.toSet(),
                autostart = p.getBoolean("autostart", false),
                udpViaSocks = p.getBoolean("udp", true),
            )
        }

        @Synchronized
        fun save(ctx: Context, c: Config) {
            val e = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("type", c.type.name)
                .putString("host", c.host)
                .putInt("port", c.port)
                .putString("user", c.user)
                .putString("dns", c.dnsServer)
                .putBoolean("dnsViaProxy", c.dnsViaProxy)
                .putString("appMode", c.appMode.name)
                .putStringSet("apps", c.apps)
                .putBoolean("autostart", c.autostart)
                .putBoolean("udp", c.udpViaSocks)
                .remove(KEY_PASS_LEGACY)
            if (c.pass.isEmpty()) {
                e.remove(KEY_PASS_ENC)
            } else {
                // Открытым текстом пароль не пишем никогда: если Keystore недоступен,
                // пароль не сохраняется (останется только в текущем сеансе).
                runCatching { SecretBox.encrypt(c.pass) }
                    .onSuccess { e.putString(KEY_PASS_ENC, it) }
                    .onFailure { Log.w(TAG, "Не удалось зашифровать пароль", it); e.remove(KEY_PASS_ENC) }
            }
            e.apply()
        }

        private fun loadPassword(p: SharedPreferences): String {
            p.getString(KEY_PASS_ENC, null)?.let { enc ->
                return runCatching { SecretBox.decrypt(enc) }
                    .onFailure { Log.w(TAG, "Не удалось расшифровать пароль", it) }
                    .getOrDefault("")
            }
            val legacy = p.getString(KEY_PASS_LEGACY, null) ?: return ""
            // Миграция с 1.0: шифруем сохранённый пароль и удаляем открытый текст.
            // Если Keystore сейчас недоступен, оставляем как было и попробуем при следующем чтении.
            if (legacy.isEmpty()) {
                p.edit().remove(KEY_PASS_LEGACY).commit()
                return ""
            }
            runCatching { SecretBox.encrypt(legacy) }
                .onSuccess { p.edit().putString(KEY_PASS_ENC, it).remove(KEY_PASS_LEGACY).commit() }
                .onFailure { Log.w(TAG, "Миграция пароля не удалась", it) }
            return legacy
        }
    }
}
