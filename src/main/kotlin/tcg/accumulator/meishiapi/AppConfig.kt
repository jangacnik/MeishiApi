package tcg.accumulator.meishiapi

import tcg.accumulator.meishiapi.http.DEFAULT_LOGIN_ATTEMPTS_PER_MINUTE
import tcg.accumulator.meishiapi.model.OAuthClient
import tcg.accumulator.meishiapi.model.parseOAuthClients

data class AppConfig(
    val httpPort: Int,
    val dbHost: String,
    val dbPort: Int,
    val dbName: String,
    val dbUser: String,
    val dbPassword: String,
    val dbPoolSize: Int,
    val dbConnectTimeoutMillis: Int,
    val dbSslMode: String?,
    val migrationUser: String,
    val migrationPassword: String,
    val jwtSecret: String,
    val adminNickname: String,
    val adminPassword: String,
    val loginAttemptsPerMinute: Int = DEFAULT_LOGIN_ATTEMPTS_PER_MINUTE,
    val clientIpHeader: String? = null,
    val oauthClients: List<OAuthClient> = emptyList(),
    val oauthEnabled: Boolean = false,
    val oauthIssuer: String? = null,
    val oauthSigningKey: String? = null,
    val metricsPort: Int? = null,
) {
    val jdbcUrl: String get() = "jdbc:postgresql://$dbHost:$dbPort/$dbName" + (dbSslMode?.let { "?sslmode=$it" } ?: "")

    /** Leaves out every password and secret, so no log line or exception can print them. */
    override fun toString(): String =
        "AppConfig(httpPort=$httpPort, dbHost=$dbHost, dbPort=$dbPort, dbName=$dbName, dbUser=$dbUser, " +
            "dbPoolSize=$dbPoolSize, dbConnectTimeoutMillis=$dbConnectTimeoutMillis, dbSslMode=$dbSslMode, " +
            "migrationUser=$migrationUser, loginAttemptsPerMinute=$loginAttemptsPerMinute, clientIpHeader=$clientIpHeader, " +
            "metricsPort=$metricsPort)"

    companion object {
        private val SSL_MODES = setOf("disable", "allow", "prefer", "require", "verify-ca", "verify-full")
        private const val MIN_JWT_SECRET_LENGTH = 32
        private const val KNOWN_DEV_JWT_SECRET = "dev-secret-change-me"
        private const val KNOWN_DEFAULT_ADMIN_PASSWORD = "admin"

        private fun parseBoolean(value: String): Boolean = when (value.lowercase()) {
            "true" -> true
            "false" -> false
            else -> error("OAUTH_ENABLED must be true or false")
        }

        fun fromEnv(getenv: (String) -> String? = System::getenv): AppConfig {
            fun env(name: String, default: String) = getenv(name) ?: default
            fun required(name: String) = getenv(name)?.takeIf { it.isNotBlank() }
                ?: error("required environment variable $name is not set")

            val jwtSecret = required("JWT_SECRET")
            check(jwtSecret.toByteArray().size >= MIN_JWT_SECRET_LENGTH && jwtSecret != KNOWN_DEV_JWT_SECRET) {
                "JWT_SECRET must be at least $MIN_JWT_SECRET_LENGTH bytes and not the known development value"
            }
            fun optional(name: String) = getenv(name)?.takeIf { it.isNotBlank() }

            val dbSslMode = optional("DB_SSL_MODE")
            check(dbSslMode == null || dbSslMode in SSL_MODES) { "DB_SSL_MODE must be one of $SSL_MODES" }
            val dbUser = env("DB_USER", "meishi")
            val dbPassword = required("DB_PASSWORD")
            val migrationUser = optional("DB_MIGRATION_USER")
            val migrationPassword = optional("DB_MIGRATION_PASSWORD")
            check(migrationUser == null || migrationPassword != null) {
                "DB_MIGRATION_PASSWORD is required when DB_MIGRATION_USER is set"
            }
            val adminPassword = required("ADMIN_PASSWORD")
            check(adminPassword != KNOWN_DEFAULT_ADMIN_PASSWORD) {
                "ADMIN_PASSWORD must not be the default value '$KNOWN_DEFAULT_ADMIN_PASSWORD'"
            }

            val oauthClients = optional("OAUTH_CLIENTS")?.let(::parseOAuthClients) ?: emptyList()
            val oauthEnabled = optional("OAUTH_ENABLED")?.let(::parseBoolean) ?: false
            check(!oauthEnabled || oauthClients.isNotEmpty()) { "OAUTH_ENABLED is true but OAUTH_CLIENTS has no clients" }
            val oauthIssuer = optional("OAUTH_ISSUER")
            val oauthSigningKey = optional("OAUTH_SIGNING_KEY")
            check(!oauthEnabled || (oauthIssuer != null && oauthSigningKey != null)) {
                "OAUTH_ENABLED is true but OAUTH_ISSUER or OAUTH_SIGNING_KEY is not set"
            }

            return AppConfig(
                httpPort = env("HTTP_PORT", "8080").toInt(),
                dbHost = env("DB_HOST", "localhost"),
                dbPort = env("DB_PORT", "5432").toInt(),
                dbName = env("DB_NAME", "meishi"),
                dbUser = dbUser,
                dbPassword = dbPassword,
                dbPoolSize = env("DB_POOL_SIZE", "5").toInt(),
                dbConnectTimeoutMillis = env("DB_CONNECT_TIMEOUT_MS", "5000").toInt(),
                dbSslMode = dbSslMode,
                migrationUser = migrationUser ?: dbUser,
                migrationPassword = migrationPassword ?: dbPassword,
                jwtSecret = jwtSecret,
                adminNickname = env("ADMIN_NICKNAME", "admin"),
                adminPassword = adminPassword,
                loginAttemptsPerMinute = env("LOGIN_ATTEMPTS_PER_MINUTE", DEFAULT_LOGIN_ATTEMPTS_PER_MINUTE.toString()).toInt(),
                clientIpHeader = optional("CLIENT_IP_HEADER"),
                oauthClients = oauthClients,
                oauthEnabled = oauthEnabled,
                oauthIssuer = oauthIssuer,
                oauthSigningKey = oauthSigningKey,
                metricsPort = optional("METRICS_PORT")?.toInt(),
            )
        }
    }
}
