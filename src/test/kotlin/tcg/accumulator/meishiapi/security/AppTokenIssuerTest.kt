package tcg.accumulator.meishiapi.security

import io.vertx.core.Vertx
import io.vertx.core.json.JsonObject
import io.vertx.ext.auth.JWTOptions
import io.vertx.ext.auth.authentication.TokenCredentials
import io.vertx.ext.auth.jwt.JWTAuth
import io.vertx.ext.auth.jwt.JWTAuthOptions
import io.vertx.junit5.VertxExtension
import io.vertx.kotlin.coroutines.coAwait
import io.vertx.kotlin.coroutines.dispatcher
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import tcg.accumulator.meishiapi.model.Role
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith

@ExtendWith(VertxExtension::class)
class AppTokenIssuerTest {

    /** An app that knows only the published key, its own name and who Meishi is. */
    private suspend fun readAs(vertx: Vertx, clientId: String, jwks: JsonObject, token: String): JsonObject {
        val options = JWTAuthOptions()
            .addJwk(jwks.getJsonArray("keys").getJsonObject(0))
            .setJWTOptions(JWTOptions().setIssuer(TEST_ISSUER).addAudience(clientId))
        return JWTAuth.create(vertx, options).authenticate(TokenCredentials(token)).coAwait().principal()
    }

    private fun token(issuer: AppTokenIssuer) = issuer.issue("tcg-vault", UUID.randomUUID(), "alice", Role.USER, 60)

    @Test
    fun `an app checks its token with the public key alone`(vertx: Vertx) = runBlocking(vertx.dispatcher()) {
        val issuer = testAppTokens(vertx)

        val claims = readAs(vertx, "tcg-vault", issuer.jwks, token(issuer))

        assertEquals("alice", claims.getString("nickname"))
        assertEquals("USER", claims.getString("role"))
    }

    @Test
    fun `another app and a key that is not Meishi's are refused`(vertx: Vertx) {
        runBlocking(vertx.dispatcher()) {
            val issuer = testAppTokens(vertx)
            val stranger = AppTokenIssuer(vertx, TEST_ISSUER, newSigningKey())

            assertFails { readAs(vertx, "card-crawl", issuer.jwks, token(issuer)) }
            assertFails { readAs(vertx, "tcg-vault", issuer.jwks, token(stranger)) }
        }
    }

    @Test
    fun `the published key set holds no private part`(vertx: Vertx) {
        val key = testAppTokens(vertx).jwks.getJsonArray("keys").getJsonObject(0)

        assertEquals(setOf("kty", "n", "e", "kid", "use", "alg"), key.fieldNames())
    }

    @Test
    fun `a short key is refused`(vertx: Vertx) {
        assertFailsWith<IllegalStateException> { AppTokenIssuer(vertx, TEST_ISSUER, newSigningKey(bits = 1024)) }
    }
}
