package tcg.accumulator.meishiapi.security

import io.vertx.core.Vertx
import java.security.KeyPairGenerator
import java.util.Base64

const val TEST_ISSUER = "https://meishi.example"

/** A new RSA private key in the PEM form `openssl genpkey` writes. */
fun newSigningKey(bits: Int = 2048): String {
    val key = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair().private
    val body = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(key.encoded)
    return "-----BEGIN PRIVATE KEY-----\n$body\n-----END PRIVATE KEY-----\n"
}

val testSigningKey: String by lazy { newSigningKey() }

fun testAppTokens(vertx: Vertx) = AppTokenIssuer(vertx, TEST_ISSUER, testSigningKey)
