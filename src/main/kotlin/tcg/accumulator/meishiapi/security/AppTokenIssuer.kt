package tcg.accumulator.meishiapi.security

import io.vertx.core.Vertx
import io.vertx.core.json.JsonArray
import io.vertx.core.json.JsonObject
import io.vertx.ext.auth.JWTOptions
import io.vertx.ext.auth.PubSecKeyOptions
import io.vertx.ext.auth.jwt.JWTAuth
import io.vertx.ext.auth.jwt.JWTAuthOptions
import tcg.accumulator.meishiapi.model.Role
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.RSAPrivateCrtKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.UUID

private const val ALGORITHM = "RS256"
private const val MIN_KEY_BITS = 2048

/**
 * Signs the tokens that apps get for a login code. Only Meishi holds the private key; apps check a token with the public
 * key in [jwks], so an app that is broken into cannot make tokens. A token names the one app it is for (`aud`) and is
 * no Meishi session: Meishi's own API does not accept it.
 */
class AppTokenIssuer(vertx: Vertx, private val issuer: String, signingKeyPem: String) {

    private val publicKey = publicPartOf(signingKeyPem)
    private val keyId = thumbprint(publicKey)

    private val jwt = JWTAuth.create(
        vertx,
        JWTAuthOptions().addPubSecKey(PubSecKeyOptions().setAlgorithm(ALGORITHM).setId(keyId).setBuffer(signingKeyPem.trim())),
    )

    /** The public key as a JSON Web Key Set (RFC 7517). */
    val jwks: JsonObject =
        JsonObject().put("keys", JsonArray().add(publicKey.copy().put("kid", keyId).put("use", "sig").put("alg", ALGORITHM)))

    fun issue(clientId: String, id: UUID, nickname: String, role: Role, expiresInSeconds: Int): String {
        val claims = JsonObject().put("sub", id.toString()).put("nickname", nickname).put("role", role.name)
        val options = JWTOptions().setAlgorithm(ALGORITHM).setIssuer(issuer).addAudience(clientId).setExpiresInSeconds(expiresInSeconds)
        return jwt.generateToken(claims, options)
    }
}

private fun publicPartOf(privateKeyPem: String): JsonObject {
    val der = Base64.getMimeDecoder().decode(privateKeyPem.lines().filterNot { it.startsWith("-----") }.joinToString("\n"))
    val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(der)) as RSAPrivateCrtKey
    check(key.modulus.bitLength() >= MIN_KEY_BITS) { "OAUTH_SIGNING_KEY must be an RSA key of at least $MIN_KEY_BITS bits" }
    return JsonObject().put("e", base64Url(key.publicExponent)).put("kty", "RSA").put("n", base64Url(key.modulus))
}

/** RFC 7638: the hash of the required members in alphabetical order, so the id follows from the key. */
private fun thumbprint(publicKey: JsonObject): String =
    base64Url(MessageDigest.getInstance("SHA-256").digest(publicKey.encode().toByteArray()))

private fun base64Url(number: BigInteger): String = base64Url(number.toByteArray().dropWhile { it == 0.toByte() }.toByteArray())

private fun base64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
