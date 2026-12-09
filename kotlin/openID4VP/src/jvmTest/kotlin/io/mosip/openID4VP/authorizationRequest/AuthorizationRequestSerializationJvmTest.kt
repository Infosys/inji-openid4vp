package io.mosip.openID4VP.authorizationRequest

import io.mosip.openID4VP.constants.FormatType
import io.mosip.openID4VP.dcql.query.CredentialQuery
import io.mosip.openID4VP.dcql.query.DCQLQuery
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.ObjectInputStream
import java.io.ObjectOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/**
 * mimoto keeps AuthorizationRequest inside the HTTP session, which Spring Session persists to Redis
 * with JDK serialization. Anything reachable from it must survive a Java serialization round trip.
 */
class AuthorizationRequestSerializationJvmTest {

    private val sampleCertIdentity = CertIdentity(
        verifiedDnsName = "verifier.example.com",
        organization = "Example Org",
        commonName = "verifier.example.com",
        validUntil = "2027-06-01T00:00:00Z"
    )

    private fun dcqlRequest() = AuthorizationDcqlRequest(
        clientId = "x509_san_dns:verifier.example.com",
        responseType = "vp_token",
        responseMode = "direct_post",
        responseUri = "https://verifier.example.com/response",
        redirectUri = null,
        nonce = "verifier-nonce",
        walletNonce = "wallet-nonce",
        state = null,
        clientMetadata = null,
        dcqlQuery = DCQLQuery(
            credentials = listOf(
                CredentialQuery(
                    id = "mobile-id",
                    format = FormatType.MSO_MDOC.value,
                    meta = mapOf("doctype_value" to "org.iso.18013.5.1.mDL")
                )
            )
        )
    )

    @Suppress("UNCHECKED_CAST")
    private fun <T> javaSerializationRoundTrip(value: T): T {
        val bytes = ByteArrayOutputStream().use { buffer ->
            ObjectOutputStream(buffer).use { it.writeObject(value) }
            buffer.toByteArray()
        }
        return ObjectInputStream(ByteArrayInputStream(bytes)).use { it.readObject() as T }
    }

    @Test
    fun certIdentityRoundTripsThroughJavaSerialization() {
        assertEquals(sampleCertIdentity, javaSerializationRoundTrip(sampleCertIdentity))
    }

    @Test
    fun dcqlRequestWithCertIdentityRoundTripsThroughJavaSerialization() {
        val original = dcqlRequest().apply { certIdentity = sampleCertIdentity }

        val restored = javaSerializationRoundTrip(original)

        assertIs<AuthorizationDcqlRequest>(restored)
        assertEquals(original.clientId, restored.clientId)
        assertEquals(original.nonce, restored.nonce)
        assertEquals(original.walletNonce, restored.walletNonce)
        assertEquals(original.dcqlQuery, restored.dcqlQuery)
        assertEquals(sampleCertIdentity, restored.certIdentity)
    }

    @Test
    fun dcqlRequestWithoutCertIdentityRoundTripsThroughJavaSerialization() {
        val restored = javaSerializationRoundTrip(dcqlRequest())

        assertNull(restored.certIdentity)
    }
}