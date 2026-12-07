package io.mosip.openID4VP.common

import io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.types.VerifierKeyType
import io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.types.X509HashTestData
import io.mosip.openID4VP.constants.SignatureAlgorithm
import io.mosip.openID4VP.exceptions.OpenID4VPExceptions
import org.bouncycastle.asn1.x509.KeyUsage
import java.security.GeneralSecurityException
import java.security.cert.CertificateException
import java.security.interfaces.ECPublicKey
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class X509CertificateUtilsTest {

    private val verifier = X509HashTestData.createVerifierCredential()
    private val rootAnchors = listOf(X509HashTestData.rootCertificateAuthority.x5cEntry)

    private fun assertRejected(
        expectedMessage: String,
        notifyVerifier: Boolean = true,
        block: () -> Unit,
    ) {
        val exception = assertFailsWith<OpenID4VPExceptions.InvalidData> { block() }

        assertEquals(OpenID4VPErrorCodes.INVALID_REQUEST_OBJECT, exception.errorCode)
        assertTrue(exception.message.contains(expectedMessage), exception.message)
        assertEquals(notifyVerifier, exception.notifyVerifier)
    }

    @Test
    fun `parseX509Certificate should parse a DER encoded certificate`() {
        val certificate = parseX509Certificate(verifier.certificate.encoded)

        assertContentEquals(verifier.certificate.encoded, certificate.encoded)
        assertIs<ECPublicKey>(certificate.publicKey)
    }

    @Test
    fun `parseX509Certificate should name an Ed25519 certificate key Ed25519`() {
        val ed25519Verifier = X509HashTestData.createVerifierCredential(keyType = VerifierKeyType.ED25519)

        val certificate = parseX509Certificate(ed25519Verifier.certificate.encoded)

        assertEquals("Ed25519", certificate.publicKey.algorithm)
    }

    @Test
    fun `parseX509Certificate should reject data that is not exactly one DER encoded certificate`() {
        val pemCertificate = "-----BEGIN CERTIFICATE-----\n${verifier.x5cEntry}\n-----END CERTIFICATE-----\n"
        val invalidInputs = listOf(
            "not a certificate".toByteArray(),
            verifier.certificate.encoded + byteArrayOf(0x00),
            pemCertificate.toByteArray(),
        )

        invalidInputs.forEach { input ->
            assertFailsWith<CertificateException> { parseX509Certificate(input) }
        }
    }

    @Test
    fun `validateCertificationPath should accept a chain through an intermediate CA to the root CA`() {
        val intermediateIssuedVerifier = X509HashTestData.createVerifierCredential(
            issuer = X509HashTestData.intermediateCertificateAuthority
        )

        validateCertificationPath(
            listOf(intermediateIssuedVerifier.certificate) + intermediateIssuedVerifier.intermediateCertificates,
            listOf(X509HashTestData.rootCertificateAuthority.certificate)
        )
    }

    @Test
    fun `validateCertificationPath should reject a chain that does not lead to a trust anchor`() {
        val otherCertificateAuthority =
            X509HashTestData.createCertificateAuthority("C=IN,O=Other Trust Services,CN=Other Root CA")

        assertFailsWith<GeneralSecurityException> {
            validateCertificationPath(listOf(verifier.certificate), listOf(otherCertificateAuthority.certificate))
        }
    }

    @Test
    fun `extractX5cCertificateChainBytes should return the DER bytes of every x5c entry leaf first`() {
        val intermediateIssuedVerifier = X509HashTestData.createVerifierCredential(
            issuer = X509HashTestData.intermediateCertificateAuthority
        )

        val chainBytes = extractX5cCertificateChainBytes(mapOf("x5c" to intermediateIssuedVerifier.x5c), "Test")

        assertEquals(2, chainBytes.size)
        assertContentEquals(intermediateIssuedVerifier.certificate.encoded, chainBytes[0])
        assertContentEquals(X509HashTestData.intermediateCertificateAuthority.certificate.encoded, chainBytes[1])
    }

    @Test
    fun `extractX5cCertificateChainBytes should reject a missing, empty or non list x5c`() {
        listOf<Map<String, Any>>(emptyMap(), mapOf("x5c" to emptyList<String>()), mapOf("x5c" to verifier.x5cEntry))
            .forEach { jwsHeader ->
                assertRejected("x5c certificate chain is missing in the JWS header") {
                    extractX5cCertificateChainBytes(jwsHeader, "Test")
                }
            }
    }

    @Test
    fun `extractX5cCertificateChainBytes should name the x5c entry that is not a base64 encoded string`() {
        listOf("", "   ", "${verifier.x5cEntry}\n", "not-base64!!", 42).forEach { invalidEntry ->
            assertRejected("x5c[1] must be a base64-encoded DER X.509 certificate") {
                extractX5cCertificateChainBytes(mapOf("x5c" to listOf(verifier.x5cEntry, invalidEntry)), "Test")
            }
        }
    }

    @Test
    fun `parseX5cCertificateChain should parse every entry in order`() {
        val intermediateIssuedVerifier = X509HashTestData.createVerifierCredential(
            issuer = X509HashTestData.intermediateCertificateAuthority
        )
        val chainBytes = listOf(
            intermediateIssuedVerifier.certificate.encoded,
            X509HashTestData.intermediateCertificateAuthority.certificate.encoded
        )

        val chain = parseX5cCertificateChain(chainBytes, "Test")

        assertEquals(2, chain.size)
        assertContentEquals(intermediateIssuedVerifier.certificate.encoded, chain[0].encoded)
        assertContentEquals(X509HashTestData.intermediateCertificateAuthority.certificate.encoded, chain[1].encoded)
    }

    @Test
    fun `parseX5cCertificateChain should name the x5c entry that is not a DER encoded certificate`() {
        assertRejected("x5c[1] is not a valid DER-encoded X.509 certificate") {
            parseX5cCertificateChain(listOf(verifier.certificate.encoded, "not a certificate".toByteArray()), "Test")
        }
    }

    @Test
    fun `validateX5cCertificateChain should return the leaf public key when the chain leads to a trust anchor`() {
        val intermediateIssuedVerifier = X509HashTestData.createVerifierCredential(
            issuer = X509HashTestData.intermediateCertificateAuthority
        )
        val chain = listOf(intermediateIssuedVerifier.certificate) + intermediateIssuedVerifier.intermediateCertificates

        val publicKey = validateX5cCertificateChain(SignatureAlgorithm.ES256, chain, rootAnchors, "Test")

        assertContentEquals(intermediateIssuedVerifier.certificate.publicKey.encoded, publicKey.encoded)
    }

    @Test
    fun `validateX5cCertificateChain should accept an Ed25519 leaf for EdDSA`() {
        val ed25519Verifier = X509HashTestData.createVerifierCredential(keyType = VerifierKeyType.ED25519)

        val publicKey = validateX5cCertificateChain(
            SignatureAlgorithm.EdDSA, listOf(ed25519Verifier.certificate), rootAnchors, "Test"
        )

        assertContentEquals(ed25519Verifier.certificate.publicKey.encoded, publicKey.encoded)
    }

    @Test
    fun `validateX5cCertificateChain should reject a chain that does not lead to a trust anchor`() {
        val otherCertificateAuthority =
            X509HashTestData.createCertificateAuthority("C=IN,O=Other Trust Services,CN=Other Root CA")

        assertRejected("x5c certificate chain is not trusted") {
            validateX5cCertificateChain(
                SignatureAlgorithm.ES256, listOf(verifier.certificate), listOf(otherCertificateAuthority.x5cEntry), "Test"
            )
        }
    }

    @Test
    fun `validateX5cCertificateChain should reject a signing algorithm that does not match the leaf key`() {
        val ed25519Verifier = X509HashTestData.createVerifierCredential(keyType = VerifierKeyType.ED25519)

        assertRejected("Signing algorithm ES256 does not match the leaf certificate key") {
            validateX5cCertificateChain(
                SignatureAlgorithm.ES256, listOf(ed25519Verifier.certificate), rootAnchors, "Test"
            )
        }
        assertRejected("Signing algorithm EdDSA does not match the leaf certificate key") {
            validateX5cCertificateChain(SignatureAlgorithm.EdDSA, listOf(verifier.certificate), rootAnchors, "Test")
        }
    }

    @Test
    fun `validateX5cCertificateChain should reject an expired leaf`() {
        val expired = X509HashTestData.createVerifierCredential(
            notBefore = Date(System.currentTimeMillis() - 10 * DAY_IN_MILLIS),
            notAfter = Date(System.currentTimeMillis() - DAY_IN_MILLIS)
        )

        assertRejected("Leaf certificate in x5c has expired") {
            validateX5cCertificateChain(SignatureAlgorithm.ES256, listOf(expired.certificate), rootAnchors, "Test")
        }
    }

    @Test
    fun `validateX5cCertificateChain should reject a leaf that is not yet valid`() {
        val notYetValid = X509HashTestData.createVerifierCredential(
            notBefore = Date(System.currentTimeMillis() + DAY_IN_MILLIS),
            notAfter = Date(System.currentTimeMillis() + 10 * DAY_IN_MILLIS)
        )

        assertRejected("Leaf certificate in x5c is not yet valid") {
            validateX5cCertificateChain(SignatureAlgorithm.ES256, listOf(notYetValid.certificate), rootAnchors, "Test")
        }
    }

    @Test
    fun `validateX5cCertificateChain should reject a leaf whose key usage does not allow digitalSignature`() {
        val keyAgreementOnly = X509HashTestData.createVerifierCredential(keyUsage = KeyUsage.keyAgreement)

        assertRejected("Key usage of the leaf certificate in x5c does not allow digitalSignature") {
            validateX5cCertificateChain(
                SignatureAlgorithm.ES256, listOf(keyAgreementOnly.certificate), rootAnchors, "Test"
            )
        }
    }

    @Test
    fun `validateX5cCertificateChain should accept a leaf without a key usage extension`() {
        val withoutKeyUsage = X509HashTestData.createVerifierCredential(keyUsage = null)

        validateX5cCertificateChain(SignatureAlgorithm.ES256, listOf(withoutKeyUsage.certificate), rootAnchors, "Test")
    }

    @Test
    fun `validateX5cCertificateChain should check the leaf before the trust chain`() {
        val expired = X509HashTestData.createVerifierCredential(
            notBefore = Date(System.currentTimeMillis() - 10 * DAY_IN_MILLIS),
            notAfter = Date(System.currentTimeMillis() - DAY_IN_MILLIS)
        )
        val otherCertificateAuthority =
            X509HashTestData.createCertificateAuthority("C=IN,O=Other Trust Services,CN=Other Root CA")

        assertRejected("Leaf certificate in x5c has expired") {
            validateX5cCertificateChain(
                SignatureAlgorithm.ES256, listOf(expired.certificate), listOf(otherCertificateAuthority.x5cEntry), "Test"
            )
        }
    }

    @Test
    fun `validateX5cCertificateChain should not notify the verifier when no trust anchors are configured`() {
        assertRejected("No trust anchors are configured", notifyVerifier = false) {
            validateX5cCertificateChain(SignatureAlgorithm.ES256, listOf(verifier.certificate), emptyList(), "Test")
        }
    }

    @Test
    fun `validateX5cCertificateChain should not notify the verifier when a trust anchor is not a certificate`() {
        assertRejected("verifierTrustAnchors[1] in the wallet configuration", notifyVerifier = false) {
            validateX5cCertificateChain(
                SignatureAlgorithm.ES256,
                listOf(verifier.certificate),
                rootAnchors + "not a certificate",
                "Test"
            )
        }
    }

    private companion object {
        const val DAY_IN_MILLIS = 24 * 60 * 60 * 1000L
    }
}
