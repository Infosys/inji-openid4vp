package io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.types

import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import io.mosip.openID4VP.authorizationRequest.AuthorizationDcqlRequest
import io.mosip.openID4VP.authorizationRequest.AuthorizationRequestFieldConstants.CLIENT_ID
import io.mosip.openID4VP.authorizationRequest.AuthorizationRequestFieldConstants.REQUEST
import io.mosip.openID4VP.authorizationRequest.AuthorizationRequestFieldConstants.RESPONSE_URI
import io.mosip.openID4VP.authorizationRequest.LdpVpFormatSupported
import io.mosip.openID4VP.authorizationRequest.WalletConfig
import io.mosip.openID4VP.common.OpenID4VPErrorCodes
import io.mosip.openID4VP.common.decodeFromBase64Url
import io.mosip.openID4VP.common.encodeToBase64Url
import io.mosip.openID4VP.constants.ClientIdPrefix
import io.mosip.openID4VP.constants.ProofType
import io.mosip.openID4VP.constants.SignatureAlgorithm
import io.mosip.openID4VP.constants.SpecVersion
import io.mosip.openID4VP.constants.VPFormatType
import io.mosip.openID4VP.exceptions.OpenID4VPExceptions
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class X509SanDnsSchemeAuthorizationRequestHandlerTest {

    private val dnsName = "verifier.example.com"
    private val clientId = "x509_san_dns:$dnsName"
    private val responseUri = "https://$dnsName/response"

    private val root = createCa("C=IN,O=SanDns Test,CN=SanDns Test Root CA")

    @BeforeTest
    fun setUp() {
        mockkStatic("io.mosip.openID4VP.common.EncoderKt")
        every { encodeToBase64Url(any()) } answers {
            Base64.getUrlEncoder().withoutPadding().encodeToString(firstArg())
        }
        mockkStatic("io.mosip.openID4VP.common.DecoderKt")
        every { decodeFromBase64Url(any()) } answers { Base64.getUrlDecoder().decode(firstArg<String>()) }
    }

    @AfterTest
    fun tearDown() {
        unmockkAll()
    }

    private fun validate(
        leaf: TestLeaf,
        intermediates: List<X509Certificate> = emptyList(),
        responseUri: String = this.responseUri,
        trustAnchors: List<String> = listOf(root.x5cEntry),
    ): X509SanDnsSchemeAuthorizationRequestHandler {
        val parameters = mutableMapOf<String, Any>(
            CLIENT_ID.value to clientId,
            RESPONSE_URI.value to responseUri
        )
        val handler = X509SanDnsSchemeAuthorizationRequestHandler(
            clientId = clientId,
            specVersion = SpecVersion.V1,
            authorizationRequestParameters = parameters,
            walletConfig = WalletConfig(verifierTrustAnchors = trustAnchors),
            setResponseDispatchInfo = {},
            walletNonce = "wallet-nonce"
        )
        val x5c = (listOf(leaf.certificate) + intermediates).map { Base64.getEncoder().encodeToString(it.encoded) }
        handler.extractPublicKey(SignatureAlgorithm.ES256, mapOf("x5c" to x5c))
        handler.validateClientAuthenticity()
        return handler
    }

    private fun assertRejectedWith(expectedCode: String, block: () -> Unit): OpenID4VPExceptions.InvalidData {
        val exception = assertFailsWith<OpenID4VPExceptions.InvalidData> { block() }
        assertEquals(expectedCode, exception.errorCode)
        return exception
    }

    @Test
    fun acceptsLeafWithMatchingSanIssuedByTrustedRoot() {
        validate(createLeaf(sanDnsNames = listOf(dnsName), issuer = root))
    }

    @Test
    fun acceptsSanThatDiffersFromClientIdOnlyByCase() {
        validate(createLeaf(sanDnsNames = listOf("Verifier.Example.COM"), issuer = root))
    }

    @Test
    fun acceptsWhenAWildcardSanIsPresentButAnotherSanMatchesExactly() {
        validate(createLeaf(sanDnsNames = listOf("*.example.com", dnsName), issuer = root))
    }

    @Test
    fun acceptsResponseUriWithPortWhenHostMatches() {
        validate(
            createLeaf(sanDnsNames = listOf(dnsName), issuer = root),
            responseUri = "https://$dnsName:8443/response"
        )
    }

    @Test
    fun acceptsResponseUriWhoseHostDiffersFromClientIdDnsNameOnlyByCase() {
        validate(
            createLeaf(sanDnsNames = listOf(dnsName), issuer = root),
            responseUri = "https://${dnsName.uppercase()}/response"
        )
    }

    @Test
    fun acceptsLeafIssuedByIntermediateThatChainsToTrustedRoot() {
        val intermediate = createCa("C=IN,O=SanDns Test,CN=SanDns Test Issuing CA", issuer = root)

        validate(
            createLeaf(sanDnsNames = listOf(dnsName), issuer = intermediate),
            intermediates = listOf(intermediate.certificate)
        )
    }

    @Test
    fun acceptsSelfSignedLeafThatIsConfiguredAsTrustAnchor() {
        val selfSigned = createSelfSignedLeaf(sanDnsNames = listOf(dnsName))

        validate(selfSigned, trustAnchors = listOf(selfSigned.x5cEntry))
    }

    @Test
    fun acceptsTrustAnchorWhoseBase64IsWrappedAcrossLines() {
        val wrappedAnchor = root.x5cEntry.chunked(64).joinToString("\n")

        validate(createLeaf(sanDnsNames = listOf(dnsName), issuer = root), trustAnchors = listOf(wrappedAnchor))
    }

    @Test
    fun rejectsSanThatIsOnlyAWildcard() {
        assertRejectedWith("SAN_MISMATCH") {
            validate(createLeaf(sanDnsNames = listOf("*.example.com"), issuer = root))
        }
    }

    @Test
    fun rejectsLeafWithoutSanEvenWhenCommonNameMatches() {
        assertRejectedWith("SAN_MISMATCH") {
            validate(createLeaf(subject = "C=IN,O=Demo Bank,CN=$dnsName", sanDnsNames = emptyList(), issuer = root))
        }
    }

    @Test
    fun rejectsSanForADifferentDomain() {
        assertRejectedWith("SAN_MISMATCH") {
            validate(createLeaf(sanDnsNames = listOf("other.example.com"), issuer = root))
        }
    }

    @Test
    fun rejectsResponseUriThatIsNotHttps() {
        assertRejectedWith("NOT_HTTPS") {
            validate(
                createLeaf(sanDnsNames = listOf(dnsName), issuer = root),
                responseUri = "http://$dnsName/response"
            )
        }
    }

    @Test
    fun rejectsResponseUriWhoseHostDiffersFromClientIdDnsName() {
        assertRejectedWith("RESPONSE_URI_HOST_MISMATCH") {
            validate(
                createLeaf(sanDnsNames = listOf(dnsName), issuer = root),
                responseUri = "https://evil.example.org/response"
            )
        }
    }

    @Test
    fun rejectsExpiredLeaf() {
        val expired = createLeaf(
            sanDnsNames = listOf(dnsName),
            issuer = root,
            notBefore = Date(System.currentTimeMillis() - 10 * DAY_IN_MILLIS),
            notAfter = Date(System.currentTimeMillis() - DAY_IN_MILLIS)
        )

        assertRejectedWith("CERT_EXPIRED") { validate(expired) }
    }

    @Test
    fun rejectsLeafThatIsNotYetValid() {
        val notYetValid = createLeaf(
            sanDnsNames = listOf(dnsName),
            issuer = root,
            notBefore = Date(System.currentTimeMillis() + DAY_IN_MILLIS),
            notAfter = Date(System.currentTimeMillis() + 10 * DAY_IN_MILLIS)
        )

        assertRejectedWith("CERT_NOT_YET_VALID") { validate(notYetValid) }
    }

    @Test
    fun rejectsSelfSignedLeafThatIsNotATrustAnchor() {
        assertRejectedWith("CERT_CHAIN_INVALID") {
            validate(createSelfSignedLeaf(sanDnsNames = listOf(dnsName)))
        }
    }

    @Test
    fun rejectsLeafIssuedByACaThatIsNotATrustAnchor() {
        val otherRoot = createCa("C=IN,O=Other,CN=Other Root CA")

        assertRejectedWith("CERT_CHAIN_INVALID") {
            validate(createLeaf(sanDnsNames = listOf(dnsName), issuer = otherRoot))
        }
    }

    @Test
    fun rejectsChainThatLeavesOutTheIntermediateCertificate() {
        val intermediate = createCa("C=IN,O=SanDns Test,CN=SanDns Test Issuing CA", issuer = root)

        assertRejectedWith("CERT_CHAIN_INVALID") {
            validate(createLeaf(sanDnsNames = listOf(dnsName), issuer = intermediate))
        }
    }

    @Test
    fun rejectsChainWhoseIntermediateHasExpired() {
        val expiredIntermediate = createCa(
            "C=IN,O=SanDns Test,CN=Expired Issuing CA",
            issuer = root,
            notBefore = Date(System.currentTimeMillis() - 10 * DAY_IN_MILLIS),
            notAfter = Date(System.currentTimeMillis() - DAY_IN_MILLIS)
        )

        assertRejectedWith("CERT_CHAIN_INVALID") {
            validate(
                createLeaf(sanDnsNames = listOf(dnsName), issuer = expiredIntermediate),
                intermediates = listOf(expiredIntermediate.certificate)
            )
        }
    }

    @Test
    fun rejectsAndDoesNotNotifyVerifierWhenNoTrustAnchorsAreConfigured() {
        val exception = assertRejectedWith("MISSING_TRUST_STORE") {
            validate(createLeaf(sanDnsNames = listOf(dnsName), issuer = root), trustAnchors = emptyList())
        }

        assertFalse(exception.notifyVerifier)
    }

    @Test
    fun rejectsAndDoesNotNotifyVerifierWhenATrustAnchorIsNotACertificate() {
        val exception = assertRejectedWith("MISSING_TRUST_STORE") {
            validate(
                createLeaf(sanDnsNames = listOf(dnsName), issuer = root),
                trustAnchors = listOf(root.x5cEntry, "not a certificate")
            )
        }

        assertFalse(exception.notifyVerifier)
        assertTrue(exception.message.contains("verifierTrustAnchors[1]"), exception.message)
    }

    @Test
    fun chainFailureNotifiesVerifierLikeTheOtherSanDnsChecks() {
        val exception = assertRejectedWith("CERT_CHAIN_INVALID") {
            validate(createSelfSignedLeaf(sanDnsNames = listOf(dnsName)))
        }

        assertTrue(exception.notifyVerifier)
    }

    @Test
    fun extractPublicKeyReturnsTheLeafPublicKey() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root)
        val handler = X509SanDnsSchemeAuthorizationRequestHandler(
            clientId = clientId,
            specVersion = SpecVersion.V1,
            authorizationRequestParameters = mutableMapOf(),
            walletConfig = WalletConfig(),
            setResponseDispatchInfo = {},
            walletNonce = "wallet-nonce"
        )

        val publicKey = handler.extractPublicKey(
            SignatureAlgorithm.ES256,
            mapOf("x5c" to listOf(leaf.x5cEntry))
        )

        assertContentEquals(leaf.certificate.publicKey.encoded, publicKey.encoded)
    }

    @Test
    fun extractPublicKeyRejectsMissingOrEmptyX5c() {
        val handler = X509SanDnsSchemeAuthorizationRequestHandler(
            clientId = clientId,
            specVersion = SpecVersion.V1,
            authorizationRequestParameters = mutableMapOf(),
            walletConfig = WalletConfig(),
            setResponseDispatchInfo = {},
            walletNonce = "wallet-nonce"
        )

        assertRejectedWith("MISSING_X5C") { handler.extractPublicKey(SignatureAlgorithm.ES256, emptyMap()) }
        assertRejectedWith("MISSING_X5C") {
            handler.extractPublicKey(SignatureAlgorithm.ES256, mapOf("x5c" to emptyList<String>()))
        }
    }

    @Test
    fun extractPublicKeyRejectsAlgorithmThatDoesNotMatchTheLeafKey() {
        val handler = X509SanDnsSchemeAuthorizationRequestHandler(
            clientId = clientId,
            specVersion = SpecVersion.V1,
            authorizationRequestParameters = mutableMapOf(),
            walletConfig = WalletConfig(),
            setResponseDispatchInfo = {},
            walletNonce = "wallet-nonce"
        )
        val ed25519Leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root, keyPair = generateEd25519KeyPair())
        val p256Leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root)

        assertRejectedWith("ALG_KEY_MISMATCH") {
            handler.extractPublicKey(SignatureAlgorithm.ES256, mapOf("x5c" to listOf(ed25519Leaf.x5cEntry)))
        }
        assertRejectedWith("ALG_KEY_MISMATCH") {
            handler.extractPublicKey(SignatureAlgorithm.EdDSA, mapOf("x5c" to listOf(p256Leaf.x5cEntry)))
        }
    }

    @Test
    fun rejectsLeafWhoseKeyUsageDoesNotAllowDigitalSignature() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root, keyUsage = KeyUsage.keyAgreement)

        assertRejectedWith("CERT_KEY_USAGE_INVALID") { validate(leaf) }
    }

    @Test
    fun acceptsLeafWithoutAKeyUsageExtension() {
        validate(createLeaf(sanDnsNames = listOf(dnsName), issuer = root, keyUsage = null))
    }

    @Test
    fun acceptsLeafWhoseKeyUsageAllowsDigitalSignatureAmongOthers() {
        validate(
            createLeaf(
                sanDnsNames = listOf(dnsName),
                issuer = root,
                keyUsage = KeyUsage.digitalSignature or KeyUsage.keyAgreement
            )
        )
    }

    @Test
    fun defaultWalletConfigAllowsEs256AndEdDsaRequestObjectSigning() {
        assertEquals(
            listOf(SignatureAlgorithm.EdDSA, SignatureAlgorithm.ES256),
            WalletConfig().requestObjectSigningAlgValuesSupported
        )
    }

    @Test
    fun acceptsRequestObjectSignedWithEs256ByAP256LeafUnderTheDefaultSigningAlgorithms() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root)

        val request = handleRequestByValue(signedRequestObject(leaf, alg = "ES256"))

        assertIs<AuthorizationDcqlRequest>(request)
        assertEquals(clientId, request.clientId)
        assertEquals(dnsName, request.certIdentity?.verifiedDnsName)
    }

    @Test
    fun acceptsRequestObjectSignedWithEdDsaByAnEd25519Leaf() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root, keyPair = generateEd25519KeyPair())

        val request = handleRequestByValue(signedRequestObject(leaf, alg = "EdDSA"))

        assertIs<AuthorizationDcqlRequest>(request)
        assertEquals(clientId, request.clientId)
    }

    @Test
    fun rejectsRequestObjectThatClaimsEs256WhenTheLeafKeyIsEd25519() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root, keyPair = generateEd25519KeyPair())

        assertRequestObjectRejected(
            signedRequestObject(leaf, alg = "ES256"),
            "Signing algorithm ES256 does not match the leaf certificate key"
        )
    }

    @Test
    fun rejectsRequestObjectThatClaimsEdDsaWhenTheLeafKeyIsP256() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root)

        assertRequestObjectRejected(
            signedRequestObject(leaf, alg = "EdDSA"),
            "Signing algorithm EdDSA does not match the leaf certificate key"
        )
    }

    @Test
    fun rejectsRequestObjectThatIsNotSignedWithTheLeafKey() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root)
        val otherKey = generateKeyPair().private

        val exception = assertFailsWith<OpenID4VPExceptions.InvalidData> {
            handleRequestByValue(signedRequestObject(leaf, alg = "ES256", signingKey = otherKey))
        }

        assertEquals(OpenID4VPErrorCodes.INVALID_REQUEST_OBJECT, exception.errorCode)
        assertTrue(exception.message.contains("JWS signature verification failed"), exception.message)
    }

    @Test
    fun certIdentityHoldsDnsNameOrganizationCommonNameAndExpiryOfTheLeaf() {
        val notAfterSeconds = (System.currentTimeMillis() + 365 * DAY_IN_MILLIS) / 1000
        val leaf = createLeaf(
            sanDnsNames = listOf(dnsName),
            issuer = root,
            notAfter = Date(notAfterSeconds * 1000)
        )

        val identity = validate(leaf).certIdentity()

        assertEquals(dnsName, identity?.verifiedDnsName)
        assertEquals("Demo Bank", identity?.organization)
        assertEquals("Demo Verifier", identity?.commonName)
        assertEquals(Instant.ofEpochSecond(notAfterSeconds).toString(), identity?.validUntil)
    }

    @Test
    fun certIdentityLeavesOrganizationAndCommonNameNullWhenSubjectHasNeither() {
        val leaf = createLeaf(sanDnsNames = listOf(dnsName), issuer = root, subject = "C=IN")

        val identity = validate(leaf).certIdentity()

        assertEquals(dnsName, identity?.verifiedDnsName)
        assertNull(identity?.organization)
        assertNull(identity?.commonName)
    }

    @Test
    fun certIdentityKeepsACommaInTheOrganizationNameUnescaped() {
        val leaf = createLeaf(
            sanDnsNames = listOf(dnsName),
            issuer = root,
            subject = "C=IN,O=Demo Bank\\, Ltd,CN=Demo Verifier"
        )

        assertEquals("Demo Bank, Ltd", validate(leaf).certIdentity()?.organization)
    }

    @Test
    fun certIdentityReadsOrganizationFromAMultivaluedRdnWhereCommonNameSortsFirst() {
        val leaf = createLeaf(
            sanDnsNames = listOf(dnsName),
            issuer = root,
            subject = "C=IN,CN=A+O=Demo Bank"
        )

        val identity = validate(leaf).certIdentity()

        assertEquals("Demo Bank", identity?.organization)
        assertEquals("A", identity?.commonName)
    }

    @Test
    fun certIdentityReadsCommonNameFromAMultivaluedRdnWhereOrganizationSortsFirst() {
        val leaf = createLeaf(
            sanDnsNames = listOf(dnsName),
            issuer = root,
            subject = "C=IN,CN=A Very Long Common Name+O=Bank"
        )

        val identity = validate(leaf).certIdentity()

        assertEquals("Bank", identity?.organization)
        assertEquals("A Very Long Common Name", identity?.commonName)
    }

    @Test
    fun certIdentityIsNullWhenNoCertificateWasExtracted() {
        val handler = X509SanDnsSchemeAuthorizationRequestHandler(
            clientId = clientId,
            specVersion = SpecVersion.V1,
            authorizationRequestParameters = mutableMapOf(),
            walletConfig = WalletConfig(),
            setResponseDispatchInfo = {},
            walletNonce = "wallet-nonce"
        )

        assertNull(handler.certIdentity())
    }

    private fun signedRequestObject(
        leaf: TestLeaf,
        alg: String,
        signingKey: PrivateKey = leaf.keyPair.private,
    ): String {
        val header = mapOf(
            "typ" to X509HashTestData.REQUEST_OBJECT_TYPE,
            "alg" to alg,
            "x5c" to listOf(leaf.x5cEntry)
        )
        val payload = X509HashTestData.requestObjectPayload(clientId).toMutableMap()
            .apply { put(RESPONSE_URI.value, responseUri) }
        return X509HashTestData.signRequestObject(header, payload, signingKey)
    }

    private fun handleRequestByValue(request: String) = X509SanDnsSchemeAuthorizationRequestHandler(
        clientId = clientId,
        specVersion = SpecVersion.V1,
        authorizationRequestParameters = mutableMapOf(CLIENT_ID.value to clientId, REQUEST.value to request),
        walletConfig = WalletConfig(
            vpFormatsSupported = mapOf(
                VPFormatType.LDP_VC to LdpVpFormatSupported(proofTypeValues = listOf(ProofType.Ed25519Signature2020))
            ),
            clientIdPrefixesSupported = listOf(ClientIdPrefix.X509_SAN_DNS),
            verifierTrustAnchors = listOf(root.x5cEntry)
        ),
        setResponseDispatchInfo = {},
        walletNonce = "wallet-nonce"
    ).handle()

    private fun assertRequestObjectRejected(request: String, expectedMessage: String) {
        val exception = assertFailsWith<OpenID4VPExceptions.InvalidData> { handleRequestByValue(request) }

        assertEquals(OpenID4VPErrorCodes.INVALID_REQUEST_OBJECT, exception.errorCode)
        assertEquals("Request URI response validation failed - $expectedMessage", exception.message)
    }

    private class TestCa(
        val certificate: X509Certificate,
        val keyPair: KeyPair,
    ) {
        val x5cEntry: String = Base64.getEncoder().encodeToString(certificate.encoded)
    }

    private class TestLeaf(
        val certificate: X509Certificate,
        val keyPair: KeyPair,
    ) {
        val x5cEntry: String = Base64.getEncoder().encodeToString(certificate.encoded)
    }

    private fun createCa(
        name: String,
        issuer: TestCa? = null,
        notBefore: Date = Date(System.currentTimeMillis() - DAY_IN_MILLIS),
        notAfter: Date = Date(System.currentTimeMillis() + 3650 * DAY_IN_MILLIS),
    ): TestCa {
        val keyPair = generateKeyPair()
        val certificate = issueCertificate(
            subject = name,
            issuerName = issuer?.certificate?.encodedSubjectName() ?: X500Name(name),
            signingKey = (issuer?.keyPair ?: keyPair).private,
            publicKey = keyPair.public,
            isCa = true,
            keyUsage = KeyUsage.keyCertSign or KeyUsage.cRLSign,
            notBefore = notBefore,
            notAfter = notAfter,
            sanDnsNames = emptyList()
        )
        return TestCa(certificate, keyPair)
    }

    private fun createLeaf(
        sanDnsNames: List<String>,
        issuer: TestCa,
        subject: String = "C=IN,O=Demo Bank,CN=Demo Verifier",
        notBefore: Date = Date(System.currentTimeMillis() - DAY_IN_MILLIS),
        notAfter: Date = Date(System.currentTimeMillis() + 365 * DAY_IN_MILLIS),
        keyPair: KeyPair = generateKeyPair(),
        keyUsage: Int? = KeyUsage.digitalSignature,
    ): TestLeaf {
        val certificate = issueCertificate(
            subject = subject,
            issuerName = issuer.certificate.encodedSubjectName(),
            signingKey = issuer.keyPair.private,
            publicKey = keyPair.public,
            isCa = false,
            keyUsage = keyUsage,
            notBefore = notBefore,
            notAfter = notAfter,
            sanDnsNames = sanDnsNames
        )
        return TestLeaf(certificate, keyPair)
    }

    private fun createSelfSignedLeaf(
        sanDnsNames: List<String>,
        subject: String = "C=IN,O=Demo Bank,CN=Demo Verifier",
    ): TestLeaf {
        val keyPair = generateKeyPair()
        val certificate = issueCertificate(
            subject = subject,
            issuerName = X500Name(subject),
            signingKey = keyPair.private,
            publicKey = keyPair.public,
            isCa = false,
            keyUsage = KeyUsage.digitalSignature,
            notBefore = Date(System.currentTimeMillis() - DAY_IN_MILLIS),
            notAfter = Date(System.currentTimeMillis() + 365 * DAY_IN_MILLIS),
            sanDnsNames = sanDnsNames
        )
        return TestLeaf(certificate, keyPair)
    }

    private fun issueCertificate(
        subject: String,
        issuerName: X500Name,
        signingKey: PrivateKey,
        publicKey: PublicKey,
        isCa: Boolean,
        keyUsage: Int?,
        notBefore: Date,
        notAfter: Date,
        sanDnsNames: List<String>,
    ): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            issuerName,
            BigInteger.valueOf(serialNumbers.incrementAndGet()),
            notBefore,
            notAfter,
            X500Name(subject),
            publicKey
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(isCa))
        keyUsage?.let { builder.addExtension(Extension.keyUsage, true, KeyUsage(it)) }
        if (sanDnsNames.isNotEmpty()) {
            val generalNames = GeneralNames(sanDnsNames.map { GeneralName(GeneralName.dNSName, it) }.toTypedArray())
            builder.addExtension(Extension.subjectAlternativeName, false, generalNames)
        }
        val signer = JcaContentSignerBuilder("SHA256withECDSA").setProvider(bouncyCastleProvider).build(signingKey)
        return JcaX509CertificateConverter().setProvider(bouncyCastleProvider).getCertificate(builder.build(signer))
    }

    private fun generateKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC", bouncyCastleProvider)
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    private fun generateEd25519KeyPair(): KeyPair =
        KeyPairGenerator.getInstance("Ed25519", bouncyCastleProvider).generateKeyPair()

    // Keeps the encoded name, so that it matches the issuer name of the certificates it issues
    private fun X509Certificate.encodedSubjectName(): X500Name = X500Name.getInstance(subjectX500Principal.encoded)

    private companion object {
        const val DAY_IN_MILLIS = 24 * 60 * 60 * 1000L
        val bouncyCastleProvider = BouncyCastleProvider()
        val serialNumbers = AtomicLong(0)
    }
}
