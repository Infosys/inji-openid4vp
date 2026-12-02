package io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.types

import com.nimbusds.jose.jwk.Curve
import io.mosip.openID4VP.authorizationRequest.AuthorizationRequestFieldConstants.RESPONSE_URI
import io.mosip.openID4VP.authorizationRequest.CertIdentity
import io.mosip.openID4VP.authorizationRequest.WalletConfig
import io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.ClientIdPrefixBasedAuthorizationRequestHandler
import io.mosip.openID4VP.authorizationRequest.validateRequestObjectSigningAlgSupported
import io.mosip.openID4VP.common.getStringValue
import io.mosip.openID4VP.common.parseX509Certificate
import io.mosip.openID4VP.common.validateCertificationPath
import io.mosip.openID4VP.constants.ClientIdPrefix
import io.mosip.openID4VP.constants.SignatureAlgorithm
import io.mosip.openID4VP.constants.SpecVersion
import io.mosip.openID4VP.exceptions.OpenID4VPExceptions
import io.mosip.openID4VP.responseModeHandler.ResponseDispatchInfo
import java.net.URI
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.util.encoders.Base64

private val className = X509SanDnsSchemeAuthorizationRequestHandler::class.simpleName!!

private const val DIGITAL_SIGNATURE_KEY_USAGE = 0

class X509SanDnsSchemeAuthorizationRequestHandler(
    clientId: String,
    specVersion: SpecVersion,
    authorizationRequestParameters: MutableMap<String, Any>,
    walletConfig: WalletConfig,
    setResponseDispatchInfo: (ResponseDispatchInfo) -> Unit,
    walletNonce: String,
) : ClientIdPrefixBasedAuthorizationRequestHandler(
    clientId,
    specVersion,
    authorizationRequestParameters,
    walletConfig,
    setResponseDispatchInfo,
    walletNonce
) {
    // DNS name part of client_id: "x509_san_dns:example.com" -> "example.com"
    private val dnsName: String = clientId.removePrefix("${ClientIdPrefix.X509_SAN_DNS.value}:")

    // Chain parsed from x5c in extractPublicKey (leaf first); used later in validateClientAuthenticity
    private var certChain: List<X509Certificate> = emptyList()

    override fun isSignedRequestSupported(): Boolean = true

    override fun isUnsignedRequestSupported(): Boolean = false

    override fun clientIdPrefix(): String = ClientIdPrefix.X509_SAN_DNS.value

    override fun getWalletMetadata(walletConfig: WalletConfig): Map<String, Any> {
        validateRequestObjectSigningAlgSupported(walletConfig)
        return walletConfig.toWalletMetadata(specVersion)
    }

    // Step 3: extract x5c from JWS header, parse leaf cert, return its public key.
    // Step 4 (signature verification) is done by the base class via JWSHandler.verify() with this key.
    override fun extractPublicKey(algorithm: SignatureAlgorithm, jwsHeader: Map<String, Any>): PublicKey {
        @Suppress("UNCHECKED_CAST")
        val x5cList = jwsHeader["x5c"] as? List<String>
            ?: throw OpenID4VPExceptions.InvalidData(
                "Missing x5c in JWS header for x509_san_dns client_id_scheme",
                className,
                "MISSING_X5C"
            )

        if (x5cList.isEmpty()) {
            throw OpenID4VPExceptions.InvalidData(
                "x5c in JWS header is empty",
                className,
                "MISSING_X5C"
            )
        }

        certChain = x5cList.map { entry -> parseX509Certificate(Base64.decode(entry)) }
        val leafCert = certChain.first()
        validateKeyUsage(leafCert)
        validateAlgorithmMatchesKey(algorithm, leafCert.publicKey)
        return leafCert.publicKey
    }

    // A certificate without a keyUsage extension is accepted; one that has it must allow digitalSignature.
    private fun validateKeyUsage(certificate: X509Certificate) {
        val keyUsage = certificate.keyUsage ?: return
        if (!keyUsage[DIGITAL_SIGNATURE_KEY_USAGE]) {
            throw OpenID4VPExceptions.InvalidData(
                "Key usage of the leaf certificate in x5c does not allow digitalSignature",
                className,
                "CERT_KEY_USAGE_INVALID"
            )
        }
    }

    private fun validateAlgorithmMatchesKey(algorithm: SignatureAlgorithm, publicKey: PublicKey) {
        val isMatchingKey = when (algorithm) {
            SignatureAlgorithm.EdDSA -> publicKey.algorithm.equals("Ed25519", ignoreCase = true)
            SignatureAlgorithm.ES256 ->
                publicKey is ECPublicKey && Curve.forECParameterSpec(publicKey.params) == Curve.P_256
        }
        if (!isMatchingKey) {
            throw OpenID4VPExceptions.InvalidData(
                "Signing algorithm ${algorithm.value} does not match the leaf certificate key",
                className,
                "ALG_KEY_MISMATCH"
            )
        }
    }

    // Steps 5–8: cert validity, SAN match, response_uri host check, RFC 5280 chain validation.
    override fun validateClientAuthenticity() {
        val cert = certChain.firstOrNull()
            ?: throw OpenID4VPExceptions.InvalidData(
                "x5c leaf certificate was not extracted — extractPublicKey must run first",
                className,
                "MISSING_X5C"
            )

        // Step 5: certificate validity period
        val now = Date()
        if (now.before(cert.notBefore)) {
            throw OpenID4VPExceptions.InvalidData(
                "Verifier certificate is not yet valid (notBefore: ${cert.notBefore})",
                className,
                "CERT_NOT_YET_VALID"
            )
        }
        if (now.after(cert.notAfter)) {
            throw OpenID4VPExceptions.InvalidData(
                "Verifier certificate has expired (notAfter: ${cert.notAfter})",
                className,
                "CERT_EXPIRED"
            )
        }

        val responseUri = getStringValue(authorizationRequestParameters, RESPONSE_URI.value)
            ?: throw OpenID4VPExceptions.MissingInput(
                RESPONSE_URI.value, "", className, notifyVerifier = false
            )

        // Step 6: a SAN dNSName must exactly match the DNS name from client_id.
        // No CN fallback and no wildcard matching; wildcard entries are simply never a match.
        val sanDnsNames = extractSanDnsNames(cert)
        if (sanDnsNames.none { it.equals(dnsName, ignoreCase = true) }) {
            throw OpenID4VPExceptions.InvalidData(
                "No SAN dNSName entry matches client_id DNS name '$dnsName'. SANs: $sanDnsNames",
                className,
                "SAN_MISMATCH"
            )
        }

        // Step 7: response_uri must use HTTPS and its host must match the DNS name
        val parsedUri = try {
            URI(responseUri)
        } catch (e: Exception) {
            throw OpenID4VPExceptions.InvalidData(
                "response_uri is not a valid URI: $responseUri",
                className,
                "RESPONSE_URI_HOST_MISMATCH"
            )
        }

        if (parsedUri.scheme?.lowercase() != "https") {
            throw OpenID4VPExceptions.InvalidData(
                "response_uri must use HTTPS for x509_san_dns client_id_scheme",
                className,
                "NOT_HTTPS"
            )
        }

        if (parsedUri.host?.equals(dnsName, ignoreCase = true) != true) {
            throw OpenID4VPExceptions.InvalidData(
                "response_uri host '${parsedUri.host}' does not match client_id DNS name '$dnsName'",
                className,
                "RESPONSE_URI_HOST_MISMATCH"
            )
        }

        // Step 8: the chain must end at one of the wallet's trust anchors
        validateTrustChain(certChain)
    }

    private fun validateTrustChain(chain: List<X509Certificate>) {
        val trustAnchors = parseTrustAnchors()
        if (trustAnchors.isEmpty()) {
            throw OpenID4VPExceptions.InvalidData(
                "No trust anchors are configured to validate the x5c certificate chain",
                className,
                "MISSING_TRUST_STORE",
                notifyVerifier = false
            )
        }
        try {
            validateCertificationPath(chain, trustAnchors)
        } catch (e: GeneralSecurityException) {
            throw OpenID4VPExceptions.InvalidData(
                "x5c certificate chain is not trusted: ${e.message}",
                className,
                "CERT_CHAIN_INVALID",
                cause = e
            )
        }
    }

    private fun parseTrustAnchors(): List<X509Certificate> {
        return walletConfig.verifierTrustAnchors.mapIndexed { index, trustAnchor ->
            try {
                parseX509Certificate(Base64.decode(trustAnchor))
            } catch (e: Exception) {
                throw OpenID4VPExceptions.InvalidData(
                    "verifierTrustAnchors[$index] in the wallet configuration is not a base64-encoded DER X.509 certificate",
                    className,
                    "MISSING_TRUST_STORE",
                    notifyVerifier = false,
                    cause = e
                )
            }
        }
    }

    override fun certIdentity(): CertIdentity? {
        val leaf = certChain.firstOrNull() ?: return null
        val subject = X500Name.getInstance(leaf.subjectX500Principal.encoded)
        return CertIdentity(
            verifiedDnsName = dnsName,
            organization = subject.firstValueOf(BCStyle.O),
            commonName = subject.firstValueOf(BCStyle.CN),
            validUntil = formatIso8601Utc(leaf.notAfter)
        )
    }

    // bcprov X500Name only: inji-wallet excludes bcpkix and Android has no javax.naming.
    private fun X500Name.firstValueOf(oid: ASN1ObjectIdentifier): String? {
        // A multivalued RDN (CN=A+O=B) is returned whole by getRDNs, so pick the attribute by type.
        val value = getRDNs(oid)
            .flatMap { it.typesAndValues.asList() }
            .firstOrNull { it.type == oid }
            ?.value ?: return null
        // valueToString would escape "," as "\,", so read the raw string where possible.
        return if (value is ASN1String) value.string else IETFUtils.valueToString(value)
    }

    // SimpleDateFormat rather than java.time: the library's minSdk (23) is below java.time's API 26.
    private fun formatIso8601Utc(date: Date): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
            .apply { timeZone = TimeZone.getTimeZone("UTC") }
            .format(date)

    private fun extractSanDnsNames(cert: X509Certificate): List<String> {
        return cert.subjectAlternativeNames
            ?.filter { (it[0] as? Int) == 2 }  // 2 = dNSName per RFC 5280
            ?.mapNotNull { it[1] as? String }
            ?: emptyList()
    }
}