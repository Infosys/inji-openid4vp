package io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.types

import io.mosip.openID4VP.authorizationRequest.AuthorizationRequest
import io.mosip.openID4VP.authorizationRequest.AuthorizationRequestFieldConstants.RESPONSE_URI
import io.mosip.openID4VP.authorizationRequest.CertIdentity
import io.mosip.openID4VP.authorizationRequest.WalletConfig
import io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.ClientIdPrefixBasedAuthorizationRequestHandler
import io.mosip.openID4VP.authorizationRequest.validateRequestObjectSigningAlgSupported
import io.mosip.openID4VP.common.extractX5cCertificateChainBytes
import io.mosip.openID4VP.common.getStringValue
import io.mosip.openID4VP.common.invalidRequestObject
import io.mosip.openID4VP.common.parseX5cCertificateChain
import io.mosip.openID4VP.common.validateX5cCertificateChain
import io.mosip.openID4VP.constants.ClientIdPrefix
import io.mosip.openID4VP.constants.SignatureAlgorithm
import io.mosip.openID4VP.constants.SpecVersion
import io.mosip.openID4VP.exceptions.OpenID4VPExceptions
import io.mosip.openID4VP.responseModeHandler.ResponseDispatchInfo
import java.net.URI
import java.security.PublicKey
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.logging.Logger
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils

private val className = X509SanDnsSchemeAuthorizationRequestHandler::class.simpleName!!

// A host name (RFC 1123): dot-separated labels of letters, digits and hyphens, at most 253 characters,
// with no scheme, port, path, wildcard or trailing dot
private val DNS_NAME_PATTERN =
    Regex("^(?=.{1,253}\\z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\\z")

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

    // Set by extractPublicKey only after every certificate check has passed; attached to the request by createAuthorizationRequest()
    internal var verifiedIdentity: CertIdentity? = null
        private set

    override fun validateClientId() {
        if (!walletConfig.clientIdPrefixesSupported.contains(ClientIdPrefix.X509_SAN_DNS)) {
            throw OpenID4VPExceptions.InvalidData(
                "client_id_prefix ${ClientIdPrefix.X509_SAN_DNS.value} is not supported by wallet",
                className
            )
        }
        if (!DNS_NAME_PATTERN.matches(dnsName)) {
            throw OpenID4VPExceptions.InvalidData(
                "client_id must be ${ClientIdPrefix.X509_SAN_DNS.value}:<DNS name of the Verifier>",
                className
            )
        }
    }

    override fun isSignedRequestSupported(): Boolean = true

    override fun isUnsignedRequestSupported(): Boolean = false

    override fun clientIdPrefix(): String = ClientIdPrefix.X509_SAN_DNS.value

    override fun getWalletMetadata(walletConfig: WalletConfig): Map<String, Any> {
        validateRequestObjectSigningAlgSupported(walletConfig)
        return walletConfig.toWalletMetadata(specVersion)
    }

    // The leaf key is only handed out once the certificate is fully validated: the client_id binding (SAN), then the
    // checks shared with x509_hash. The signature itself is verified by the base class with the returned key.
    override fun extractPublicKey(algorithm: SignatureAlgorithm, jwsHeader: Map<String, Any>): PublicKey {
        val certificateChain = parseX5cCertificateChain(extractX5cCertificateChainBytes(jwsHeader, className), className)
        val leafCertificate = certificateChain.first()

        validateSanDnsName(leafCertificate)

        val leafPublicKey =
            validateX5cCertificateChain(algorithm, certificateChain, walletConfig.verifierTrustAnchors, className)

        verifiedIdentity = buildCertIdentity(leafCertificate)
        return leafPublicKey
    }

    // A SAN dNSName must exactly match the DNS name from client_id (case-insensitive).
    // No CN fallback and no wildcard matching: dnsName has no "*" (see DNS_NAME_PATTERN), so a wildcard SAN entry
    // never matches.
    private fun validateSanDnsName(certificate: X509Certificate) {
        val sanDnsNames = try {
            extractSanDnsNames(certificate)
        } catch (e: CertificateParsingException) {
            throw invalidRequestObject(
                "Subject Alternative Name extension of the leaf certificate in x5c could not be read",
                className,
                e
            )
        }
        if (sanDnsNames.none { it.equals(dnsName, ignoreCase = true) }) {
            throw invalidRequestObject(
                "No dNSName Subject Alternative Name of the leaf certificate in x5c matches the client_id DNS name $dnsName",
                className
            )
        }
    }

    // The certificate checks run in extractPublicKey; the response_uri only exists in the request object payload,
    // which is parsed after the signature is verified, so it is checked here.
    override fun validateClientAuthenticity() {
        val responseUri = getStringValue(authorizationRequestParameters, RESPONSE_URI.value)
            ?: throw OpenID4VPExceptions.MissingInput(
                RESPONSE_URI.value, "", className, notifyVerifier = false
            )

        // response_uri must use HTTPS and its host must match the DNS name. An invalid response_uri is never
        // notified, since the error response would be sent to an unverified destination.
        val parsedUri = try {
            URI(responseUri)
        } catch (e: Exception) {
            throw OpenID4VPExceptions.InvalidData(
                "response_uri is not a valid URI: $responseUri",
                className,
                "RESPONSE_URI_HOST_MISMATCH",
                notifyVerifier = false
            )
        }

        if (parsedUri.scheme?.lowercase() != "https") {
            throw OpenID4VPExceptions.InvalidData(
                "response_uri must use HTTPS for x509_san_dns client_id_scheme",
                className,
                "NOT_HTTPS",
                notifyVerifier = false
            )
        }

        if (parsedUri.host?.equals(dnsName, ignoreCase = true) != true) {
            val message = "response_uri host '${parsedUri.host}' does not match client_id DNS name '$dnsName'"
            if (!walletConfig.skipResponseUriHostMatch) {
                throw OpenID4VPExceptions.InvalidData(
                    message,
                    className,
                    "RESPONSE_URI_HOST_MISMATCH",
                    notifyVerifier = false
                )
            }
            Logger.getLogger(className)
                .warning("$message; continuing because skipResponseUriHostMatch is enabled")
        }
    }

    override fun createAuthorizationRequest(): AuthorizationRequest =
        super.createAuthorizationRequest().also { it.certIdentity = verifiedIdentity }

    private fun buildCertIdentity(leaf: X509Certificate): CertIdentity {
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
