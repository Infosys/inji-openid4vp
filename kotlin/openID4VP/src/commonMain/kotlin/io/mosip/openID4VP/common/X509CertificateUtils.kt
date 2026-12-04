package io.mosip.openID4VP.common

import com.nimbusds.jose.jwk.Curve
import io.mosip.openID4VP.constants.SignatureAlgorithm
import io.mosip.openID4VP.exceptions.OpenID4VPExceptions
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.util.encoders.Base64
import org.bouncycastle.util.encoders.DecoderException
import java.io.ByteArrayInputStream
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.PKIXCertPathValidatorResult
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey

private val bouncyCastleProvider by lazy { BouncyCastleProvider() }

private const val X5C = "x5c"

private const val KEY_USAGE_DIGITAL_SIGNATURE = 0

private const val KEY_USAGE_KEY_CERT_SIGN = 5

internal fun parseX509Certificate(der: ByteArray): X509Certificate {
    val certificate = CertificateFactory.getInstance("X.509", bouncyCastleProvider)
        .generateCertificate(ByteArrayInputStream(der)) as? X509Certificate
    if (certificate == null || !certificate.encoded.contentEquals(der)) {
        throw CertificateException("Input is not exactly one DER-encoded X.509 certificate")
    }
    return certificate
}

internal fun validateCertificationPath(
    certificateChain: List<X509Certificate>,
    trustAnchors: List<X509Certificate>,
) {
    val parameters = PKIXParameters(trustAnchors.map { TrustAnchor(it, null) }.toSet()).apply {
        isRevocationEnabled = false
    }
    val trustAnchorIndex = certificateChain.drop(1).indexOfFirst { it in trustAnchors }
    val certificationPathCertificates =
        if (trustAnchorIndex == -1) certificateChain else certificateChain.take(trustAnchorIndex + 1)
    val certificationPath = CertificateFactory.getInstance("X.509", bouncyCastleProvider)
        .generateCertPath(certificationPathCertificates)
    val result = CertPathValidator.getInstance("PKIX", bouncyCastleProvider)
        .validate(certificationPath, parameters) as PKIXCertPathValidatorResult
    val trustAnchor = result.trustAnchor.trustedCert
    if (trustAnchor != certificateChain.first()) {
        if (trustAnchor.basicConstraints < 0) {
            throw CertPathValidatorException("Trust anchor ${trustAnchor.subjectX500Principal} is not a CA certificate")
        }
        if (trustAnchor.keyUsage?.get(KEY_USAGE_KEY_CERT_SIGN) == false) {
            throw CertPathValidatorException(
                "Key usage of trust anchor ${trustAnchor.subjectX500Principal} does not allow keyCertSign"
            )
        }
    }
}

// x5c certificate chain of a signed Authorization Request, shared by the X.509 Client Identifier Prefixes
// (x509_hash, x509_san_dns). Each prefix binds its client_id to the leaf certificate in its own way; the leaf key,
// validity period, key usage and trust chain are checked the same way.

/** DER bytes of each `x5c` entry, leaf first. */
internal fun extractX5cCertificateChainBytes(jwsHeader: Map<String, Any>, className: String): List<ByteArray> {
    val certificateChain = jwsHeader[X5C] as? List<*>
    if (certificateChain.isNullOrEmpty()) {
        throw invalidRequestObject("x5c certificate chain is missing in the JWS header", className)
    }
    return certificateChain.mapIndexed { index, certificate ->
        if (certificate !is String || certificate.isBlank() || certificate.any { it.isWhitespace() }) {
            throw invalidRequestObject("x5c[$index] must be a base64-encoded DER X.509 certificate", className)
        }
        try {
            Base64.decode(certificate)
        } catch (e: DecoderException) {
            throw invalidRequestObject("x5c[$index] must be a base64-encoded DER X.509 certificate", className, e)
        }
    }
}

internal fun parseX5cCertificateChain(certificateChainBytes: List<ByteArray>, className: String): List<X509Certificate> {
    return certificateChainBytes.mapIndexed { index, certificateBytes ->
        try {
            parseX509Certificate(certificateBytes)
        } catch (e: Exception) {
            throw invalidRequestObject("x5c[$index] is not a valid DER-encoded X.509 certificate", className, e)
        }
    }
}

/**
 * Returns the leaf public key once it matches [algorithm], the leaf is valid now, allows digitalSignature and the
 * chain validates to one of [verifierTrustAnchors].
 */
internal fun validateX5cCertificateChain(
    algorithm: SignatureAlgorithm,
    certificateChain: List<X509Certificate>,
    verifierTrustAnchors: List<String>,
    className: String,
): PublicKey {
    val leafCertificate = certificateChain.first()
    validateAlgorithmMatchesKey(algorithm, leafCertificate.publicKey, className)
    validateLeafValidityPeriod(leafCertificate, className)
    validateLeafKeyUsage(leafCertificate, className)
    validateX5cTrustChain(certificateChain, verifierTrustAnchors, className)
    return leafCertificate.publicKey
}

internal fun invalidRequestObject(
    message: String,
    className: String,
    cause: Throwable? = null,
    notifyVerifier: Boolean = true,
) = OpenID4VPExceptions.InvalidData(
    message,
    className,
    OpenID4VPErrorCodes.INVALID_REQUEST_OBJECT,
    notifyVerifier = notifyVerifier,
    cause = cause
)

private fun validateAlgorithmMatchesKey(algorithm: SignatureAlgorithm, publicKey: PublicKey, className: String) {
    val isMatchingKey = when (algorithm) {
        SignatureAlgorithm.EdDSA -> publicKey.algorithm.equals("Ed25519", ignoreCase = true)
        SignatureAlgorithm.ES256 ->
            publicKey is ECPublicKey && Curve.forECParameterSpec(publicKey.params) == Curve.P_256
    }
    if (!isMatchingKey) {
        throw invalidRequestObject("Signing algorithm ${algorithm.value} does not match the leaf certificate key", className)
    }
}

private fun validateLeafValidityPeriod(certificate: X509Certificate, className: String) {
    try {
        certificate.checkValidity()
    } catch (e: CertificateExpiredException) {
        throw invalidRequestObject("Leaf certificate in x5c has expired", className, e)
    } catch (e: CertificateNotYetValidException) {
        throw invalidRequestObject("Leaf certificate in x5c is not yet valid", className, e)
    }
}

// A certificate without a keyUsage extension is accepted; one that has it must allow digitalSignature.
private fun validateLeafKeyUsage(certificate: X509Certificate, className: String) {
    val keyUsage = certificate.keyUsage ?: return
    if (!keyUsage[KEY_USAGE_DIGITAL_SIGNATURE]) {
        throw invalidRequestObject("Key usage of the leaf certificate in x5c does not allow digitalSignature", className)
    }
}

private fun validateX5cTrustChain(
    certificateChain: List<X509Certificate>,
    verifierTrustAnchors: List<String>,
    className: String,
) {
    val trustAnchors = parseVerifierTrustAnchors(verifierTrustAnchors, className)
    if (trustAnchors.isEmpty()) {
        throw invalidRequestObject(
            "No trust anchors are configured to validate the x5c certificate chain",
            className,
            notifyVerifier = false
        )
    }
    try {
        validateCertificationPath(certificateChain, trustAnchors)
    } catch (e: GeneralSecurityException) {
        throw invalidRequestObject("x5c certificate chain is not trusted: ${e.message}", className, e)
    }
}

private fun parseVerifierTrustAnchors(verifierTrustAnchors: List<String>, className: String): List<X509Certificate> {
    return verifierTrustAnchors.mapIndexed { index, trustAnchor ->
        try {
            parseX509Certificate(Base64.decode(trustAnchor))
        } catch (e: Exception) {
            throw invalidRequestObject(
                "verifierTrustAnchors[$index] in the wallet configuration is not a base64-encoded DER X.509 certificate",
                className,
                e,
                notifyVerifier = false
            )
        }
    }
}
