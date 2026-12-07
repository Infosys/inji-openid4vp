package io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.types

import io.mosip.openID4VP.authorizationRequest.WalletConfig
import io.mosip.openID4VP.authorizationRequest.authorizationRequestHandler.ClientIdPrefixBasedAuthorizationRequestHandler
import io.mosip.openID4VP.authorizationRequest.validateRequestObjectSigningAlgSupported
import io.mosip.openID4VP.common.encodeToBase64Url
import io.mosip.openID4VP.common.extractX5cCertificateChainBytes
import io.mosip.openID4VP.common.generateHash
import io.mosip.openID4VP.common.invalidRequestObject
import io.mosip.openID4VP.common.parseX5cCertificateChain
import io.mosip.openID4VP.common.validateX5cCertificateChain
import io.mosip.openID4VP.constants.ClientIdPrefix
import io.mosip.openID4VP.constants.SignatureAlgorithm
import io.mosip.openID4VP.constants.SpecVersion
import io.mosip.openID4VP.exceptions.OpenID4VPExceptions
import io.mosip.openID4VP.responseModeHandler.ResponseDispatchInfo
import java.security.PublicKey

private val className = X509HashPrefixAuthorizationRequestHandler::class.simpleName!!

private val CERTIFICATE_HASH_PATTERN = Regex("^[A-Za-z0-9_-]{43}$")

class X509HashPrefixAuthorizationRequestHandler(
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
    private val certificateHash = clientId.removePrefix("${ClientIdPrefix.X509_HASH.value}:")

    override fun validateClientId() {
        if (!walletConfig.clientIdPrefixesSupported.contains(ClientIdPrefix.X509_HASH)) {
            throw OpenID4VPExceptions.InvalidData(
                "client_id_prefix ${ClientIdPrefix.X509_HASH.value} is not supported by wallet",
                className
            )
        }
        if (!CERTIFICATE_HASH_PATTERN.matches(certificateHash)) {
            throw OpenID4VPExceptions.InvalidData(
                "client_id must be ${ClientIdPrefix.X509_HASH.value}:<base64url-encoded SHA-256 hash of the leaf certificate>",
                className
            )
        }
    }

    override fun isSignedRequestSupported(): Boolean {
        return true
    }

    override fun isUnsignedRequestSupported(): Boolean {
        return false
    }

    override fun clientIdPrefix(): String {
        return ClientIdPrefix.X509_HASH.value
    }

    override fun confirmSpecVersionIdentifiedFromRequest(): Boolean {
        return specVersion == SpecVersion.V1
    }

    override fun extractPublicKey(algorithm: SignatureAlgorithm, jwsHeader: Map<String, Any>): PublicKey {
        val certificateChainBytes = extractX5cCertificateChainBytes(jwsHeader, className)

        if (encodeToBase64Url(generateHash(certificateChainBytes.first())) != certificateHash) {
            throw invalidRequestObject(
                "Certificate hash mismatch: the SHA-256 hash of the leaf certificate in x5c does not match the hash in the client_id",
                className
            )
        }

        val certificateChain = parseX5cCertificateChain(certificateChainBytes, className)

        return validateX5cCertificateChain(algorithm, certificateChain, walletConfig.verifierTrustAnchors, className)
    }

    override fun getWalletMetadata(walletConfig: WalletConfig): Map<String, Any> {
        validateRequestObjectSigningAlgSupported(walletConfig)
        return walletConfig.toWalletMetadata(specVersion)
    }
}
