package io.mosip.openID4VP.dcql.query

import io.mosip.openID4VP.authorizationRequest.Validatable
import io.mosip.openID4VP.constants.FormatType
import io.mosip.openID4VP.exceptions.OpenID4VPExceptions
import kotlinx.serialization.Serializable

val VALID_ID_PATTERN = Regex("^[a-zA-Z0-9_-]+$")
const val DCQL_QUERY_CLASS_NAME = "DCQLQuery"
const val CREDENTIAL_QUERY_CLASS_NAME = "CredentialQuery"
const val CREDENTIAL_SET_QUERY_CLASS_NAME = "CredentialSetQuery"
const val CLAIM_VALUE_CLASS_NAME = "ClaimValue"
const val CLAIMS_QUERY_CLASS_NAME = "ClaimsQuery"
private const val DOCTYPE_VALUE = "doctype_value"
private const val VCT_VALUES = "vct_values"
private const val TYPE_VALUES = "type_values"
private val REQUIRED_META_KEYS = setOf(DOCTYPE_VALUE, VCT_VALUES, TYPE_VALUES)

// Parsing drops JSON null, which would turn {"doctype_value": null} into an empty meta that matches everything
internal fun rejectNullRequiredMeta(keysWithNullValue: Collection<String>) {
    val nullKey = keysWithNullValue.firstOrNull { it in REQUIRED_META_KEYS } ?: return
    throw OpenID4VPExceptions.InvalidData(
        "meta.$nullKey must not be null", CREDENTIAL_QUERY_CLASS_NAME
    )
}

@Serializable(with = DCQLQuerySerializer::class)
data class DCQLQuery(
    val credentials: List<CredentialQuery>,
    val credentialSets: List<CredentialSetQuery>? = null
) : Validatable, java.io.Serializable {

    init {
        validate()
    }

    override fun validate() {
        if (credentials.isEmpty()) {
            throw OpenID4VPExceptions.InvalidInput(
                listOf("dcql_query", "credentials"), null, DCQL_QUERY_CLASS_NAME
            )
        }

        val credentialQueryIds = credentials.map { it.id }
        if (credentialQueryIds.size != credentialQueryIds.toSet().size) {
            throw OpenID4VPExceptions.InvalidData(
                "Credential Query ids must be unique within dcql_query",
                DCQL_QUERY_CLASS_NAME
            )
        }

        for (credentialQuery in credentials) {
            credentialQuery.validate()
        }

        credentialSets?.let { sets ->
            if (sets.isEmpty()) {
                throw OpenID4VPExceptions.InvalidInput(
                    listOf("dcql_query", "credential_sets"), null, DCQL_QUERY_CLASS_NAME
                )
            }
            for (credentialSet in sets) {
                credentialSet.validateCredentialIdReferences(credentialQueryIds.toSet())
            }
        }
    }
}

data class CredentialQuery(
    val id: String,
    val format: String,
    val multiple: Boolean = false,
    val meta: Map<String, Any?> = emptyMap(),
    val requireCryptographicHolderBinding: Boolean = true,
    val claims: List<ClaimsQuery>? = null,
    val claimSets: List<List<String>>? = null
) : java.io.Serializable {
    // Empty meta places no constraints; a non-empty meta must carry the key for its format
    private fun validateRequiredMeta() {
        if (meta.isEmpty()) return
        val invalid = when (format) {
            FormatType.MSO_MDOC.value ->
                if ((meta[DOCTYPE_VALUE] as? String).isNullOrBlank()) {
                    "meta.$DOCTYPE_VALUE must be a non-empty string for an mso_mdoc Credential Query"
                } else null

            FormatType.VC_SD_JWT.value, FormatType.DC_SD_JWT.value ->
                if (!isNonEmptyListOf(meta[VCT_VALUES]) { it is String && it.isNotBlank() }) {
                    "meta.$VCT_VALUES must be a non-empty array of non-empty strings for a $format Credential Query"
                } else null

            FormatType.LDP_VC.value ->
                if (!isNonEmptyListOf(meta[TYPE_VALUES]) { inner -> isNonEmptyListOf(inner) { it is String && it.isNotBlank() } }) {
                    "meta.$TYPE_VALUES must be a non-empty array of non-empty string arrays for an ldp_vc Credential Query"
                } else null

            else -> null
        }
        if (invalid != null) {
            throw OpenID4VPExceptions.InvalidData(invalid, CREDENTIAL_QUERY_CLASS_NAME)
        }
    }

    private fun isNonEmptyListOf(value: Any?, elementIsValid: (Any?) -> Boolean): Boolean =
        value is List<*> && value.isNotEmpty() && value.all(elementIsValid)

    internal fun validate() {
        if (!VALID_ID_PATTERN.matches(id)) {
            throw OpenID4VPExceptions.InvalidData(
                "Credential Query id must consist of alphanumeric, underscore or hyphen characters",
                CREDENTIAL_QUERY_CLASS_NAME
            )
        }

        if (format.isBlank()) {
            throw OpenID4VPExceptions.InvalidInput(
                listOf("credential_query", "format"), null, CREDENTIAL_QUERY_CLASS_NAME
            )
        }

        validateRequiredMeta()

        claims?.let { claimsList ->
            if (claimsList.isEmpty()) {
                throw OpenID4VPExceptions.InvalidInput(
                    listOf("credential_query", "claims"), null, CREDENTIAL_QUERY_CLASS_NAME
                )
            }

            val claimIds = claimsList.mapNotNull { it.id }
            if (claimIds.size != claimIds.toSet().size) {
                throw OpenID4VPExceptions.InvalidData(
                    "Claim ids must be unique within a Credential Query",
                    CREDENTIAL_QUERY_CLASS_NAME
                )
            }

            for (claim in claimsList) {
                claim.validate(isClaimSetsAvailable = claimSets != null)
            }
        }

        claimSets?.let { sets ->
            if (claims == null) {
                throw OpenID4VPExceptions.InvalidData(
                    "claim_sets must not be present when claims is absent",
                    CREDENTIAL_QUERY_CLASS_NAME
                )
            }
            if (sets.isEmpty()) {
                throw OpenID4VPExceptions.InvalidInput(
                    listOf("credential_query", "claim_sets"), null, CREDENTIAL_QUERY_CLASS_NAME
                )
            }
            val validClaimIds = claims.mapNotNull { it.id }.toSet()
            for (claimSet in sets) {
                if (claimSet.isEmpty()) {
                    throw OpenID4VPExceptions.InvalidInput(
                        listOf("credential_query", "claim_sets"), null, CREDENTIAL_QUERY_CLASS_NAME
                    )
                }
                for (claimId in claimSet) {
                    if (!validClaimIds.contains(claimId)) {
                        throw OpenID4VPExceptions.InvalidData(
                            "claim_sets references unknown claim id '$claimId'",
                            CREDENTIAL_QUERY_CLASS_NAME
                        )
                    }
                }
            }
        }
    }
}

data class CredentialSetQuery(
    val options: List<List<String>>,
    val required: Boolean = true
) : java.io.Serializable {
    init {
        validate()
    }

    private fun validate() {
        if (options.isEmpty()) {
            throw OpenID4VPExceptions.InvalidInput(
                listOf("credential_set_query", "options"), null, CREDENTIAL_SET_QUERY_CLASS_NAME
            )
        }
        for (option in options) {
            if (option.isEmpty()) {
                throw OpenID4VPExceptions.InvalidInput(
                    listOf("credential_set_query", "options"), null, CREDENTIAL_SET_QUERY_CLASS_NAME
                )
            }
        }
    }

    internal fun validateCredentialIdReferences(credentialQueryIds: Set<String>) {
        for (option in options) {
            for (credentialQueryIdentifier in option) {
                if (!credentialQueryIds.contains(credentialQueryIdentifier)) {
                    throw OpenID4VPExceptions.InvalidData(
                        "credential_sets references unknown credential id '$credentialQueryIdentifier'",
                        CREDENTIAL_SET_QUERY_CLASS_NAME
                    )
                }
            }
        }
    }
}

sealed class ClaimValue : java.io.Serializable {
    data class StringValue(val value: String) : ClaimValue()
    data class LongValue(val value: Long) : ClaimValue()
    data class BoolValue(val value: Boolean) : ClaimValue()

    companion object {
        fun from(value: Any?): ClaimValue {
            return when (value) {
                is Boolean -> BoolValue(value)
                is Int -> LongValue(value.toLong())
                is Long -> LongValue(value)
                is String -> StringValue(value)
                else -> throw OpenID4VPExceptions.InvalidData(
                    "Claim value must be a string, integer, or boolean",
                    CLAIM_VALUE_CLASS_NAME
                )
            }
        }
    }
}

data class ClaimsQuery(
    val id: String? = null,
    val path: List<Any?>,
    val values: List<ClaimValue>? = null
) : java.io.Serializable {
    internal fun validate(isClaimSetsAvailable: Boolean) {
        if (isClaimSetsAvailable && id == null) {
            throw OpenID4VPExceptions.InvalidData(
                "Claims with claim_sets must have an id",
                CLAIMS_QUERY_CLASS_NAME
            )
        }

        id?.let {
            if (!VALID_ID_PATTERN.matches(it)) {
                throw OpenID4VPExceptions.InvalidData(
                    "Claims Query id must consist of alphanumeric, underscore or hyphen characters",
                    CLAIMS_QUERY_CLASS_NAME
                )
            }
        }

        if (path.isEmpty()) {
            throw OpenID4VPExceptions.InvalidInput(
                listOf("claims_query", "path"), null, CLAIMS_QUERY_CLASS_NAME
            )
        }

        values?.let {
            if (it.isEmpty()) {
                throw OpenID4VPExceptions.InvalidInput(
                    listOf("claims_query", "values"), null, CLAIMS_QUERY_CLASS_NAME
                )
            }
        }
    }
}