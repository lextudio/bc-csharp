namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;
using Longs = Org.BouncyCastle.Utilities.Longs;
using OcspObjectIdentifiers = Org.BouncyCastle.Asn1.Ocsp.OcspObjectIdentifiers;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

/*
 * The C509 Extensions Registry, Section 8.8 of draft-ietf-cose-cbor-encoded-cert-21.
 * Registered values are integers in the range 1 to 2^63 - 1.
 * <p>
 * In an int-coded extension the absolute value of the int is the registered extension
 * value and the sign carries criticality: negative for critical, positive for
 * non-critical (Section 3.1.10).
 */
public sealed partial class C509ExtensionType {
	/* Subject Key Identifier (2.5.29.14). */
	public const int SUBJECT_KEY_IDENTIFIER = 1;

	/* Key Usage (2.5.29.15). */
	public const int KEY_USAGE = 2;

	/* Subject Alternative Name (2.5.29.17). */
	public const int SUBJECT_ALT_NAME = 3;

	/* Basic Constraints (2.5.29.19). */
	public const int BASIC_CONSTRAINTS = 4;

	/* CRL Distribution Points (2.5.29.31). */
	public const int CRL_DISTRIBUTION_POINTS = 5;

	/* Certificate Policies (2.5.29.32). */
	public const int CERTIFICATE_POLICIES = 6;

	/* Authority Key Identifier (2.5.29.35). */
	public const int AUTHORITY_KEY_IDENTIFIER = 7;

	/* Extended Key Usage (2.5.29.37). */
	public const int EXTENDED_KEY_USAGE = 8;

	/* Authority Information Access (1.3.6.1.5.5.7.1.1). */
	public const int AUTHORITY_INFO_ACCESS = 9;

	/* Issuer Alternative Name (2.5.29.18). */
	public const int ISSUER_ALT_NAME = 25;

	/* Name Constraints (2.5.29.30). */
	public const int NAME_CONSTRAINTS = 26;

	/* Policy Mappings (2.5.29.33). */
	public const int POLICY_MAPPINGS = 27;

	/* Policy Constraints (2.5.29.36). */
	public const int POLICY_CONSTRAINTS = 28;

	/* Freshest CRL (2.5.29.46). */
	public const int FRESHEST_CRL = 29;

	/* Inhibit anyPolicy (2.5.29.54). */
	public const int INHIBIT_ANY_POLICY = 30;

	/* Subject Information Access (1.3.6.1.5.5.7.1.11). */
	public const int SUBJECT_INFO_ACCESS = 31;

	/* IPAddrBlocks (1.3.6.1.5.5.7.1.7), RFC 3779. */
	public const int IP_ADDR_BLOCKS = 32;

	/* AS Identifiers (1.3.6.1.5.5.7.1.8), RFC 3779. */
	public const int AS_IDENTIFIERS = 33;

	/* IPAddrBlocks v2 (1.3.6.1.5.5.7.1.28), RFC 8360. */
	public const int IP_ADDR_BLOCKS_V2 = 34;

	/* AS Identifiers v2 (1.3.6.1.5.5.7.1.29), RFC 8360. */
	public const int AS_IDENTIFIERS_V2 = 35;

	/* OCSP No Check (1.3.6.1.5.5.7.48.1.5), RFC 6960. */
	public const int OCSP_NO_CHECK = 36;

	/* TLS Features (1.3.6.1.5.5.7.1.24), RFC 7633. */
	public const int TLS_FEATURES = 38;

	private static readonly Map<long?, DerObjectIdentifier> codeToOid;

	private static readonly Map<DerObjectIdentifier, long?> oidToCode;

	private static void Register(long code, DerObjectIdentifier oid) {
		long? boxed = Longs.ValueOf(code);
		if (codeToOid.Put(boxed, oid) != null || oidToCode.Put(oid, boxed) != null) {
			throw new System.InvalidOperationException("duplicate registry entry: " + code);
		}
	}

	/*
	 * Return the extension object identifier a registered value stands for, or null if
	 * the value is not registered.
	 */
	public static DerObjectIdentifier GetOID(long value) {
		return codeToOid.Get(Longs.ValueOf(value));
	}

	/*
	 * Return the registered value for an extension object identifier, or null if it is
	 * not registered.
	 */
	public static long? GetValue(DerObjectIdentifier oid) {
		return oidToCode.Get(oid);
	}

	private C509ExtensionType() {
	}

	static C509ExtensionType() {
		codeToOid = new HashMap<long?, DerObjectIdentifier>();
		oidToCode = new HashMap<DerObjectIdentifier, long?>();
		{
			Register(SUBJECT_KEY_IDENTIFIER, Extension.subjectKeyIdentifier);
			Register(KEY_USAGE, Extension.keyUsage);
			Register(SUBJECT_ALT_NAME, Extension.subjectAlternativeName);
			Register(BASIC_CONSTRAINTS, Extension.basicConstraints);
			Register(CRL_DISTRIBUTION_POINTS, Extension.cRLDistributionPoints);
			Register(CERTIFICATE_POLICIES, Extension.certificatePolicies);
			Register(AUTHORITY_KEY_IDENTIFIER, Extension.authorityKeyIdentifier);
			Register(EXTENDED_KEY_USAGE, Extension.extendedKeyUsage);
			Register(AUTHORITY_INFO_ACCESS, Extension.authorityInfoAccess);
			Register(ISSUER_ALT_NAME, Extension.issuerAlternativeName);
			Register(NAME_CONSTRAINTS, Extension.nameConstraints);
			Register(POLICY_MAPPINGS, Extension.policyMappings);
			Register(POLICY_CONSTRAINTS, Extension.policyConstraints);
			Register(FRESHEST_CRL, Extension.freshestCRL);
			Register(INHIBIT_ANY_POLICY, Extension.inhibitAnyPolicy);
			Register(SUBJECT_INFO_ACCESS, Extension.subjectInfoAccess);
			Register(IP_ADDR_BLOCKS, X509ObjectIdentifiers.IdPE.Branch("7"));
			Register(AS_IDENTIFIERS, X509ObjectIdentifiers.IdPE.Branch("8"));
			Register(IP_ADDR_BLOCKS_V2, X509ObjectIdentifiers.IdPE.Branch("28"));
			Register(AS_IDENTIFIERS_V2, X509ObjectIdentifiers.IdPE.Branch("29"));
			Register(OCSP_NO_CHECK, OcspObjectIdentifiers.id_pkix_ocsp_nocheck);
			Register(TLS_FEATURES, X509ObjectIdentifiers.IdPE.Branch("24"));
		}
	}
}
