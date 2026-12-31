namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;
using Longs = Org.BouncyCastle.Utilities.Longs;
using OcspObjectIdentifiers = Org.BouncyCastle.Asn1.Ocsp.OcspObjectIdentifiers;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

/// <summary>
/// The C509 Extensions Registry, Section 8.8 of draft-ietf-cose-cbor-encoded-cert-21.
/// Registered values are integers in the range 1 to 2^63 - 1.
/// </summary>
/// <remarks>
/// In an int-coded extension the absolute value of the int is the registered extension
/// value and the sign carries criticality: negative for critical, positive for
/// non-critical (Section 3.1.10).
/// </remarks>
public sealed partial class C509ExtensionType {
	/// <summary>Subject Key Identifier (2.5.29.14).</summary>
	public const int SubjectKeyIdentifier = 1;

	/// <summary>Key Usage (2.5.29.15).</summary>
	public const int KeyUsage = 2;

	/// <summary>Subject Alternative Name (2.5.29.17).</summary>
	public const int SubjectAltName = 3;

	/// <summary>Basic Constraints (2.5.29.19).</summary>
	public const int BasicConstraints = 4;

	/// <summary>CRL Distribution Points (2.5.29.31).</summary>
	public const int CrlDistributionPoints = 5;

	/// <summary>Certificate Policies (2.5.29.32).</summary>
	public const int CertificatePolicies = 6;

	/// <summary>Authority Key Identifier (2.5.29.35).</summary>
	public const int AuthorityKeyIdentifier = 7;

	/// <summary>Extended Key Usage (2.5.29.37).</summary>
	public const int ExtendedKeyUsage = 8;

	/// <summary>Authority Information Access (1.3.6.1.5.5.7.1.1).</summary>
	public const int AuthorityInfoAccess = 9;

	/// <summary>Issuer Alternative Name (2.5.29.18).</summary>
	public const int IssuerAltName = 25;

	/// <summary>Name Constraints (2.5.29.30).</summary>
	public const int NameConstraints = 26;

	/// <summary>Policy Mappings (2.5.29.33).</summary>
	public const int PolicyMappings = 27;

	/// <summary>Policy Constraints (2.5.29.36).</summary>
	public const int PolicyConstraints = 28;

	/// <summary>Freshest CRL (2.5.29.46).</summary>
	public const int FreshestCrl = 29;

	/// <summary>Inhibit anyPolicy (2.5.29.54).</summary>
	public const int InhibitAnyPolicy = 30;

	/// <summary>Subject Information Access (1.3.6.1.5.5.7.1.11).</summary>
	public const int SubjectInfoAccess = 31;

	/// <summary>IPAddrBlocks (1.3.6.1.5.5.7.1.7), RFC 3779.</summary>
	public const int IpAddrBlocks = 32;

	/// <summary>AS Identifiers (1.3.6.1.5.5.7.1.8), RFC 3779.</summary>
	public const int AsIdentifiers = 33;

	/// <summary>IPAddrBlocks v2 (1.3.6.1.5.5.7.1.28), RFC 8360.</summary>
	public const int IpAddrBlocksV2 = 34;

	/// <summary>AS Identifiers v2 (1.3.6.1.5.5.7.1.29), RFC 8360.</summary>
	public const int AsIdentifiersV2 = 35;

	/// <summary>OCSP No Check (1.3.6.1.5.5.7.48.1.5), RFC 6960.</summary>
	public const int OcspNoCheck = 36;

	/// <summary>TLS Features (1.3.6.1.5.5.7.1.24), RFC 7633.</summary>
	public const int TlsFeatures = 38;

	private static readonly Map<long?, DerObjectIdentifier> codeToOid;

	private static readonly Map<DerObjectIdentifier, long?> oidToCode;

	private static void Register(long code, DerObjectIdentifier oid) {
		long? boxed = Longs.ValueOf(code);
		if (codeToOid.Put(boxed, oid) != null || oidToCode.Put(oid, boxed) != null) {
			throw new System.InvalidOperationException("duplicate registry entry: " + code);
		}
	}

	/// <summary>
	/// Return the extension object identifier a registered value stands for, or null if
	/// the value is not registered.
	/// </summary>
	public static DerObjectIdentifier GetOID(long value) {
		return codeToOid.Get(Longs.ValueOf(value));
	}

	/// <summary>
	/// Return the registered value for an extension object identifier, or null if it is
	/// not registered.
	/// </summary>
	public static long? GetValue(DerObjectIdentifier oid) {
		return oidToCode.Get(oid);
	}

	private C509ExtensionType() {
	}

	static C509ExtensionType() {
		codeToOid = new HashMap<long?, DerObjectIdentifier>();
		oidToCode = new HashMap<DerObjectIdentifier, long?>();
		{
			Register(SubjectKeyIdentifier, Extension.subjectKeyIdentifier);
			Register(KeyUsage, Extension.keyUsage);
			Register(SubjectAltName, Extension.subjectAlternativeName);
			Register(BasicConstraints, Extension.basicConstraints);
			Register(CrlDistributionPoints, Extension.cRLDistributionPoints);
			Register(CertificatePolicies, Extension.certificatePolicies);
			Register(AuthorityKeyIdentifier, Extension.authorityKeyIdentifier);
			Register(ExtendedKeyUsage, Extension.extendedKeyUsage);
			Register(AuthorityInfoAccess, Extension.authorityInfoAccess);
			Register(IssuerAltName, Extension.issuerAlternativeName);
			Register(NameConstraints, Extension.nameConstraints);
			Register(PolicyMappings, Extension.policyMappings);
			Register(PolicyConstraints, Extension.policyConstraints);
			Register(FreshestCrl, Extension.freshestCRL);
			Register(InhibitAnyPolicy, Extension.inhibitAnyPolicy);
			Register(SubjectInfoAccess, Extension.subjectInfoAccess);
			Register(IpAddrBlocks, IX509ObjectIdentifiers.IdPE.Branch("7"));
			Register(AsIdentifiers, IX509ObjectIdentifiers.IdPE.Branch("8"));
			Register(IpAddrBlocksV2, IX509ObjectIdentifiers.IdPE.Branch("28"));
			Register(AsIdentifiersV2, IX509ObjectIdentifiers.IdPE.Branch("29"));
			Register(OcspNoCheck, OcspObjectIdentifiers.id_pkix_ocsp_nocheck);
			Register(TlsFeatures, IX509ObjectIdentifiers.IdPE.Branch("24"));
		}
	}
}
