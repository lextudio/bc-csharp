namespace Org.BouncyCastle.Asn1.Plants;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>OID constants for Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs).</summary>
/// <remarks>
/// These are the production values allocated in draft-07 under the PKIX
/// arcs and unchanged in draft-08: id-alg-mtcProof and
/// id-pe-mtcCertificationAuthority-SHA256 are registered by Section 13.1 of the
/// draft, while draft-08 moved the definition of id-rdna-trustAnchorID, with the
/// same value, to Section 4.1 of draft-ietf-tls-trust-anchor-ids. The interim
/// placeholders under Cloudflare's IANA PEN that earlier drafts used for
/// experimentation have been removed and are not aliased.
/// </remarks>
public partial interface IMtcObjectIdentifiers {
	/// <summary>id-pkix OID: 1.3.6.1.5.5.7</summary>
	public static readonly DerObjectIdentifier id_pkix = new DerObjectIdentifier("1.3.6.1.5.5.7");

	/// <summary>
	/// id-alg-mtcProof, the signatureAlgorithm of a Merkle Tree Certificate
	/// (Section 6.2 of the draft): 1.3.6.1.5.5.7.6.67.
	/// </summary>
	public static readonly DerObjectIdentifier id_alg_mtcProof = IMtcObjectIdentifiers.id_pkix.Branch("6.67");

	/// <summary>
	/// id-rdna-trustAnchorID, the RDN attribute carrying a CA ID as a
	/// RELATIVE-OID in the issuer and subject fields (Section 5.1 of the
	/// draft; the attribute is defined by Section 4.1 of
	/// draft-ietf-tls-trust-anchor-ids): 1.3.6.1.5.5.7.25.3.
	/// </summary>
	public static readonly DerObjectIdentifier id_rdna_trustAnchorID = IMtcObjectIdentifiers.id_pkix.Branch("25.3");

	/// <summary>
	/// id-pe-mtcCertificationAuthority-SHA256, the CA certificate extension
	/// for a Merkle Tree CA whose issuance logs hash with SHA-256 (Section 5.5
	/// of the draft): 1.3.6.1.5.5.7.1.38. The hash function is identified by the
	/// extension type; other hash functions would be given their own extension
	/// OID.
	/// </summary>
	public static readonly DerObjectIdentifier id_pe_mtcCertificationAuthority_SHA256 = IMtcObjectIdentifiers.id_pkix.Branch("1.38");
}
