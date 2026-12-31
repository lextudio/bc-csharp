namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IMiscObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Misc.IMiscObjectIdentifiers;

public partial interface IX509ObjectIdentifiers {
	public static readonly DerObjectIdentifier attributeType = (new DerObjectIdentifier("2.5.4")).Intern();

	/// <summary>Subject RDN components: commonName = 2.5.4.3</summary>
	public static readonly DerObjectIdentifier CommonName = IX509ObjectIdentifiers.attributeType.Branch("3").Intern();

	/// <summary>Subject RDN components: countryName = 2.5.4.6</summary>
	public static readonly DerObjectIdentifier CountryName = IX509ObjectIdentifiers.attributeType.Branch("6").Intern();

	/// <summary>Subject RDN components: localityName = 2.5.4.7</summary>
	public static readonly DerObjectIdentifier LocalityName = IX509ObjectIdentifiers.attributeType.Branch("7").Intern();

	/// <summary>Subject RDN components: stateOrProvinceName = 2.5.4.8</summary>
	public static readonly DerObjectIdentifier StateOrProvinceName = IX509ObjectIdentifiers.attributeType.Branch("8").Intern();

	/// <summary>Subject RDN components: organization = 2.5.4.10</summary>
	public static readonly DerObjectIdentifier Organization = IX509ObjectIdentifiers.attributeType.Branch("10").Intern();

	/// <summary>Subject RDN components: organizationalUnitName = 2.5.4.11</summary>
	public static readonly DerObjectIdentifier OrganizationalUnitName = IX509ObjectIdentifiers.attributeType.Branch("11").Intern();

	/// <summary>Subject RDN components: telephone_number = 2.5.4.20</summary>
	public static readonly DerObjectIdentifier id_at_telephoneNumber = IX509ObjectIdentifiers.attributeType.Branch("20").Intern();

	/// <summary>Subject RDN components: name = 2.5.4.41</summary>
	public static readonly DerObjectIdentifier id_at_name = IX509ObjectIdentifiers.attributeType.Branch("41").Intern();

	/// <summary>Subject RDN components: organizationIdentifier = 2.5.4.97</summary>
	public static readonly DerObjectIdentifier id_at_organizationIdentifier = IX509ObjectIdentifiers.attributeType.Branch("97").Intern();

	/// <summary>
	/// id-SHA1 OBJECT IDENTIFIER ::=
	///   {iso(1) identified-organization(3) oiw(14) secsig(3) algorithms(2) 26 }
	/// </summary>
	/// <remarks>OID: 1.3.14.3.2.26</remarks>
	public static readonly DerObjectIdentifier IdSha1 = (new DerObjectIdentifier("1.3.14.3.2.26")).Intern();

	/// <summary>
	/// ripemd160 OBJECT IDENTIFIER ::=
	///      {iso(1) identified-organization(3) TeleTrust(36) algorithm(3) hashAlgorithm(2) RIPEMD-160(1)}
	/// </summary>
	/// <remarks>OID: 1.3.36.3.2.1</remarks>
	public static readonly DerObjectIdentifier RipeMD160 = (new DerObjectIdentifier("1.3.36.3.2.1")).Intern();

	/// <summary>
	/// ripemd160WithRSAEncryption OBJECT IDENTIFIER ::=
	///      {iso(1) identified-organization(3) TeleTrust(36) algorithm(3) signatureAlgorithm(3) rsaSignature(1) rsaSignatureWithripemd160(2) }
	/// </summary>
	/// <remarks>OID: 1.3.36.3.3.1.2</remarks>
	public static readonly DerObjectIdentifier RipeMD160WithRsaEncryption = (new DerObjectIdentifier("1.3.36.3.3.1.2")).Intern();

	/// <summary>OID: 2.5.8.1.1</summary>
	public static readonly DerObjectIdentifier IdEARsa = (new DerObjectIdentifier("2.5.8.1.1")).Intern();

	/// <summary>id-pkix OID: 1.3.6.1.5.5.7</summary>
	public static readonly DerObjectIdentifier IdPkix = new DerObjectIdentifier("1.3.6.1.5.5.7");

	/// <summary>private internet extensions; OID = 1.3.6.1.5.5.7.1</summary>
	public static readonly DerObjectIdentifier IdPE = IX509ObjectIdentifiers.IdPkix.Branch("1");

	/// <summary>
	/// id-pe-relatedCert OBJECT IDENTIFIER ::= { iso(1)
	///        identified-organization(3) dod(6) internet(1)
	///        security(5) mechanisms(5) pkix(7) pe(1) 36 }
	/// </summary>
	/// <remarks>
	/// Per RFC 9763 sec. 3, the <c>RelatedCertificate</c> certificate
	/// extension. The extension MUST
	/// appear in an end-entity certificate only, SHOULD NOT be marked critical,
	/// and carries a digest of one previously-issued certificate (the "related
	/// certificate") that the CA is asserting belongs to the same end entity —
	/// the mechanism that lets a verifier link a classical and a post-quantum
	/// certificate during hybrid PQ migration without requiring composite
	/// signature algorithms.
	/// </remarks>
	public static readonly DerObjectIdentifier id_pe_relatedCert = IX509ObjectIdentifiers.IdPE.Branch("36");

	/// <summary>1.3.6.1.5.5.7.6</summary>
	public static readonly DerObjectIdentifier pkix_algorithms = IX509ObjectIdentifiers.IdPkix.Branch("6");

	/// <summary>
	/// id-RSASSA-PSS-SHAKE128  OBJECT IDENTIFIER  ::=  { iso(1)
	///             identified-organization(3) dod(6) internet(1)
	///             security(5) mechanisms(5) pkix(7) algorithms(6) 30 }
	/// </summary>
	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE128 = IX509ObjectIdentifiers.pkix_algorithms.Branch("30");

	/// <summary>
	/// id-RSASSA-PSS-SHAKE256  OBJECT IDENTIFIER  ::=  { iso(1)
	///             identified-organization(3) dod(6) internet(1)
	///             security(5) mechanisms(5) pkix(7) algorithms(6) 31 }
	/// </summary>
	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE256 = IX509ObjectIdentifiers.pkix_algorithms.Branch("31");

	/// <summary>
	/// id-ecdsa-with-shake128 OBJECT IDENTIFIER  ::=  { iso(1)
	///        identified-organization(3) dod(6) internet(1)
	///        security(5) mechanisms(5) pkix(7) algorithms(6) 32 }
	/// </summary>
	public static readonly DerObjectIdentifier id_ecdsa_with_shake128 = IX509ObjectIdentifiers.pkix_algorithms.Branch("32");

	/// <summary>
	/// id-ecdsa-with-shake256 OBJECT IDENTIFIER  ::=  { iso(1)
	///         identified-organization(3) dod(6) internet(1)
	///         security(5) mechanisms(5) pkix(7) algorithms(6) 33 }
	/// </summary>
	public static readonly DerObjectIdentifier id_ecdsa_with_shake256 = IX509ObjectIdentifiers.pkix_algorithms.Branch("33");

	/// <summary>id-alg-noSignature OBJECT IDENTIFIER ::= {id-pkix id-alg(6) 2}</summary>
	public static readonly DerObjectIdentifier id_alg_noSignature = IX509ObjectIdentifiers.pkix_algorithms.Branch("2");

	/// <summary>id-alg-unsigned OBJECT IDENTIFIER ::= {id-pkix id-alg(6) 36}</summary>
	public static readonly DerObjectIdentifier id_alg_unsigned = IX509ObjectIdentifiers.pkix_algorithms.Branch("36");

	/// <summary>1.3.6.1.5.5.7.9</summary>
	public static readonly DerObjectIdentifier id_pda = IX509ObjectIdentifiers.IdPkix.Branch("9");

	/// <summary>id-pkix OID:         1.3.6.1.5.5.7.48</summary>
	public static readonly DerObjectIdentifier IdAD = IX509ObjectIdentifiers.IdPkix.Branch("48");

	/// <summary>id-ad-caIssuers OID: 1.3.6.1.5.5.7.48.2</summary>
	public static readonly DerObjectIdentifier IdADCAIssuers = IX509ObjectIdentifiers.IdAD.Branch("2").Intern();

	/// <summary>id-ad-ocsp OID:      1.3.6.1.5.5.7.48.1</summary>
	public static readonly DerObjectIdentifier IdADOcsp = IX509ObjectIdentifiers.IdAD.Branch("1").Intern();

	/// <summary>OID for ocsp uri in AuthorityInformationAccess extension</summary>
	public static readonly DerObjectIdentifier OcspAccessMethod = IX509ObjectIdentifiers.IdADOcsp;

	/// <summary>OID for crl uri in AuthorityInformationAccess extension</summary>
	public static readonly DerObjectIdentifier CrlAccessMethod = IX509ObjectIdentifiers.IdADCAIssuers;

	/// <summary>ISO ARC for standard certificate and CRL extensions</summary>
	/// <remarks>OID: 2.5.29</remarks>
	public static readonly DerObjectIdentifier id_ce = new DerObjectIdentifier("2.5.29");

	/// <summary>
	/// Google's Certificate Transparency arc, the parent of the OIDs defined
	/// by RFC 6962. Not under the standard PKIX id-pe / id-ce trees because
	/// the values predate RFC 6962's transition to IETF process.
	/// </summary>
	/// <remarks>OID: 1.3.6.1.4.1.11129.2.4</remarks>
	public static readonly DerObjectIdentifier id_ct = new DerObjectIdentifier("1.3.6.1.4.1.11129.2.4");

	/// <summary>
	/// RFC 6962 sec. 3.3 / RFC 9162 sec. 4.1 — certificate extension carrying
	/// the TLS-encoded <c>SignedCertificateTimestampList</c> for a server
	/// certificate.
	/// </summary>
	/// <remarks>OID: 1.3.6.1.4.1.11129.2.4.2</remarks>
	public static readonly DerObjectIdentifier id_ce_ct_embeddedSCTList = IX509ObjectIdentifiers.id_ct.Branch("2");

	/// <summary>
	/// RFC 6962 sec. 3.1 / RFC 9162 sec. 4.2 — the precertificate-poison
	/// critical extension that marks a CMS as a precertificate (i.e. not a
	/// valid TLS certificate, used only for CT log submission).
	/// </summary>
	/// <remarks>OID: 1.3.6.1.4.1.11129.2.4.3</remarks>
	public static readonly DerObjectIdentifier id_ce_ct_precertPoison = IX509ObjectIdentifiers.id_ct.Branch("3");

	/// <summary>
	/// RFC 6962 sec. 3.1 — Extended Key Usage identifier for an intermediate
	/// CA delegated to sign precertificates.
	/// </summary>
	/// <remarks>OID: 1.3.6.1.4.1.11129.2.4.4</remarks>
	public static readonly DerObjectIdentifier id_kp_ct_precertSigning = IX509ObjectIdentifiers.id_ct.Branch("4");

	/// <summary>
	/// RFC 6962 sec. 3.3 — OCSP response extension carrying a TLS-encoded
	/// <c>SignedCertificateTimestampList</c> when SCTs are delivered through
	/// an OCSP stapling response rather than embedded in the certificate.
	/// </summary>
	/// <remarks>OID: 1.3.6.1.4.1.11129.2.4.5</remarks>
	public static readonly DerObjectIdentifier id_ocsp_ct_sctList = IX509ObjectIdentifiers.id_ct.Branch("5");

	/// <summary>
	/// RFC 9162 sec. 7.1 — the Transparency Information X.509v3 extension,
	/// the CT v2 replacement for <see cref="IX509ObjectIdentifiers.id_ce_ct_embeddedSCTList"/>. Carries a
	/// TLS-encoded <c>TransItemList</c> whose entries are typed under the
	/// <c>VersionedTransType</c> registry. RFC 9162 deliberately drops the
	/// poison extension and precertificate-signing EKU concepts from v1;
	/// those constants (<see cref="IX509ObjectIdentifiers.id_ce_ct_precertPoison"/> and
	/// <see cref="IX509ObjectIdentifiers.id_kp_ct_precertSigning"/>) have no v2 counterpart.
	/// </summary>
	/// <remarks>OID: 1.3.101.75</remarks>
	public static readonly DerObjectIdentifier id_ce_ct_transparencyInformation = (new DerObjectIdentifier("1.3.101.75")).Intern();

	/// <summary>
	/// RFC 9162 sec. 3.2 — the CMS <c>eContentType</c> for a CT v2
	/// precertificate. The v2 precertificate is wrapped as a CMS SignedData
	/// object whose encapContentInfo carries this content type, replacing
	/// the v1 approach of issuing a separate precertificate with a critical
	/// poison extension.
	/// </summary>
	/// <remarks>OID: 1.3.101.78</remarks>
	public static readonly DerObjectIdentifier id_ct_precertificate = (new DerObjectIdentifier("1.3.101.78")).Intern();

	/// <summary>
	/// id-PasswordBasedMac OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	///          us(840) nt(113533) nsn(7) algorithms(66) 13 }
	/// </summary>
	/// <remarks>Deprecated. Use CRMFObjectIdentifiers.passwordBasedMac instead</remarks>
	public static readonly DerObjectIdentifier id_PasswordBasedMac = IMiscObjectIdentifiers.entrust.Branch("66.13");
}
