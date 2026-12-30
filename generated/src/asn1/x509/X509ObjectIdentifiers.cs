namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IMiscObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Misc.IMiscObjectIdentifiers;

public partial interface X509ObjectIdentifiers {
	public static readonly DerObjectIdentifier attributeType = (new DerObjectIdentifier("2.5.4")).Intern();

	/* Subject RDN components: commonName = 2.5.4.3 */
	public static readonly DerObjectIdentifier CommonName = X509ObjectIdentifiers.attributeType.Branch("3").Intern();

	/* Subject RDN components: countryName = 2.5.4.6 */
	public static readonly DerObjectIdentifier CountryName = X509ObjectIdentifiers.attributeType.Branch("6").Intern();

	/* Subject RDN components: localityName = 2.5.4.7 */
	public static readonly DerObjectIdentifier LocalityName = X509ObjectIdentifiers.attributeType.Branch("7").Intern();

	/* Subject RDN components: stateOrProvinceName = 2.5.4.8 */
	public static readonly DerObjectIdentifier StateOrProvinceName = X509ObjectIdentifiers.attributeType.Branch("8").Intern();

	/* Subject RDN components: organization = 2.5.4.10 */
	public static readonly DerObjectIdentifier Organization = X509ObjectIdentifiers.attributeType.Branch("10").Intern();

	/* Subject RDN components: organizationalUnitName = 2.5.4.11 */
	public static readonly DerObjectIdentifier OrganizationalUnitName = X509ObjectIdentifiers.attributeType.Branch("11").Intern();

	/* Subject RDN components: telephone_number = 2.5.4.20 */
	public static readonly DerObjectIdentifier id_at_telephoneNumber = X509ObjectIdentifiers.attributeType.Branch("20").Intern();

	/* Subject RDN components: name = 2.5.4.41 */
	public static readonly DerObjectIdentifier id_at_name = X509ObjectIdentifiers.attributeType.Branch("41").Intern();

	/* Subject RDN components: organizationIdentifier = 2.5.4.97 */
	public static readonly DerObjectIdentifier id_at_organizationIdentifier = X509ObjectIdentifiers.attributeType.Branch("97").Intern();

	/*
	 * id-SHA1 OBJECT IDENTIFIER ::=
	 *   {iso(1) identified-organization(3) oiw(14) secsig(3) algorithms(2) 26 }
	 * <p>
	 * OID: 1.3.14.3.2.26
	 */
	public static readonly DerObjectIdentifier IdSha1 = (new DerObjectIdentifier("1.3.14.3.2.26")).Intern();

	/*
	 * ripemd160 OBJECT IDENTIFIER ::=
	 *      {iso(1) identified-organization(3) TeleTrust(36) algorithm(3) hashAlgorithm(2) RIPEMD-160(1)}
	 * <p>
	 * OID: 1.3.36.3.2.1
	 */
	public static readonly DerObjectIdentifier RipeMD160 = (new DerObjectIdentifier("1.3.36.3.2.1")).Intern();

	/*
	 * ripemd160WithRSAEncryption OBJECT IDENTIFIER ::=
	 *      {iso(1) identified-organization(3) TeleTrust(36) algorithm(3) signatureAlgorithm(3) rsaSignature(1) rsaSignatureWithripemd160(2) }
	 * <p>
	 * OID: 1.3.36.3.3.1.2
	 */
	public static readonly DerObjectIdentifier RipeMD160WithRsaEncryption = (new DerObjectIdentifier("1.3.36.3.3.1.2")).Intern();

	/* OID: 2.5.8.1.1  */
	public static readonly DerObjectIdentifier IdEARsa = (new DerObjectIdentifier("2.5.8.1.1")).Intern();

	/* id-pkix OID: 1.3.6.1.5.5.7
	 */
	public static readonly DerObjectIdentifier IdPkix = new DerObjectIdentifier("1.3.6.1.5.5.7");

	/*
	 * private internet extensions; OID = 1.3.6.1.5.5.7.1
	 */
	public static readonly DerObjectIdentifier IdPE = X509ObjectIdentifiers.IdPkix.Branch("1");

	/*
	 * id-pe-relatedCert OBJECT IDENTIFIER ::= { iso(1)
	 *        identified-organization(3) dod(6) internet(1)
	 *        security(5) mechanisms(5) pkix(7) pe(1) 36 }
	 * <p>
	 * Per RFC 9763 sec. 3, the {@code RelatedCertificate} certificate
	 * extension. The extension MUST
	 * appear in an end-entity certificate only, SHOULD NOT be marked critical,
	 * and carries a digest of one previously-issued certificate (the "related
	 * certificate") that the CA is asserting belongs to the same end entity —
	 * the mechanism that lets a verifier link a classical and a post-quantum
	 * certificate during hybrid PQ migration without requiring composite
	 * signature algorithms.
	 */
	public static readonly DerObjectIdentifier id_pe_relatedCert = X509ObjectIdentifiers.IdPE.Branch("36");

	/* 1.3.6.1.5.5.7.6 */
	public static readonly DerObjectIdentifier pkix_algorithms = X509ObjectIdentifiers.IdPkix.Branch("6");

	/*
	 *    id-RSASSA-PSS-SHAKE128  OBJECT IDENTIFIER  ::=  { iso(1)
	 *             identified-organization(3) dod(6) internet(1)
	 *             security(5) mechanisms(5) pkix(7) algorithms(6) 30 }
	 */
	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE128 = X509ObjectIdentifiers.pkix_algorithms.Branch("30");

	/*
	 *    id-RSASSA-PSS-SHAKE256  OBJECT IDENTIFIER  ::=  { iso(1)
	 *             identified-organization(3) dod(6) internet(1)
	 *             security(5) mechanisms(5) pkix(7) algorithms(6) 31 }
	 */
	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE256 = X509ObjectIdentifiers.pkix_algorithms.Branch("31");

	/*
	 * id-ecdsa-with-shake128 OBJECT IDENTIFIER  ::=  { iso(1)
	 *        identified-organization(3) dod(6) internet(1)
	 *        security(5) mechanisms(5) pkix(7) algorithms(6) 32 }
	 */
	public static readonly DerObjectIdentifier id_ecdsa_with_shake128 = X509ObjectIdentifiers.pkix_algorithms.Branch("32");

	/*
	 * id-ecdsa-with-shake256 OBJECT IDENTIFIER  ::=  { iso(1)
	 *         identified-organization(3) dod(6) internet(1)
	 *         security(5) mechanisms(5) pkix(7) algorithms(6) 33 }
	 */
	public static readonly DerObjectIdentifier id_ecdsa_with_shake256 = X509ObjectIdentifiers.pkix_algorithms.Branch("33");

	/*
	 * id-alg-noSignature OBJECT IDENTIFIER ::= {id-pkix id-alg(6) 2}
	 */
	public static readonly DerObjectIdentifier id_alg_noSignature = X509ObjectIdentifiers.pkix_algorithms.Branch("2");

	/*
	 * id-alg-unsigned OBJECT IDENTIFIER ::= {id-pkix id-alg(6) 36}
	 */
	public static readonly DerObjectIdentifier id_alg_unsigned = X509ObjectIdentifiers.pkix_algorithms.Branch("36");

	/* 1.3.6.1.5.5.7.9 */
	public static readonly DerObjectIdentifier id_pda = X509ObjectIdentifiers.IdPkix.Branch("9");

	/* id-pkix OID:         1.3.6.1.5.5.7.48  */
	public static readonly DerObjectIdentifier IdAD = X509ObjectIdentifiers.IdPkix.Branch("48");

	/* id-ad-caIssuers OID: 1.3.6.1.5.5.7.48.2  */
	public static readonly DerObjectIdentifier IdADCAIssuers = X509ObjectIdentifiers.IdAD.Branch("2").Intern();

	/* id-ad-ocsp OID:      1.3.6.1.5.5.7.48.1  */
	public static readonly DerObjectIdentifier IdADOcsp = X509ObjectIdentifiers.IdAD.Branch("1").Intern();

	/* OID for ocsp uri in AuthorityInformationAccess extension */
	public static readonly DerObjectIdentifier OcspAccessMethod = X509ObjectIdentifiers.IdADOcsp;

	/* OID for crl uri in AuthorityInformationAccess extension */
	public static readonly DerObjectIdentifier CrlAccessMethod = X509ObjectIdentifiers.IdADCAIssuers;

	/*
	 * ISO ARC for standard certificate and CRL extensions
	 * <p>
	 * OID: 2.5.29
	 */
	public static readonly DerObjectIdentifier id_ce = new DerObjectIdentifier("2.5.29");

	/*
	 * Google's Certificate Transparency arc, the parent of the OIDs defined
	 * by RFC 6962. Not under the standard PKIX id-pe / id-ce trees because
	 * the values predate RFC 6962's transition to IETF process.
	 * <p>
	 * OID: 1.3.6.1.4.1.11129.2.4
	 */
	public static readonly DerObjectIdentifier id_ct = new DerObjectIdentifier("1.3.6.1.4.1.11129.2.4");

	/*
	 * RFC 6962 sec. 3.3 / RFC 9162 sec. 4.1 — certificate extension carrying
	 * the TLS-encoded {@code SignedCertificateTimestampList} for a server
	 * certificate.
	 * <p>
	 * OID: 1.3.6.1.4.1.11129.2.4.2
	 */
	public static readonly DerObjectIdentifier id_ce_ct_embeddedSCTList = X509ObjectIdentifiers.id_ct.Branch("2");

	/*
	 * RFC 6962 sec. 3.1 / RFC 9162 sec. 4.2 — the precertificate-poison
	 * critical extension that marks a CMS as a precertificate (i.e. not a
	 * valid TLS certificate, used only for CT log submission).
	 * <p>
	 * OID: 1.3.6.1.4.1.11129.2.4.3
	 */
	public static readonly DerObjectIdentifier id_ce_ct_precertPoison = X509ObjectIdentifiers.id_ct.Branch("3");

	/*
	 * RFC 6962 sec. 3.1 — Extended Key Usage identifier for an intermediate
	 * CA delegated to sign precertificates.
	 * <p>
	 * OID: 1.3.6.1.4.1.11129.2.4.4
	 */
	public static readonly DerObjectIdentifier id_kp_ct_precertSigning = X509ObjectIdentifiers.id_ct.Branch("4");

	/*
	 * RFC 6962 sec. 3.3 — OCSP response extension carrying a TLS-encoded
	 * {@code SignedCertificateTimestampList} when SCTs are delivered through
	 * an OCSP stapling response rather than embedded in the certificate.
	 * <p>
	 * OID: 1.3.6.1.4.1.11129.2.4.5
	 */
	public static readonly DerObjectIdentifier id_ocsp_ct_sctList = X509ObjectIdentifiers.id_ct.Branch("5");

	/*
	 * RFC 9162 sec. 7.1 — the Transparency Information X.509v3 extension,
	 * the CT v2 replacement for {@link #id_ce_ct_embeddedSCTList}. Carries a
	 * TLS-encoded {@code TransItemList} whose entries are typed under the
	 * {@code VersionedTransType} registry. RFC 9162 deliberately drops the
	 * poison extension and precertificate-signing EKU concepts from v1;
	 * those constants ({@link #id_ce_ct_precertPoison} and
	 * {@link #id_kp_ct_precertSigning}) have no v2 counterpart.
	 * <p>
	 * OID: 1.3.101.75
	 */
	public static readonly DerObjectIdentifier id_ce_ct_transparencyInformation = (new DerObjectIdentifier("1.3.101.75")).Intern();

	/*
	 * RFC 9162 sec. 3.2 — the CMS {@code eContentType} for a CT v2
	 * precertificate. The v2 precertificate is wrapped as a CMS SignedData
	 * object whose encapContentInfo carries this content type, replacing
	 * the v1 approach of issuing a separate precertificate with a critical
	 * poison extension.
	 * <p>
	 * OID: 1.3.101.78
	 */
	public static readonly DerObjectIdentifier id_ct_precertificate = (new DerObjectIdentifier("1.3.101.78")).Intern();

	/*
	 *  id-PasswordBasedMac OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	 *          us(840) nt(113533) nsn(7) algorithms(66) 13 }
	 *  @deprecated Use CRMFObjectIdentifiers.passwordBasedMac instead
	 */
	public static readonly DerObjectIdentifier id_PasswordBasedMac = IMiscObjectIdentifiers.entrust.Branch("66.13");
}
