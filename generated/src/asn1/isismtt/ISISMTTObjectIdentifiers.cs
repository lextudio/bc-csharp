namespace Org.BouncyCastle.Asn1.IsisMtt;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * ISISMT -- Industrial Signature Interoperability Specification
 */
public partial interface IsisMttObjectIdentifiers {
	/* 1.3.36.8 */
	public static readonly DerObjectIdentifier IdIsisMtt = new DerObjectIdentifier("1.3.36.8");

	/* 1.3.36.8.1 */
	public static readonly DerObjectIdentifier IdIsisMttCP = IsisMttObjectIdentifiers.IdIsisMtt.Branch("1");

	/*
	 * The id-isismtt-cp-accredited OID indicates that the certificate is a
	 * qualified certificate according to Directive 1999/93/EC of the European
	 * Parliament and of the Council of 13 December 1999 on a Community
	 * Framework for Electronic Signatures, which additionally conforms the
	 * special requirements of the SigG and has been issued by an accredited CA.
	 * <p>
	 * 1.3.36.8.1.1
	 */
	public static readonly DerObjectIdentifier IdIsisMttCPAccredited = IsisMttObjectIdentifiers.IdIsisMttCP.Branch("1");

	/* 1.3.36.8.3 */
	public static readonly DerObjectIdentifier IdIsisMttAT = IsisMttObjectIdentifiers.IdIsisMtt.Branch("3");

	/*
	 * Certificate extensionDate of certificate generation
	 * <pre>
	 *     DateOfCertGenSyntax ::= GeneralizedTime
	 * </pre>
	 * OID: 1.3.36.8.3.1
	 */
	public static readonly DerObjectIdentifier IdIsisMttATDateOfCertGen = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("1");

	/*
	 * Attribute to indicate that the certificate holder may sign in the name of
	 * a third person. May also be used as extension in a certificate.
	 * <p>
	 * OID: 1.3.36.8.3.2
	 */
	public static readonly DerObjectIdentifier IdIsisMttATProcuration = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("2");

	/*
	 * Attribute to indicate admissions to certain professions. May be used as
	 * attribute in attribute certificate or as extension in a certificate
	 * <p>
	 * OID: 1.3.36.8.3.3
	 */
	public static readonly DerObjectIdentifier IdIsisMttATAdmission = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("3");

	/*
	 * Monetary limit for transactions. The QcEuMonetaryLimit QC statement MUST
	 * be used in new certificates in place of the extension/attribute
	 * MonetaryLimit since January 1, 2004. For the sake of backward
	 * compatibility with certificates already in use, SigG conforming
	 * components MUST support MonetaryLimit (as well as QcEuLimitValue).
	 * <p>
	 * OID: 1.3.36.8.3.4
	 */
	public static readonly DerObjectIdentifier IdIsisMttATMonetaryLimit = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("4");

	/*
	 * A declaration of majority. May be used as attribute in attribute
	 * certificate or as extension in a certificate
	 * <p>
	 * OID: 1.3.36.8.3.5
	 */
	public static readonly DerObjectIdentifier IdIsisMttATDeclarationOfMajority = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("5");

	/*
	 * Serial number of the smart card containing the corresponding private key
	 * <pre>
	 *    ICCSNSyntax ::= OCTET STRING (SIZE(8..20))
	 * </pre>
	 * <p>
	 * OID: 1.3.36.8.3.6
	 */
	public static readonly DerObjectIdentifier IdIsisMttATIccsn = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("6");

	/*
	 * Reference for a file of a smartcard that stores the public key of this
	 * certificate and that is used as "security anchor".
	 * <pre>
	 *    PKReferenceSyntax ::= OCTET STRING (SIZE(20))
	 * </pre>
	 * <p>
	 * OID: 1.3.36.8.3.7
	 */
	public static readonly DerObjectIdentifier IdIsisMttATPKReference = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("7");

	/*
	 * Some other restriction regarding the usage of this certificate. May be
	 * used as attribute in attribute certificate or as extension in a
	 * certificate.
	 * <pre>
	 *    RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
	 * </pre>
	 * <p>
	 * OID: 1.3.36.8.3.8
	 *
	 * @see org.bouncycastle.asn1.isismtt.x509.Restriction
	 */
	public static readonly DerObjectIdentifier IdIsisMttATRestriction = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("8");

	/*
	 * (Single)Request extension: Clients may include this extension in a
	 * (single) Request to request the responder to send the certificate in the
	 * response message along with the status information. Besides the LDAP
	 * service, this extension provides another mechanism for the distribution
	 * of certificates, which MAY optionally be provided by certificate
	 * repositories.
	 * <pre>
	 *    RetrieveIfAllowed ::= BOOLEAN
	 * </pre>
	 * <p>
	 * OID: 1.3.36.8.3.9
	 */
	public static readonly DerObjectIdentifier IdIsisMttATRetrieveIfAllowed = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("9");

	/*
	 * SingleOCSPResponse extension: The certificate requested by the client by
	 * inserting the RetrieveIfAllowed extension in the request, will be
	 * returned in this extension.
	 * <p>
	 * OID: 1.3.36.8.3.10
	 *
	 * @see org.bouncycastle.asn1.isismtt.ocsp.RequestedCertificate
	 */
	public static readonly DerObjectIdentifier IdIsisMttATRequestedCertificate = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("10");

	/*
	 * Base ObjectIdentifier for naming authorities
	 * <p>
	 * OID: 1.3.36.8.3.11
	 */
	public static readonly DerObjectIdentifier IdIsisMttATNamingAuthorities = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("11");

	/*
	 * SingleOCSPResponse extension: Date, when certificate has been published
	 * in the directory and status information has become available. Currently,
	 * accrediting authorities enforce that SigG-conforming OCSP servers include
	 * this extension in the responses.
	 *
	 * <pre>
	 *    CertInDirSince ::= GeneralizedTime
	 * </pre>
	 * <p>
	 * OID: 1.3.36.8.3.12
	 */
	public static readonly DerObjectIdentifier IdIsisMttATCertInDirSince = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("12");

	/*
	 * Hash of a certificate in OCSP.
	 * <p>
	 * OID: 1.3.36.8.3.13
	 *
	 * @see org.bouncycastle.asn1.isismtt.ocsp.CertHash
	 */
	public static readonly DerObjectIdentifier IdIsisMttATCertHash = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("13");

	/*
	 * <pre>
	 *    NameAtBirth ::= DirectoryString(SIZE(1..64)
	 * </pre>
	 *
	 * Used in
	 * {@link org.bouncycastle.asn1.x509.SubjectDirectoryAttributes SubjectDirectoryAttributes}
	 * <p>
	 * OID: 1.3.36.8.3.14
	 */
	public static readonly DerObjectIdentifier IdIsisMttATNameAtBirth = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("14");

	/*
	 * Some other information of non-restrictive nature regarding the usage of
	 * this certificate. May be used as attribute in atribute certificate or as
	 * extension in a certificate.
	 *
	 * <pre>
	 *    AdditionalInformationSyntax ::= DirectoryString (SIZE(1..2048))
	 * </pre>
	 * <p>
	 * OID: 1.3.36.8.3.15
	 *
	 * @see org.bouncycastle.asn1.isismtt.x509.AdditionalInformationSyntax
	 */
	public static readonly DerObjectIdentifier IdIsisMttATAdditionalInformation = IsisMttObjectIdentifiers.IdIsisMttAT.Branch("15");

	/*
	 * Indicates that an attribute certificate exists, which limits the
	 * usability of this public key certificate. Whenever verifying a signature
	 * with the help of this certificate, the content of the corresponding
	 * attribute certificate should be concerned. This extension MUST be
	 * included in a PKC, if a corresponding attribute certificate (having the
	 * PKC as base certificate) contains some attribute that restricts the
	 * usability of the PKC too. Attribute certificates with restricting content
	 * MUST always be included in the signed document.
	 * <pre>
	 *    LiabilityLimitationFlagSyntax ::= BOOLEAN
	 * </pre>
	 * <p>
	 * OID: 0.2.262.1.10.12.0
	 */
	public static readonly DerObjectIdentifier IdIsisMttATLiabilityLimitationFlag = new DerObjectIdentifier("0.2.262.1.10.12.0");
}
