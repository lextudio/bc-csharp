namespace Org.BouncyCastle.Internal.Asn1.Isismtt;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using SubjectDirectoryAttributes = Org.BouncyCastle.Asn1.X509.SubjectDirectoryAttributes;

/// <summary>ISISMT -- Industrial Signature Interoperability Specification</summary>
public partial interface IIsisMttObjectIdentifiers {
	/// <summary>1.3.36.8</summary>
	public static readonly DerObjectIdentifier id_isismtt = new DerObjectIdentifier("1.3.36.8");

	/// <summary>1.3.36.8.1</summary>
	public static readonly DerObjectIdentifier id_isismtt_cp = IIsisMttObjectIdentifiers.id_isismtt.Branch("1");

	/// <summary>
	/// The id-isismtt-cp-accredited OID indicates that the certificate is a
	/// qualified certificate according to Directive 1999/93/EC of the European
	/// Parliament and of the Council of 13 December 1999 on a Community
	/// Framework for Electronic Signatures, which additionally conforms the
	/// special requirements of the SigG and has been issued by an accredited CA.
	/// </summary>
	/// <remarks>1.3.36.8.1.1</remarks>
	public static readonly DerObjectIdentifier id_isismtt_cp_accredited = IIsisMttObjectIdentifiers.id_isismtt_cp.Branch("1");

	/// <summary>1.3.36.8.3</summary>
	public static readonly DerObjectIdentifier id_isismtt_at = IIsisMttObjectIdentifiers.id_isismtt.Branch("3");

	/// <summary>Certificate extensionDate of certificate generation</summary>
	/// <remarks>
	/// <code>
	///     DateOfCertGenSyntax ::= GeneralizedTime
	/// </code>
	/// OID: 1.3.36.8.3.1
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_dateOfCertGen = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("1");

	/// <summary>
	/// Attribute to indicate that the certificate holder may sign in the name of
	/// a third person. May also be used as extension in a certificate.
	/// </summary>
	/// <remarks>OID: 1.3.36.8.3.2</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_procuration = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("2");

	/// <summary>
	/// Attribute to indicate admissions to certain professions. May be used as
	/// attribute in attribute certificate or as extension in a certificate
	/// </summary>
	/// <remarks>OID: 1.3.36.8.3.3</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_admission = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("3");

	/// <summary>
	/// Monetary limit for transactions. The QcEuMonetaryLimit QC statement MUST
	/// be used in new certificates in place of the extension/attribute
	/// MonetaryLimit since January 1, 2004. For the sake of backward
	/// compatibility with certificates already in use, SigG conforming
	/// components MUST support MonetaryLimit (as well as QcEuLimitValue).
	/// </summary>
	/// <remarks>OID: 1.3.36.8.3.4</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_monetaryLimit = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("4");

	/// <summary>
	/// A declaration of majority. May be used as attribute in attribute
	/// certificate or as extension in a certificate
	/// </summary>
	/// <remarks>OID: 1.3.36.8.3.5</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_declarationOfMajority = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("5");

	/// <summary>Serial number of the smart card containing the corresponding private key</summary>
	/// <remarks>
	/// <code>
	///    ICCSNSyntax ::= OCTET STRING (SIZE(8..20))
	/// </code>
	/// <para>
	/// OID: 1.3.36.8.3.6</para>
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_iCCSN = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("6");

	/// <summary>
	/// Reference for a file of a smartcard that stores the public key of this
	/// certificate and that is used as "security anchor".
	/// </summary>
	/// <remarks>
	/// <code>
	///    PKReferenceSyntax ::= OCTET STRING (SIZE(20))
	/// </code>
	/// <para>
	/// OID: 1.3.36.8.3.7</para>
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_PKReference = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("7");

	/// <summary>
	/// Some other restriction regarding the usage of this certificate. May be
	/// used as attribute in attribute certificate or as extension in a
	/// certificate.
	/// </summary>
	/// <remarks>
	/// <code>
	///    RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
	/// </code>
	/// <para>
	/// OID: 1.3.36.8.3.8</para>
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_restriction = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("8");

	/// <summary>
	/// (Single)Request extension: Clients may include this extension in a
	/// (single) Request to request the responder to send the certificate in the
	/// response message along with the status information. Besides the LDAP
	/// service, this extension provides another mechanism for the distribution
	/// of certificates, which MAY optionally be provided by certificate
	/// repositories.
	/// </summary>
	/// <remarks>
	/// <code>
	///    RetrieveIfAllowed ::= BOOLEAN
	/// </code>
	/// <para>
	/// OID: 1.3.36.8.3.9</para>
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_retrieveIfAllowed = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("9");

	/// <summary>
	/// SingleOCSPResponse extension: The certificate requested by the client by
	/// inserting the RetrieveIfAllowed extension in the request, will be
	/// returned in this extension.
	/// </summary>
	/// <remarks>OID: 1.3.36.8.3.10</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_requestedCertificate = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("10");

	/// <summary>Base ObjectIdentifier for naming authorities</summary>
	/// <remarks>OID: 1.3.36.8.3.11</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_namingAuthorities = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("11");

	/// <summary>
	/// SingleOCSPResponse extension: Date, when certificate has been published
	/// in the directory and status information has become available. Currently,
	/// accrediting authorities enforce that SigG-conforming OCSP servers include
	/// this extension in the responses.
	/// </summary>
	/// <remarks>
	/// <code>
	///    CertInDirSince ::= GeneralizedTime
	/// </code>
	/// <para>
	/// OID: 1.3.36.8.3.12</para>
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_certInDirSince = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("12");

	/// <summary>Hash of a certificate in OCSP.</summary>
	/// <remarks>OID: 1.3.36.8.3.13</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_certHash = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("13");

	/// <summary>
	/// <code>
	///    NameAtBirth ::= DirectoryString(SIZE(1..64)
	/// </code>
	///
	/// Used in
	/// <see cref="SubjectDirectoryAttributes">SubjectDirectoryAttributes</see>
	/// </summary>
	/// <remarks>OID: 1.3.36.8.3.14</remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_nameAtBirth = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("14");

	/// <summary>
	/// Some other information of non-restrictive nature regarding the usage of
	/// this certificate. May be used as attribute in atribute certificate or as
	/// extension in a certificate.
	/// </summary>
	/// <remarks>
	/// <code>
	///    AdditionalInformationSyntax ::= DirectoryString (SIZE(1..2048))
	/// </code>
	/// <para>
	/// OID: 1.3.36.8.3.15</para>
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_additionalInformation = IIsisMttObjectIdentifiers.id_isismtt_at.Branch("15");

	/// <summary>
	/// Indicates that an attribute certificate exists, which limits the
	/// usability of this public key certificate. Whenever verifying a signature
	/// with the help of this certificate, the content of the corresponding
	/// attribute certificate should be concerned. This extension MUST be
	/// included in a PKC, if a corresponding attribute certificate (having the
	/// PKC as base certificate) contains some attribute that restricts the
	/// usability of the PKC too. Attribute certificates with restricting content
	/// MUST always be included in the signed document.
	/// </summary>
	/// <remarks>
	/// <code>
	///    LiabilityLimitationFlagSyntax ::= BOOLEAN
	/// </code>
	/// <para>
	/// OID: 0.2.262.1.10.12.0</para>
	/// </remarks>
	public static readonly DerObjectIdentifier id_isismtt_at_liabilityLimitationFlag = new DerObjectIdentifier("0.2.262.1.10.12.0");
}
