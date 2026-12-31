namespace Org.BouncyCastle.Internal.Asn1.Microsoft;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Microsoft</summary>
/// <remarks>
/// Object identifier base:
/// <code>
///    iso(1) identified-organization(3) dod(6) internet(1) private(4) enterprise(1) microsoft(311)
/// </code>
/// 1.3.6.1.4.1.311
/// </remarks>
public partial interface IMicrosoftObjectIdentifiers {
	/// <summary>Base OID: 1.3.6.1.4.1.311</summary>
	public static readonly DerObjectIdentifier microsoft = new DerObjectIdentifier("1.3.6.1.4.1.311");

	/// <summary>OID: 1.3.6.1.4.1.311.20.2</summary>
	public static readonly DerObjectIdentifier microsoftCertTemplateV1 = IMicrosoftObjectIdentifiers.microsoft.Branch("20.2");

	/// <summary>OID: 1.3.6.1.4.1.311.21.1</summary>
	public static readonly DerObjectIdentifier microsoftCaVersion = IMicrosoftObjectIdentifiers.microsoft.Branch("21.1");

	/// <summary>OID: 1.3.6.1.4.1.311.21.2</summary>
	public static readonly DerObjectIdentifier microsoftPrevCaCertHash = IMicrosoftObjectIdentifiers.microsoft.Branch("21.2");

	/// <summary>OID: 1.3.6.1.4.1.311.21.4</summary>
	public static readonly DerObjectIdentifier microsoftCrlNextPublish = IMicrosoftObjectIdentifiers.microsoft.Branch("21.4");

	/// <summary>OID: 1.3.6.1.4.1.311.21.7</summary>
	public static readonly DerObjectIdentifier microsoftCertTemplateV2 = IMicrosoftObjectIdentifiers.microsoft.Branch("21.7");

	/// <summary>OID: 1.3.6.1.4.1.311.21.10</summary>
	public static readonly DerObjectIdentifier microsoftAppPolicies = IMicrosoftObjectIdentifiers.microsoft.Branch("21.10");

	/// <summary>
	/// OID: 1.3.6.1.4.1.311.3.2.1 — SPC_TIME_STAMP_REQUEST_OBJID, the countersignature
	/// type of a legacy (pre-RFC 3161) Authenticode time stamp request.
	/// </summary>
	public static readonly DerObjectIdentifier microsoftTimeStampRequest = IMicrosoftObjectIdentifiers.microsoft.Branch("3.2.1");
}
