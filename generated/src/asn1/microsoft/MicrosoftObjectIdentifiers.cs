namespace Org.BouncyCastle.Asn1.Microsoft;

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
	public static readonly DerObjectIdentifier Microsoft = new DerObjectIdentifier("1.3.6.1.4.1.311");

	/// <summary>OID: 1.3.6.1.4.1.311.20.2</summary>
	public static readonly DerObjectIdentifier MicrosoftCertTemplateV1 = IMicrosoftObjectIdentifiers.Microsoft.Branch("20.2");

	/// <summary>OID: 1.3.6.1.4.1.311.21.1</summary>
	public static readonly DerObjectIdentifier MicrosoftCAVersion = IMicrosoftObjectIdentifiers.Microsoft.Branch("21.1");

	/// <summary>OID: 1.3.6.1.4.1.311.21.2</summary>
	public static readonly DerObjectIdentifier MicrosoftPrevCACertHash = IMicrosoftObjectIdentifiers.Microsoft.Branch("21.2");

	/// <summary>OID: 1.3.6.1.4.1.311.21.4</summary>
	public static readonly DerObjectIdentifier MicrosoftCrlNextPublish = IMicrosoftObjectIdentifiers.Microsoft.Branch("21.4");

	/// <summary>OID: 1.3.6.1.4.1.311.21.7</summary>
	public static readonly DerObjectIdentifier MicrosoftCertTemplateV2 = IMicrosoftObjectIdentifiers.Microsoft.Branch("21.7");

	/// <summary>OID: 1.3.6.1.4.1.311.21.10</summary>
	public static readonly DerObjectIdentifier MicrosoftAppPolicies = IMicrosoftObjectIdentifiers.Microsoft.Branch("21.10");

	/// <summary>
	/// OID: 1.3.6.1.4.1.311.3.2.1 — SPC_TIME_STAMP_REQUEST_OBJID, the countersignature
	/// type of a legacy (pre-RFC 3161) Authenticode time stamp request.
	/// </summary>
	public static readonly DerObjectIdentifier MicrosoftTimeStampRequest = IMicrosoftObjectIdentifiers.Microsoft.Branch("3.2.1");
}
