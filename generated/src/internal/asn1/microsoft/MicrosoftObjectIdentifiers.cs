namespace Org.BouncyCastle.Internal.Asn1.Microsoft;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Microsoft
 * <p>
 * Object identifier base:
 * <pre>
 *    iso(1) identified-organization(3) dod(6) internet(1) private(4) enterprise(1) microsoft(311)
 * </pre>
 * 1.3.6.1.4.1.311
 */
public partial interface IMicrosoftObjectIdentifiers {
	/* Base OID: 1.3.6.1.4.1.311 */
	public static readonly DerObjectIdentifier microsoft = new DerObjectIdentifier("1.3.6.1.4.1.311");

	/* OID: 1.3.6.1.4.1.311.20.2 */
	public static readonly DerObjectIdentifier microsoftCertTemplateV1 = IMicrosoftObjectIdentifiers.microsoft.Branch("20.2");

	/* OID: 1.3.6.1.4.1.311.21.1 */
	public static readonly DerObjectIdentifier microsoftCaVersion = IMicrosoftObjectIdentifiers.microsoft.Branch("21.1");

	/* OID: 1.3.6.1.4.1.311.21.2 */
	public static readonly DerObjectIdentifier microsoftPrevCaCertHash = IMicrosoftObjectIdentifiers.microsoft.Branch("21.2");

	/* OID: 1.3.6.1.4.1.311.21.4 */
	public static readonly DerObjectIdentifier microsoftCrlNextPublish = IMicrosoftObjectIdentifiers.microsoft.Branch("21.4");

	/* OID: 1.3.6.1.4.1.311.21.7 */
	public static readonly DerObjectIdentifier microsoftCertTemplateV2 = IMicrosoftObjectIdentifiers.microsoft.Branch("21.7");

	/* OID: 1.3.6.1.4.1.311.21.10 */
	public static readonly DerObjectIdentifier microsoftAppPolicies = IMicrosoftObjectIdentifiers.microsoft.Branch("21.10");

	/* OID: 1.3.6.1.4.1.311.3.2.1 — SPC_TIME_STAMP_REQUEST_OBJID, the countersignature
	 * type of a legacy (pre-RFC 3161) Authenticode time stamp request. */
	public static readonly DerObjectIdentifier microsoftTimeStampRequest = IMicrosoftObjectIdentifiers.microsoft.Branch("3.2.1");
}
