namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Supported encoding formats.
 */
public partial interface IAsn1Encoding {
	/*
	 * DER - distinguished encoding rules.
	 */
	public const string DER = "DER";

	/*
	 * DL - definite length encoding.
	 */
	public const string DL = "DL";

	/*
	 * BER - basic encoding rules.
	 */
	public const string BER = "BER";
}
