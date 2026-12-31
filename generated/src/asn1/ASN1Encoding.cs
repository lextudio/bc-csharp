namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Supported encoding formats.</summary>
public partial interface IAsn1Encoding {
	/// <summary>DER - distinguished encoding rules.</summary>
	public const string Der = "DER";

	/// <summary>DL - definite length encoding.</summary>
	public const string Dl = "DL";

	/// <summary>BER - basic encoding rules.</summary>
	public const string Ber = "BER";
}
