namespace Org.BouncyCastle.Internal.Asn1.Oiw;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>OIW organization's OIDs:</summary>
/// <remarks>
/// id-SHA1 OBJECT IDENTIFIER ::=
///   {iso(1) identified-organization(3) oiw(14) secsig(3) algorithms(2) 26 }
/// </remarks>
public partial interface IOiwObjectIdentifiers {
	/// <summary>OID: 1.3.14.3.2.2</summary>
	public static readonly DerObjectIdentifier md4WithRSA = new DerObjectIdentifier("1.3.14.3.2.2");

	/// <summary>OID: 1.3.14.3.2.3</summary>
	public static readonly DerObjectIdentifier md5WithRSA = new DerObjectIdentifier("1.3.14.3.2.3");

	/// <summary>OID: 1.3.14.3.2.4</summary>
	public static readonly DerObjectIdentifier md4WithRSAEncryption = new DerObjectIdentifier("1.3.14.3.2.4");

	/// <summary>OID: 1.3.14.3.2.6</summary>
	public static readonly DerObjectIdentifier desECB = new DerObjectIdentifier("1.3.14.3.2.6");

	/// <summary>OID: 1.3.14.3.2.7</summary>
	public static readonly DerObjectIdentifier desCBC = new DerObjectIdentifier("1.3.14.3.2.7");

	/// <summary>OID: 1.3.14.3.2.8</summary>
	public static readonly DerObjectIdentifier desOFB = new DerObjectIdentifier("1.3.14.3.2.8");

	/// <summary>OID: 1.3.14.3.2.9</summary>
	public static readonly DerObjectIdentifier desCFB = new DerObjectIdentifier("1.3.14.3.2.9");

	/// <summary>OID: 1.3.14.3.2.17</summary>
	public static readonly DerObjectIdentifier desEDE = new DerObjectIdentifier("1.3.14.3.2.17");

	/// <summary>OID: 1.3.14.3.2.26</summary>
	public static readonly DerObjectIdentifier idSHA1 = new DerObjectIdentifier("1.3.14.3.2.26");

	/// <summary>OID: 1.3.14.3.2.27</summary>
	public static readonly DerObjectIdentifier dsaWithSHA1 = new DerObjectIdentifier("1.3.14.3.2.27");

	/// <summary>OID: 1.3.14.3.2.29</summary>
	public static readonly DerObjectIdentifier sha1WithRSA = new DerObjectIdentifier("1.3.14.3.2.29");

	/// <summary>
	/// <code>
	/// ElGamal Algorithm OBJECT IDENTIFIER ::=
	///   {iso(1) identified-organization(3) oiw(14) dirservsig(7) algorithm(2) encryption(1) 1 }
	/// </code>
	/// OID: 1.3.14.7.2.1.1
	/// </summary>
	public static readonly DerObjectIdentifier elGamalAlgorithm = new DerObjectIdentifier("1.3.14.7.2.1.1");
}
