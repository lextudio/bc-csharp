namespace Org.BouncyCastle.Asn1.Oiw;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>OIW organization's OIDs:</summary>
/// <remarks>
/// id-SHA1 OBJECT IDENTIFIER ::=
///   {iso(1) identified-organization(3) oiw(14) secsig(3) algorithms(2) 26 }
/// </remarks>
public partial interface IOiwObjectIdentifiers {
	/// <summary>OID: 1.3.14.3.2.2</summary>
	public static readonly DerObjectIdentifier MD4WithRsa = new DerObjectIdentifier("1.3.14.3.2.2");

	/// <summary>OID: 1.3.14.3.2.3</summary>
	public static readonly DerObjectIdentifier MD5WithRsa = new DerObjectIdentifier("1.3.14.3.2.3");

	/// <summary>OID: 1.3.14.3.2.4</summary>
	public static readonly DerObjectIdentifier MD4WithRsaEncryption = new DerObjectIdentifier("1.3.14.3.2.4");

	/// <summary>OID: 1.3.14.3.2.6</summary>
	public static readonly DerObjectIdentifier DesEcb = new DerObjectIdentifier("1.3.14.3.2.6");

	/// <summary>OID: 1.3.14.3.2.7</summary>
	public static readonly DerObjectIdentifier DesCbc = new DerObjectIdentifier("1.3.14.3.2.7");

	/// <summary>OID: 1.3.14.3.2.8</summary>
	public static readonly DerObjectIdentifier DesOfb = new DerObjectIdentifier("1.3.14.3.2.8");

	/// <summary>OID: 1.3.14.3.2.9</summary>
	public static readonly DerObjectIdentifier DesCfb = new DerObjectIdentifier("1.3.14.3.2.9");

	/// <summary>OID: 1.3.14.3.2.17</summary>
	public static readonly DerObjectIdentifier DesEde = new DerObjectIdentifier("1.3.14.3.2.17");

	/// <summary>OID: 1.3.14.3.2.26</summary>
	public static readonly DerObjectIdentifier IdSha1 = new DerObjectIdentifier("1.3.14.3.2.26");

	/// <summary>OID: 1.3.14.3.2.27</summary>
	public static readonly DerObjectIdentifier DsaWithSha1 = new DerObjectIdentifier("1.3.14.3.2.27");

	/// <summary>OID: 1.3.14.3.2.29</summary>
	public static readonly DerObjectIdentifier Sha1WithRsa = new DerObjectIdentifier("1.3.14.3.2.29");

	/// <summary>
	/// <code>
	/// ElGamal Algorithm OBJECT IDENTIFIER ::=
	///   {iso(1) identified-organization(3) oiw(14) dirservsig(7) algorithm(2) encryption(1) 1 }
	/// </code>
	/// OID: 1.3.14.7.2.1.1
	/// </summary>
	public static readonly DerObjectIdentifier ElGamalAlgorithm = new DerObjectIdentifier("1.3.14.7.2.1.1");
}
