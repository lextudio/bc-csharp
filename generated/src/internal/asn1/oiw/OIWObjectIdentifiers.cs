namespace Org.BouncyCastle.Internal.Asn1.Oiw;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * OIW organization's OIDs:
 * <p>
 * id-SHA1 OBJECT IDENTIFIER ::=
 *   {iso(1) identified-organization(3) oiw(14) secsig(3) algorithms(2) 26 }
 */
public partial interface IOiwObjectIdentifiers {
	/* OID: 1.3.14.3.2.2 */
	public static readonly DerObjectIdentifier md4WithRSA = new DerObjectIdentifier("1.3.14.3.2.2");

	/* OID: 1.3.14.3.2.3 */
	public static readonly DerObjectIdentifier md5WithRSA = new DerObjectIdentifier("1.3.14.3.2.3");

	/* OID: 1.3.14.3.2.4 */
	public static readonly DerObjectIdentifier md4WithRSAEncryption = new DerObjectIdentifier("1.3.14.3.2.4");

	/* OID: 1.3.14.3.2.6 */
	public static readonly DerObjectIdentifier desECB = new DerObjectIdentifier("1.3.14.3.2.6");

	/* OID: 1.3.14.3.2.7 */
	public static readonly DerObjectIdentifier desCBC = new DerObjectIdentifier("1.3.14.3.2.7");

	/* OID: 1.3.14.3.2.8 */
	public static readonly DerObjectIdentifier desOFB = new DerObjectIdentifier("1.3.14.3.2.8");

	/* OID: 1.3.14.3.2.9 */
	public static readonly DerObjectIdentifier desCFB = new DerObjectIdentifier("1.3.14.3.2.9");

	/* OID: 1.3.14.3.2.17 */
	public static readonly DerObjectIdentifier desEDE = new DerObjectIdentifier("1.3.14.3.2.17");

	/* OID: 1.3.14.3.2.26 */
	public static readonly DerObjectIdentifier idSHA1 = new DerObjectIdentifier("1.3.14.3.2.26");

	/* OID: 1.3.14.3.2.27 */
	public static readonly DerObjectIdentifier dsaWithSHA1 = new DerObjectIdentifier("1.3.14.3.2.27");

	/* OID: 1.3.14.3.2.29 */
	public static readonly DerObjectIdentifier sha1WithRSA = new DerObjectIdentifier("1.3.14.3.2.29");

	/*
	 * <pre>
	 * ElGamal Algorithm OBJECT IDENTIFIER ::=
	 *   {iso(1) identified-organization(3) oiw(14) dirservsig(7) algorithm(2) encryption(1) 1 }
	 * </pre>
	 * OID: 1.3.14.7.2.1.1
	 */
	public static readonly DerObjectIdentifier elGamalAlgorithm = new DerObjectIdentifier("1.3.14.7.2.1.1");
}
