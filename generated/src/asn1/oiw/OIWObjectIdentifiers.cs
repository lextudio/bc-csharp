namespace Org.BouncyCastle.Asn1.Oiw;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * OIW organization's OIDs:
 * <p>
 * id-SHA1 OBJECT IDENTIFIER ::=
 *   {iso(1) identified-organization(3) oiw(14) secsig(3) algorithms(2) 26 }
 */
public partial interface OiwObjectIdentifiers {
	/* OID: 1.3.14.3.2.2 */
	public static readonly DerObjectIdentifier MD4WithRsa = new DerObjectIdentifier("1.3.14.3.2.2");

	/* OID: 1.3.14.3.2.3 */
	public static readonly DerObjectIdentifier MD5WithRsa = new DerObjectIdentifier("1.3.14.3.2.3");

	/* OID: 1.3.14.3.2.4 */
	public static readonly DerObjectIdentifier MD4WithRsaEncryption = new DerObjectIdentifier("1.3.14.3.2.4");

	/* OID: 1.3.14.3.2.6 */
	public static readonly DerObjectIdentifier DesEcb = new DerObjectIdentifier("1.3.14.3.2.6");

	/* OID: 1.3.14.3.2.7 */
	public static readonly DerObjectIdentifier DesCbc = new DerObjectIdentifier("1.3.14.3.2.7");

	/* OID: 1.3.14.3.2.8 */
	public static readonly DerObjectIdentifier DesOfb = new DerObjectIdentifier("1.3.14.3.2.8");

	/* OID: 1.3.14.3.2.9 */
	public static readonly DerObjectIdentifier DesCfb = new DerObjectIdentifier("1.3.14.3.2.9");

	/* OID: 1.3.14.3.2.17 */
	public static readonly DerObjectIdentifier DesEde = new DerObjectIdentifier("1.3.14.3.2.17");

	/* OID: 1.3.14.3.2.26 */
	public static readonly DerObjectIdentifier IdSha1 = new DerObjectIdentifier("1.3.14.3.2.26");

	/* OID: 1.3.14.3.2.27 */
	public static readonly DerObjectIdentifier DsaWithSha1 = new DerObjectIdentifier("1.3.14.3.2.27");

	/* OID: 1.3.14.3.2.29 */
	public static readonly DerObjectIdentifier Sha1WithRsa = new DerObjectIdentifier("1.3.14.3.2.29");

	/*
	 * <pre>
	 * ElGamal Algorithm OBJECT IDENTIFIER ::=
	 *   {iso(1) identified-organization(3) oiw(14) dirservsig(7) algorithm(2) encryption(1) 1 }
	 * </pre>
	 * OID: 1.3.14.7.2.1.1
	 */
	public static readonly DerObjectIdentifier ElGamalAlgorithm = new DerObjectIdentifier("1.3.14.7.2.1.1");
}
