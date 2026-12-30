namespace Org.BouncyCastle.Internal.Asn1.Ntt;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * From <a href="https://tools.ietf.org/html/rfc3657">RFC 3657</a>
 * Use of the Camellia Encryption Algorithm
 * in Cryptographic Message Syntax (CMS)
 */
public partial interface INttObjectIdentifiers {
	/* id-camellia128-cbc; OID 1.2.392.200011.61.1.1.1.2 */
	public static readonly DerObjectIdentifier id_camellia128_cbc = new DerObjectIdentifier("1.2.392.200011.61.1.1.1.2");

	/* id-camellia192-cbc; OID 1.2.392.200011.61.1.1.1.3 */
	public static readonly DerObjectIdentifier id_camellia192_cbc = new DerObjectIdentifier("1.2.392.200011.61.1.1.1.3");

	/* id-camellia256-cbc; OID 1.2.392.200011.61.1.1.1.4 */
	public static readonly DerObjectIdentifier id_camellia256_cbc = new DerObjectIdentifier("1.2.392.200011.61.1.1.1.4");

	/* id-camellia128-wrap; OID 1.2.392.200011.61.1.1.3.2 */
	public static readonly DerObjectIdentifier id_camellia128_wrap = new DerObjectIdentifier("1.2.392.200011.61.1.1.3.2");

	/* id-camellia192-wrap; OID 1.2.392.200011.61.1.1.3.3 */
	public static readonly DerObjectIdentifier id_camellia192_wrap = new DerObjectIdentifier("1.2.392.200011.61.1.1.3.3");

	/* id-camellia256-wrap; OID 1.2.392.200011.61.1.1.3.4 */
	public static readonly DerObjectIdentifier id_camellia256_wrap = new DerObjectIdentifier("1.2.392.200011.61.1.1.3.4");
}
