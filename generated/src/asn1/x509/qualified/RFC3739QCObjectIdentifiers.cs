namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

public partial interface Rfc3739QCObjectIdentifiers {
	/* OID: 1.3.6.1.5.5.7.11 */
	public static readonly DerObjectIdentifier IdQcs = X509ObjectIdentifiers.IdPkix.Branch("11");

	/* OID: 1.3.6.1.5.5.7.11.1 */
	public static readonly DerObjectIdentifier IdQcsPkixQCSyntaxV1 = Rfc3739QCObjectIdentifiers.IdQcs.Branch("1");

	/* OID: 1.3.6.1.5.5.7.11.2 */
	public static readonly DerObjectIdentifier IdQcsPkixQCSyntaxV2 = Rfc3739QCObjectIdentifiers.IdQcs.Branch("2");
}
