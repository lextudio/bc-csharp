namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial interface IRfc3739QCObjectIdentifiers {
	/// <summary>OID: 1.3.6.1.5.5.7.11</summary>
	public static readonly DerObjectIdentifier IdQcs = IX509ObjectIdentifiers.IdPkix.Branch("11");

	/// <summary>OID: 1.3.6.1.5.5.7.11.1</summary>
	public static readonly DerObjectIdentifier IdQcsPkixQCSyntaxV1 = IRfc3739QCObjectIdentifiers.IdQcs.Branch("1");

	/// <summary>OID: 1.3.6.1.5.5.7.11.2</summary>
	public static readonly DerObjectIdentifier IdQcsPkixQCSyntaxV2 = IRfc3739QCObjectIdentifiers.IdQcs.Branch("2");
}
