namespace Org.BouncyCastle.Asn1.Ntt;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// From <see href="https://tools.ietf.org/html/rfc3657">RFC 3657</see>
/// Use of the Camellia Encryption Algorithm
/// in Cryptographic Message Syntax (CMS)
/// </summary>
public partial interface INttObjectIdentifiers {
	/// <summary>id-camellia128-cbc; OID 1.2.392.200011.61.1.1.1.2</summary>
	public static readonly DerObjectIdentifier IdCamellia128Cbc = new DerObjectIdentifier("1.2.392.200011.61.1.1.1.2");

	/// <summary>id-camellia192-cbc; OID 1.2.392.200011.61.1.1.1.3</summary>
	public static readonly DerObjectIdentifier IdCamellia192Cbc = new DerObjectIdentifier("1.2.392.200011.61.1.1.1.3");

	/// <summary>id-camellia256-cbc; OID 1.2.392.200011.61.1.1.1.4</summary>
	public static readonly DerObjectIdentifier IdCamellia256Cbc = new DerObjectIdentifier("1.2.392.200011.61.1.1.1.4");

	/// <summary>id-camellia128-wrap; OID 1.2.392.200011.61.1.1.3.2</summary>
	public static readonly DerObjectIdentifier IdCamellia128Wrap = new DerObjectIdentifier("1.2.392.200011.61.1.1.3.2");

	/// <summary>id-camellia192-wrap; OID 1.2.392.200011.61.1.1.3.3</summary>
	public static readonly DerObjectIdentifier IdCamellia192Wrap = new DerObjectIdentifier("1.2.392.200011.61.1.1.3.3");

	/// <summary>id-camellia256-wrap; OID 1.2.392.200011.61.1.1.3.4</summary>
	public static readonly DerObjectIdentifier IdCamellia256Wrap = new DerObjectIdentifier("1.2.392.200011.61.1.1.3.4");
}
