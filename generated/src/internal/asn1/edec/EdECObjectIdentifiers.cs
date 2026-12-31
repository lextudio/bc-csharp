namespace Org.BouncyCastle.Internal.Asn1.Edec;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Edwards Elliptic Curve Object Identifiers (RFC 8410)</summary>
public partial interface IEdECObjectIdentifiers {
	public static readonly DerObjectIdentifier id_edwards_curve_algs = new DerObjectIdentifier("1.3.101");

	public static readonly DerObjectIdentifier id_X25519 = IEdECObjectIdentifiers.id_edwards_curve_algs.Branch("110").Intern();

	public static readonly DerObjectIdentifier id_X448 = IEdECObjectIdentifiers.id_edwards_curve_algs.Branch("111").Intern();

	public static readonly DerObjectIdentifier id_Ed25519 = IEdECObjectIdentifiers.id_edwards_curve_algs.Branch("112").Intern();

	public static readonly DerObjectIdentifier id_Ed448 = IEdECObjectIdentifiers.id_edwards_curve_algs.Branch("113").Intern();
}
