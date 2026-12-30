namespace Org.BouncyCastle.Asn1.EdEC;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Edwards Elliptic Curve Object Identifiers (RFC 8410)
 */
public partial interface EdECObjectIdentifiers {
	public static readonly DerObjectIdentifier id_edwards_curve_algs = new DerObjectIdentifier("1.3.101");

	public static readonly DerObjectIdentifier id_X25519 = EdECObjectIdentifiers.id_edwards_curve_algs.Branch("110").Intern();

	public static readonly DerObjectIdentifier id_X448 = EdECObjectIdentifiers.id_edwards_curve_algs.Branch("111").Intern();

	public static readonly DerObjectIdentifier id_Ed25519 = EdECObjectIdentifiers.id_edwards_curve_algs.Branch("112").Intern();

	public static readonly DerObjectIdentifier id_Ed448 = EdECObjectIdentifiers.id_edwards_curve_algs.Branch("113").Intern();
}
