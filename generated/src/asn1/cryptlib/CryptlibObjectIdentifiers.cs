namespace Org.BouncyCastle.Asn1.Cryptlib;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public partial class CryptlibObjectIdentifiers {
	public static readonly DerObjectIdentifier cryptlib = new DerObjectIdentifier("1.3.6.1.4.1.3029");

	public static readonly DerObjectIdentifier ecc = cryptlib.Branch("1").Branch("5");

	/*
	 * Curve25519Legacy for use with ECDH.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#ec-curves">
	 * RFC9580 - ECC Curves for OpenPGP</a>
	 */
	public static readonly DerObjectIdentifier curvey25519 = ecc.Branch("1");
}
