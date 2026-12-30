namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Base class for an ECDSA Public Key.
 * This type is used with {@link PublicKeyAlgorithmTags#ECDSA} and the curve is identified by providing an OID.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ec">
 *     OpenPGP - Algorithm-Specific Parts for ECDSA Keys</a>
 */
public partial class ECDsaPublicBcpgKey : ECPublicBcpgKey {
	/*
	 * @param in the stream to read the packet from.
	 */
	protected internal ECDsaPublicBcpgKey(BcpgInputStream @in) : base(@in) {
	}

	public ECDsaPublicBcpgKey(DerObjectIdentifier oid, ECPoint point) : base(oid, point) {
	}

	public ECDsaPublicBcpgKey(DerObjectIdentifier oid, BigInteger encodedPoint) : base(oid, encodedPoint) {
	}
}
