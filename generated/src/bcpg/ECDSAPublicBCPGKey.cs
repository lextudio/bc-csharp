namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Base class for an ECDSA Public Key.
/// This type is used with <see cref="IPublicKeyAlgorithmTags.Ecdsa"/> and the curve is identified by providing an OID.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ec"/>
public partial class ECDsaPublicBcpgKey : ECPublicBcpgKey {
	/// <param name="in">the stream to read the packet from.</param>
	protected internal ECDsaPublicBcpgKey(BcpgInputStream @in) : base(@in) {
	}

	public ECDsaPublicBcpgKey(DerObjectIdentifier oid, ECPoint point) : base(oid, point) {
	}

	public ECDsaPublicBcpgKey(DerObjectIdentifier oid, BigInteger encodedPoint) : base(oid, encodedPoint) {
	}
}
