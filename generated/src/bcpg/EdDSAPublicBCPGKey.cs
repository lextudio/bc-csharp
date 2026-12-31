namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Base class for an EdDSA Public Key.
/// Here, the curve is identified by an OID and the key is MPI encoded.
/// This class is used with <see cref="IPublicKeyAlgorithmTags.EddsaLegacy"/> only and MUST NOT be used with v6 keys.
/// Modern OpenPGP uses dedicated key types:
/// For <see cref="IPublicKeyAlgorithmTags.Ed25519"/> see <see cref="Ed25519PublicBcpgKey"/> instead.
/// For <see cref="IPublicKeyAlgorithmTags.Ed448"/> see <see cref="Ed448PublicBcpgKey"/> instead.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ed"/>
public partial class EdDsaPublicBcpgKey : ECPublicBcpgKey {
	/// <param name="in">the stream to read the packet from.</param>
	protected internal EdDsaPublicBcpgKey(BcpgInputStream @in) : base(@in) {
	}

	public EdDsaPublicBcpgKey(DerObjectIdentifier oid, ECPoint point) : base(oid, point) {
	}

	public EdDsaPublicBcpgKey(DerObjectIdentifier oid, BigInteger encodedPoint) : base(oid, encodedPoint) {
	}
}
