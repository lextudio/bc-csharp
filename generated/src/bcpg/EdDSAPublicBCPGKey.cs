namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Base class for an EdDSA Public Key.
 * Here, the curve is identified by an OID and the key is MPI encoded.
 * This class is used with {@link PublicKeyAlgorithmTags#EDDSA_LEGACY} only and MUST NOT be used with v6 keys.
 * Modern OpenPGP uses dedicated key types:
 * For {@link PublicKeyAlgorithmTags#Ed25519} see {@link Ed25519PublicBCPGKey} instead.
 * For {@link PublicKeyAlgorithmTags#Ed448} see {@link Ed448PublicBCPGKey} instead.
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ed">
 *     OpenPGP - Algorithm-Specific Parts for EdDSALegacy Keys (deprecated)</a>
 */
public partial class EdDsaPublicBcpgKey : ECPublicBcpgKey {
	/*
	 * @param in the stream to read the packet from.
	 */
	protected internal EdDsaPublicBcpgKey(BcpgInputStream @in) : base(@in) {
	}

	public EdDsaPublicBcpgKey(DerObjectIdentifier oid, ECPoint point) : base(oid, point) {
	}

	public EdDsaPublicBcpgKey(DerObjectIdentifier oid, BigInteger encodedPoint) : base(oid, encodedPoint) {
	}
}
