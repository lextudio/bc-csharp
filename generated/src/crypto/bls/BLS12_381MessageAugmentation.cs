namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// BLS signatures MessageAugmentation suite over BLS12-381, per
/// draft-irtf-cfrg-bls-signature: signature suite
/// <c>BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_AUG_</c>.
/// </summary>
/// <remarks>
/// <para>
/// Differs from <see cref="Bls12_381BasicScheme"/> by prepending the public-key
/// encoding to the message before hashing. The augmentation defends against
/// rogue-key attacks in aggregate-verification without the standalone
/// proof-of-possession step that <see cref="Bls12_381ProofOfPossession"/> requires.
/// </para><para>
/// The public-key prefix used in the hash-to-curve input is the
/// Zcash-format 48-byte compressed G1 encoding produced by
/// <see cref="Bls12_381Serialization.CompressG1"/>, matching
/// draft-irtf-cfrg-bls-signature's <c>point_to_pubkey</c> so signatures are
/// potentially interoperable with other BLS implementations once verified
/// against published test vectors.</para>
/// </remarks>
public partial class Bls12_381MessageAugmentation {
	public static readonly byte[] Dst = Strings.ToUtf8ByteArray("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_AUG_");

	private Bls12_381MessageAugmentation() {
	}

	/// <summary>
	/// Sign under the MessageAugmentation suite:
	/// <c>sig = sk * H(SkToPk(sk) || message)</c> with the AUG DST.
	/// </summary>
	/// <remarks>
	/// Deprecated. use <see cref="Bls12_381MessageAugmentation.Sign"/> with the key's 32-byte encoding.
	/// </remarks>
	public static Bls12_381G2Point Sign(BigInteger sk, byte[] message) {
		ECPoint pk = Bls12_381BasicScheme.SkToPk(sk);
		byte[] augmented = Augment(pk, message);
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
		// Constant-time: sk is secret.
		return h.HashToCurve(augmented).ConstantTimeMultiplyInG2(sk);
	}

	/// <summary>
	/// Sign under the MessageAugmentation suite,
	/// <c>sig = sk * H(SkToPk(sk) || message)</c> with the AUG DST, for the
	/// secret key given as its 32-byte big-endian encoding, never converted to
	/// a <c>BigInteger</c>.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if sk is not 32 bytes or not in [1, r - 1].</remarks>
	public static Bls12_381G2Point Sign(byte[] sk, byte[] message) {
		int[] k = Bls12_381Scalar.SecretFromBytes(sk);
		try {
			ECPoint pk = Bls12_381BasicScheme.SkToPk(sk);
			byte[] augmented = Augment(pk, message);
			Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
			return h.HashToCurve(augmented).ConstantTimeMultiplyInG2(k);
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	/// <summary>
	/// Verify under the MessageAugmentation suite. Returns <c>true</c> iff
	/// <c>pk</c> is a valid prime-order G1 point, <c>signature</c> is a
	/// valid prime-order G2 point, and the pairing equation
	/// <c>e(G1_gen, sig) == e(pk, H(pk || message))</c> holds.
	/// </summary>
	public static bool Verify(ECPoint pk, byte[] message, Bls12_381G2Point signature) {
		if (message == null) {
			throw new System.ArgumentNullException(null, "message must not be null");
		}
		if (!Bls12_381BasicScheme.KeyValidate(pk)) {
			return false;
		}
		if (signature == null || signature.IsInfinity || !Bls12_381SubgroupCheck.IsInG2Subgroup(signature)) {
			return false;
		}
		byte[] augmented = Augment(pk, message);
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
		Bls12_381G2Point q = h.HashToCurve(augmented);
		ECCurve curve = Bls12_381G1.CreateCurve();
		ECPoint g1 = Bls12_381G1.GetGenerator(curve);
		Fp12Element acc = Bls12_381Pairing.MultiPair(new ECPoint[] { g1, pk.Negate() }, new Bls12_381G2Point[] { signature, q });
		return Fp12Element.One.Equals(acc);
	}

	/// <summary>
	/// Aggregate verification under the MessageAugmentation suite. Distinct
	/// messages are not required: the augmentation makes each
	/// <c>H(pk_i || msg_i)</c> input unique even when the <c>msg_i</c> repeat.
	/// </summary>
	public static bool AggregateVerify(ECPoint[] pks, byte[][] messages, Bls12_381G2Point sigAgg) {
		if (pks == null || messages == null || pks.Length != messages.Length || pks.Length == 0) {
			return false;
		}
		for (int i = 0; i < messages.Length; ++i) {
			if (pks[i] == null) {
				throw new System.ArgumentNullException(null, "pks[" + i + "] must not be null");
			}
			if (messages[i] == null) {
				throw new System.ArgumentNullException(null, "messages[" + i + "] must not be null");
			}
		}
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
		Bls12_381G2Point[] hashes = new Bls12_381G2Point[pks.Length];
		for (int i = 0; i < pks.Length; ++i) {
			if (!Bls12_381BasicScheme.KeyValidate(pks[i])) {
				return false;
			}
			hashes[i] = h.HashToCurve(Augment(pks[i], messages[i]));
		}
		return Bls12_381Aggregation.AggregateVerifyHashed(pks, hashes, sigAgg);
	}

	/// <summary>
	/// Build <c>SkToPk(sk) || message</c> using the Zcash-format 48-byte
	/// compressed G1 encoding for the public-key prefix.
	/// </summary>
	internal static byte[] Augment(ECPoint pk, byte[] message) {
		byte[] pkBytes = Bls12_381Serialization.CompressG1(pk);
		return Arrays.Concatenate(pkBytes, message);
	}
}
