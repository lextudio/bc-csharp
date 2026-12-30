namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * BLS signatures MessageAugmentation suite over BLS12-381, per
 * draft-irtf-cfrg-bls-signature: signature suite
 * {@code BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_AUG_}.
 * <p>
 * Differs from {@link BLS12_381BasicScheme} by prepending the public-key
 * encoding to the message before hashing. The augmentation defends against
 * rogue-key attacks in aggregate-verification without the standalone
 * proof-of-possession step that {@link BLS12_381ProofOfPossession} requires.
 * <p>
 * The public-key prefix used in the hash-to-curve input is the
 * Zcash-format 48-byte compressed G1 encoding produced by
 * {@link BLS12_381Serialization#compressG1}, matching
 * draft-irtf-cfrg-bls-signature's {@code point_to_pubkey} so signatures are
 * potentially interoperable with other BLS implementations once verified
 * against published test vectors.
 */
public partial class Bls12_381MessageAugmentation {
	public static readonly byte[] DST = Strings.ToUtf8ByteArray("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_AUG_");

	private Bls12_381MessageAugmentation() {
	}

	/*
	 * Sign under the MessageAugmentation suite:
	 * {@code sig = sk * H(SkToPk(sk) || message)} with the AUG DST.
	 * @deprecated use {@link #sign(byte[], byte[])} with the key's 32-byte encoding.
	 */
	public static Bls12_381G2Point Sign(BigInteger sk, byte[] message) {
		ECPoint pk = Bls12_381BasicScheme.SkToPk(sk);
		byte[] augmented = Augment(pk, message);
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(DST);
		// Constant-time: sk is secret.
		return h.HashToCurve(augmented).ConstantTimeMultiplyInG2(sk);
	}

	/*
	 * Sign under the MessageAugmentation suite,
	 * {@code sig = sk * H(SkToPk(sk) || message)} with the AUG DST, for the
	 * secret key given as its 32-byte big-endian encoding, never converted to
	 * a {@link BigInteger}.
	 *
	 * @throws IllegalArgumentException if sk is not 32 bytes or not in [1, r - 1].
	 */
	public static Bls12_381G2Point Sign(byte[] sk, byte[] message) {
		int[] k = Bls12_381Scalar.SecretFromBytes(sk);
		try {
			ECPoint pk = Bls12_381BasicScheme.SkToPk(sk);
			byte[] augmented = Augment(pk, message);
			Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(DST);
			return h.HashToCurve(augmented).ConstantTimeMultiplyInG2(k);
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	/*
	 * Verify under the MessageAugmentation suite. Returns {@code true} iff
	 * {@code pk} is a valid prime-order G1 point, {@code signature} is a
	 * valid prime-order G2 point, and the pairing equation
	 * {@code e(G1_gen, sig) == e(pk, H(pk || message))} holds.
	 */
	public static bool Verify(ECPoint pk, byte[] message, Bls12_381G2Point signature) {
		if (message == null) {
			throw new System.ArgumentNullException(null, "message must not be null");
		}
		if (!Bls12_381BasicScheme.KeyValidate(pk)) {
			return false;
		}
		if (signature == null || signature.IsInfinity() || !Bls12_381SubgroupCheck.IsInG2Subgroup(signature)) {
			return false;
		}
		byte[] augmented = Augment(pk, message);
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(DST);
		Bls12_381G2Point q = h.HashToCurve(augmented);
		ECCurve curve = Bls12_381G1.CreateCurve();
		ECPoint g1 = Bls12_381G1.GetGenerator(curve);
		Fp12Element acc = Bls12_381Pairing.MultiPair(new ECPoint[] { g1, pk.Negate() }, new Bls12_381G2Point[] { signature, q });
		return Fp12Element.ONE.Equals(acc);
	}

	/*
	 * Aggregate verification under the MessageAugmentation suite. Distinct
	 * messages are not required: the augmentation makes each
	 * {@code H(pk_i || msg_i)} input unique even when the {@code msg_i} repeat.
	 */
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
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(DST);
		Bls12_381G2Point[] hashes = new Bls12_381G2Point[pks.Length];
		for (int i = 0; i < pks.Length; ++i) {
			if (!Bls12_381BasicScheme.KeyValidate(pks[i])) {
				return false;
			}
			hashes[i] = h.HashToCurve(Augment(pks[i], messages[i]));
		}
		return Bls12_381Aggregation.AggregateVerifyHashed(pks, hashes, sigAgg);
	}

	/*
	 * Build {@code SkToPk(sk) || message} using the Zcash-format 48-byte
	 * compressed G1 encoding for the public-key prefix.
	 */
	internal static byte[] Augment(ECPoint pk, byte[] message) {
		byte[] pkBytes = Bls12_381Serialization.CompressG1(pk);
		return Arrays.Concatenate(pkBytes, message);
	}
}
