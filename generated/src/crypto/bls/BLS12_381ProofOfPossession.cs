namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// BLS signatures ProofOfPossession suite over BLS12-381, per
/// draft-irtf-cfrg-bls-signature: signature suite
/// <c>BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_</c> together with a
/// separate proof-of-possession message that uses the
/// <c>BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_</c> DST.
/// </summary>
/// <remarks>
/// <para>
/// This suite is the only one that supports <see cref="Bls12_381ProofOfPossession.FastAggregateVerify"/> —
/// all signers signed the same message, so verification reduces to summing
/// the public keys and running a single pairing check. The standalone
/// <see cref="Bls12_381ProofOfPossession.PopProve"/>/<see cref="Bls12_381ProofOfPossession.PopVerify"/> primitives let a registry verifier
/// confirm that a signer holds the secret key for their declared public key
/// before accepting their signatures into an aggregate.
/// </para><para>
/// The public-key bytes used in the <see cref="Bls12_381ProofOfPossession.PopProve"/>/<see cref="Bls12_381ProofOfPossession.PopVerify"/>
/// hash input are the Zcash-format 48-byte compressed G1 encoding produced
/// by <see cref="Bls12_381Serialization.CompressG1"/>, matching
/// draft-irtf-cfrg-bls-signature's <c>point_to_pubkey</c>.</para>
/// </remarks>
public partial class Bls12_381ProofOfPossession {
	public static readonly byte[] Dst = Strings.ToUtf8ByteArray("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_");

	public static readonly byte[] PopDst = Strings.ToUtf8ByteArray("BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_");

	private Bls12_381ProofOfPossession() {
	}

	/// <summary>
	/// Sign under the ProofOfPossession suite: <c>sig = sk * H(message)</c> with the POP suite's DST.
	/// </summary>
	/// <remarks>
	/// Deprecated. use <see cref="Bls12_381ProofOfPossession.Sign"/> with the key's 32-byte encoding.
	/// </remarks>
	public static Bls12_381G2Point Sign(BigInteger sk, byte[] message) {
		if (sk == null || sk.Signum() <= 0 || sk.CompareTo(Bls12_381G1.Order) >= 0) {
			throw new System.ArgumentException("invalid secret key");
		}
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
		// Constant-time: sk is secret.
		return h.HashToCurve(message).ConstantTimeMultiplyInG2(sk);
	}

	/// <summary>
	/// Sign under the ProofOfPossession suite, <c>sig = sk * H(message)</c>
	/// with the POP suite's DST, for the secret key given as its 32-byte
	/// big-endian encoding, never converted to a <c>BigInteger</c>.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if sk is not 32 bytes or not in [1, r - 1].</remarks>
	public static Bls12_381G2Point Sign(byte[] sk, byte[] message) {
		int[] k = Bls12_381Scalar.SecretFromBytes(sk);
		try {
			Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
			return h.HashToCurve(message).ConstantTimeMultiplyInG2(k);
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	public static bool Verify(ECPoint pk, byte[] message, Bls12_381G2Point signature) {
		return VerifyImpl(Dst, pk, message, signature);
	}

	/// <summary>
	/// Generate a proof-of-possession for <c>sk</c>. The proof is bound to
	/// <c>SkToPk(sk)</c> via the POP DST and the public-key encoding so a
	/// verifier can confirm the signer holds the matching secret key without
	/// any context message.
	/// </summary>
	/// <remarks>
	/// Deprecated. use <see cref="Bls12_381ProofOfPossession.PopProve"/> with the key's 32-byte encoding.
	/// </remarks>
	public static Bls12_381G2Point PopProve(BigInteger sk) {
		// skToPk validates sk for us — it throws on sk <= 0 or sk >= r.
		ECPoint pk = Bls12_381BasicScheme.SkToPk(sk);
		byte[] pkBytes = Bls12_381Serialization.CompressG1(pk);
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(PopDst);
		// Constant-time: sk is secret.
		return h.HashToCurve(pkBytes).ConstantTimeMultiplyInG2(sk);
	}

	/// <summary>
	/// Generate a proof-of-possession, bound to <c>SkToPk(sk)</c> by the POP
	/// DST and the public-key encoding, for the secret key given as its 32-byte
	/// big-endian encoding, never converted to a <c>BigInteger</c>.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if sk is not 32 bytes or not in [1, r - 1].</remarks>
	public static Bls12_381G2Point PopProve(byte[] sk) {
		int[] k = Bls12_381Scalar.SecretFromBytes(sk);
		try {
			ECPoint pk = Bls12_381BasicScheme.SkToPk(sk);
			byte[] pkBytes = Bls12_381Serialization.CompressG1(pk);
			Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(PopDst);
			return h.HashToCurve(pkBytes).ConstantTimeMultiplyInG2(k);
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	/// <summary>Verify a proof-of-possession against the declared public key.</summary>
	public static bool PopVerify(ECPoint pk, Bls12_381G2Point proof) {
		if (!Bls12_381BasicScheme.KeyValidate(pk)) {
			return false;
		}
		byte[] pkBytes = Bls12_381Serialization.CompressG1(pk);
		return VerifyImpl(PopDst, pk, pkBytes, proof);
	}

	/// <summary>
	/// Aggregate verification under the ProofOfPossession suite. Distinct
	/// messages are not required because the standalone PoP step is expected
	/// to have screened out rogue keys before any aggregation is attempted.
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
			hashes[i] = h.HashToCurve(messages[i]);
		}
		return Bls12_381Aggregation.AggregateVerifyHashed(pks, hashes, sigAgg);
	}

	/// <summary>
	/// Fast aggregate verification: every signer signed the same message,
	/// so <c>e(G1, sig_agg) == e(sum(pk_i), H(message))</c> reduces to a
	/// single pairing check on the aggregated public key. Caller is
	/// expected to have run <see cref="Bls12_381ProofOfPossession.PopVerify"/> on each <c>pk_i</c> before
	/// trusting the aggregate.
	/// </summary>
	public static bool FastAggregateVerify(ECPoint[] pks, byte[] message, Bls12_381G2Point sigAgg) {
		if (pks == null || pks.Length == 0) {
			return false;
		}
		ECPoint pkAgg = pks[0];
		for (int i = 0; i < pks.Length; ++i) {
			if (!Bls12_381BasicScheme.KeyValidate(pks[i])) {
				return false;
			}
			if (i > 0) {
				pkAgg = pkAgg.Add(pks[i]);
			}
		}
		pkAgg = pkAgg.Normalize();
		if (pkAgg.IsInfinity) {
			return false;
		}
		return VerifyImpl(Dst, pkAgg, message, sigAgg);
	}

	private static bool VerifyImpl(byte[] dst, ECPoint pk, byte[] message, Bls12_381G2Point signature) {
		if (message == null) {
			throw new System.ArgumentNullException(null, "message must not be null");
		}
		if (!Bls12_381BasicScheme.KeyValidate(pk)) {
			return false;
		}
		if (signature == null || signature.IsInfinity || !Bls12_381SubgroupCheck.IsInG2Subgroup(signature)) {
			return false;
		}
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(dst);
		Bls12_381G2Point q = h.HashToCurve(message);
		ECCurve curve = Bls12_381G1.CreateCurve();
		ECPoint g1 = Bls12_381G1.GetGenerator(curve);
		Fp12Element acc = Bls12_381Pairing.MultiPair(new ECPoint[] { g1, pk.Negate() }, new Bls12_381G2Point[] { signature, q });
		return Fp12Element.One.Equals(acc);
	}
}
