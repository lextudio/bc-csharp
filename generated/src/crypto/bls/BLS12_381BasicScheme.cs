namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using HkdfBytesGenerator = Org.BouncyCastle.Crypto.Generators.HkdfBytesGenerator;
using HkdfParameters = Org.BouncyCastle.Crypto.Parameters.HkdfParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// BLS signatures BasicScheme over BLS12-381, per draft-irtf-cfrg-bls-signature
/// (variant: public keys in G1, signatures in G2; suite
/// <c>BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_</c>).
/// </summary>
/// <remarks>
/// Provides the algorithmic core: KeyGen, SkToPk, Sign, Verify, KeyValidate,
/// and aggregate verification. The static API operates on in-memory math
/// objects (<c>BigInteger</c> secret keys, <see cref="ECPoint"/> public keys,
/// byte-array messages, <see cref="Bls12_381G2Point"/> signatures);
/// <see cref="Bls12_381Serialization"/> converts to and from the spec's
/// Zcash-format compressed encodings.
/// </remarks>
public partial class Bls12_381BasicScheme {
	/// <summary>Domain-separation tag for hash-to-curve under the BasicScheme suite.</summary>
	public static readonly byte[] Dst = Strings.ToUtf8ByteArray("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_");

	/// <summary>
	/// Initial salt for <see cref="Bls12_381BasicScheme.KeyGen"/> per draft-irtf-cfrg-bls-signature sec. 2.3.
	/// </summary>
	private static readonly byte[] KEYGEN_SALT_INIT = Strings.ToUtf8ByteArray("BLS-SIG-KEYGEN-SALT-");

	/// <summary>
	/// HKDF output length in bytes. Spec defines
	/// <c>L = ceil((3 * ceil(log2(r))) / 16)</c>; for BLS12-381 r is 255 bits so
	/// <c>L = ceil(765 / 16) = 48</c>.
	/// </summary>
	private const int L = 48;

	private Bls12_381BasicScheme() {
	}

	/// <summary>
	/// Derive a secret key from input keying material per
	/// draft-irtf-cfrg-bls-signature sec. 2.3.
	/// </summary>
	/// <param name="ikm">input keying material; the spec requires at least 32 bytes.</param>
	/// <param name="keyInfo">optional context binding; pass an empty array if not used.</param>
	/// <returns>a secret key <c>0 &lt; sk &lt; r</c>.</returns>
	/// <remarks>
	/// <para>
	/// Same <c>(ikm, keyInfo)</c> input always produces the same secret key,
	/// so <c>ikm</c> should come from a high-entropy source the caller
	/// controls (e.g. <c>SecureRandom.nextBytes</c>).</para><para>Deprecated. use <see cref="Bls12_381BasicScheme.KeyGenEncoded"/>, which never holds the key as a <c>BigInteger</c>.</para>
	/// </remarks>
	public static BigInteger KeyGen(byte[] ikm, byte[] keyInfo) {
		byte[] sk = KeyGenEncoded(ikm, keyInfo);
		try {
			return new BigInteger(1, sk);
		}
		finally {
			Arrays.Fill(sk, unchecked((byte)(0)));
		}
	}

	/// <summary>
	/// Derive a secret key from input keying material per
	/// draft-irtf-cfrg-bls-signature sec. 2.3, as its 32-byte big-endian
	/// encoding, the form <c>BLSPrivateKeyParameters</c> holds it in. The
	/// reduction of the key derivation output mod r is made in fixed-width
	/// arithmetic, so the key is never held as a <c>BigInteger</c>.
	/// </summary>
	/// <param name="ikm">input keying material; the spec requires at least 32 bytes.</param>
	/// <param name="keyInfo">optional context binding; pass an empty array if not used.</param>
	/// <returns>the 32-byte encoding of a secret key <c>0 &lt; sk &lt; r</c>.</returns>
	/// <remarks>
	/// Same <c>(ikm, keyInfo)</c> input always produces the same secret key,
	/// so <c>ikm</c> should come from a high-entropy source the caller
	/// controls (e.g. <c>SecureRandom.nextBytes</c>).
	/// </remarks>
	public static byte[] KeyGenEncoded(byte[] ikm, byte[] keyInfo) {
		if (ikm == null || ikm.Length < 32) {
			throw new System.ArgumentException("IKM must be at least 32 bytes");
		}
		if (keyInfo == null) {
			keyInfo = new byte[0];
		}
		byte[] ikmWithZero = Arrays.Append(ikm, unchecked((byte)(0x00)));
		byte[] info = Arrays.Append(keyInfo, unchecked((byte)((L >> 8) & 0xff)));
		info = Arrays.Append(info, unchecked((byte)(L & 0xff)));
		byte[] salt = KEYGEN_SALT_INIT;
		byte[] okm = new byte[L];
		try {
			// Loop on the negligible chance that OS2IP(OKM) mod r == 0.
			for (int iteration = 0; iteration < 16; ++iteration) {
				salt = Sha256(salt);
				HkdfBytesGenerator hkdf = new HkdfBytesGenerator(Sha256Digest.NewInstance());
				hkdf.Init(new HkdfParameters(ikmWithZero, salt, info));
				hkdf.GenerateBytes(okm, 0, L);
				int[] sk = Bls12_381Scalar.Reduce(okm, 0, L);
				try {
					if (Bls12_381Scalar.IsValidSecret(sk)) {
						return Bls12_381Scalar.ToBytes(sk);
					}
				}
				finally {
					Arrays.Fill(sk, 0);
				}
			}
			throw new System.InvalidOperationException("KeyGen failed to produce a non-zero secret key");
		}
		finally {
			Arrays.Fill(okm, unchecked((byte)(0)));
			Arrays.Fill(ikmWithZero, unchecked((byte)(0)));
		}
	}

	/// <summary>Derive the public key for a given secret key: <c>PK = sk * G1_gen</c>.</summary>
	/// <remarks>Deprecated. use <see cref="Bls12_381BasicScheme.SkToPk"/> with the key's 32-byte encoding.</remarks>
	public static ECPoint SkToPk(BigInteger sk) {
		if (sk == null || sk.Signum() <= 0 || sk.CompareTo(Bls12_381G1.Order) >= 0) {
			throw new System.ArgumentException("invalid secret key");
		}
		ECCurve curve = Bls12_381G1.CreateCurve();
		// Constant-time: sk is secret.
		return Bls12_381G1.ConstantTimeMultiply(Bls12_381G1.GetGenerator(curve), sk);
	}

	/// <summary>
	/// Derive the public key <c>PK = sk * G1_gen</c> for the secret key given
	/// as its 32-byte big-endian encoding, never converted to a
	/// <c>BigInteger</c>.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if sk is not 32 bytes or not in [1, r - 1].</remarks>
	public static ECPoint SkToPk(byte[] sk) {
		int[] k = Bls12_381Scalar.SecretFromBytes(sk);
		Arrays.Fill(k, 0);
		ECCurve curve = Bls12_381G1.CreateCurve();
		return Bls12_381G1.ConstantTimeMultiply(Bls12_381G1.GetGenerator(curve), sk);
	}

	/// <summary>
	/// Validate a public key per draft-irtf-cfrg-bls-signature sec. 2.5:
	/// non-identity, on the G1 curve, and in the prime-order subgroup.
	/// </summary>
	public static bool KeyValidate(ECPoint pk) {
		if (pk == null || pk.IsInfinity) {
			return false;
		}
		// The subgroup check below trusts pk's own curve's cofactor; a point built on a
		// foreign curve that merely shares BLS12-381's field can claim cofactor 1 and pass
		// it trivially, so the curve identity itself must be checked first.
		if (!Bls12_381G1.IsCanonicalCurve(pk.Curve)) {
			return false;
		}
		// Not pk.isValid(): besides the curve equation it checks [r] pk == 0 by a full
		// 255-bit multiplication, which the subgroup check below decides exactly.
		if (!Bls12_381G1.IsOnCurve(pk)) {
			return false;
		}
		return Bls12_381SubgroupCheck.IsInG1Subgroup(pk);
	}

	/// <summary>
	/// Sign a message under the BasicScheme: <c>sig = sk * H(message)</c>
	/// where <c>H</c> is hash-to-G2 with the suite's DST.
	/// </summary>
	/// <remarks>Deprecated. use <see cref="Bls12_381BasicScheme.Sign"/> with the key's 32-byte encoding.</remarks>
	public static Bls12_381G2Point Sign(BigInteger sk, byte[] message) {
		if (sk == null || sk.Signum() <= 0 || sk.CompareTo(Bls12_381G1.Order) >= 0) {
			throw new System.ArgumentException("invalid secret key");
		}
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
		Bls12_381G2Point q = h.HashToCurve(message);
		// Constant-time: sk is secret.
		return q.ConstantTimeMultiplyInG2(sk);
	}

	/// <summary>
	/// Sign a message under the BasicScheme, <c>sig = sk * H(message)</c>
	/// where <c>H</c> is hash-to-G2 with the suite's DST, for the secret key
	/// given as its 32-byte big-endian encoding, never converted to a
	/// <c>BigInteger</c>.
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

	/// <summary>
	/// Verify a BasicScheme signature. Returns <c>true</c> iff
	/// <c>pk</c> is a valid G1 point in the prime-order subgroup,
	/// <c>signature</c> is a valid G2 point in the prime-order subgroup,
	/// and the pairing equation <c>e(G1_gen, sig) == e(pk, H(message))</c>
	/// holds.
	/// </summary>
	public static bool Verify(ECPoint pk, byte[] message, Bls12_381G2Point signature) {
		if (message == null) {
			throw new System.ArgumentNullException(null, "message must not be null");
		}
		if (!KeyValidate(pk)) {
			return false;
		}
		if (signature == null || signature.IsInfinity) {
			return false;
		}
		if (!Bls12_381SubgroupCheck.IsInG2Subgroup(signature)) {
			return false;
		}
		ECCurve curve = Bls12_381G1.CreateCurve();
		ECPoint g1 = Bls12_381G1.GetGenerator(curve);
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
		Bls12_381G2Point q = h.HashToCurve(message);
		// Verify e(g1, sig) == e(pk, q) by checking the multi-pairing
		// e(g1, sig) * e(-pk, q) == 1. Combining the two Miller loops and
		// doing one final exponentiation halves the verify time vs. two
		// separate pair() calls.
		ECPoint negPk = pk.Negate();
		Fp12Element acc = Bls12_381Pairing.MultiPair(new ECPoint[] { g1, negPk }, new Bls12_381G2Point[] { signature, q });
		return Fp12Element.One.Equals(acc);
	}

	/// <summary>
	/// Aggregate verification under the BasicScheme. Per
	/// draft-irtf-cfrg-bls-signature sec. 3.1.1, the messages must all be
	/// distinct — otherwise an attacker holding sk_1 and a victim public
	/// key pk_2 can forge an aggregate by setting sig_1 = sk_1*H(m), sig_2
	/// arbitrary such that sig_1 + sig_2 cancels into a known value. The
	/// MessageAugmentation and ProofOfPossession suites avoid this
	/// requirement structurally; this BasicScheme variant enforces it.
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
		for (int i = 0; i < messages.Length; ++i) {
			for (int j = i + 1; j < messages.Length; ++j) {
				if (Arrays.AreEqual(messages[i], messages[j])) {
					return false;
				}
			}
		}
		Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(Dst);
		Bls12_381G2Point[] hashes = new Bls12_381G2Point[pks.Length];
		for (int i = 0; i < pks.Length; ++i) {
			if (!KeyValidate(pks[i])) {
				return false;
			}
			hashes[i] = h.HashToCurve(messages[i]);
		}
		return Bls12_381Aggregation.AggregateVerifyHashed(pks, hashes, sigAgg);
	}

	private static byte[] Sha256(byte[] @in) {
		IDigest d = Sha256Digest.NewInstance();
		d.BlockUpdate(@in, 0, @in.Length);
		byte[] @out = new byte[d.GetDigestSize()];
		d.DoFinal(@out, 0);
		return @out;
	}
}
