namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Implementation of the MAYO asymmetric key pair generator following the MAYO signature scheme specifications.
/// </summary>
/// <remarks>
/// <para>
/// This generator produces <see cref="MayoPublicKeyParameters"/> and <see cref="MayoPrivateKeyParameters"/> based on the
/// MAYO algorithm parameters. The implementation follows the specification defined in the official MAYO
/// documentation and reference implementation.
/// </para>
///
/// <para>References:</para>
/// <list type="bullet">
///   <item><description><see href="https://pqmayo.org/">MAYO Official Website</see></description></item>
///   <item><description><see href="https://pqmayo.org/assets/specs/mayo-round3.pdf">MAYO Specification Document (Round 3)</see></description></item>
///   <item><description><see href="https://github.com/PQCMayo/MAYO-C">MAYO Reference Implementation (C)</see></description></item>
/// </list>
/// </remarks>
public partial class MayoKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private MayoParameters p;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.p = ((MayoKeyGenerationParameters)param).GetParameters();
		this.random = param.Random;
	}

	/// <summary>Generates a new asymmetric key pair following the MAYO algorithm specifications.</summary>
	/// <returns>A valid MAYO key pair containing public and private key parameters</returns>
	/// <remarks>
	/// <para>
	/// The key generation process follows these steps:
	/// </para>
	/// <list type="number">
	///   <item><description>Initializes parameter dimensions from <see cref="MayoParameters"/></description></item>
	///   <item><description>Generates secret key seed using a secure random generator</description></item>
	///   <item><description>Derives public key seed using SHAKE-256</description></item>
	///   <item><description>Expands matrix parameters P1 and P2</description></item>
	///   <item><description>Performs GF(16) matrix operations for key material generation</description></item>
	///   <item><description>Assembles and packages the public key components</description></item>
	///   <item><description>Securely clears temporary buffers containing sensitive data</description></item>
	/// </list>
	/// </remarks>
	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		// seed_sk points to csk.
		byte[] seed_sk = new byte[p.CskBytes];
		try {
			// Generate secret key seed (seed_sk) using a secure random generator.
			random.NextBytes(seed_sk);
			MayoPublicKeyParameters pubKey = new MayoPublicKeyParameters(p, ComputePublicKey(seed_sk));
			// the private key copies the seed, and the public key just derived from it needs no check
			return new AsymmetricCipherKeyPair(pubKey, new MayoPrivateKeyParameters(p, seed_sk, pubKey, false));
		}
		finally {
			// the private key holds its own copy of the seed
			Arrays.Clear(seed_sk);
		}
	}

	/// <summary>
	/// The compact public key cpk = seed_pk || packed Upper(P3) of the private seed
	/// <c>seed_sk</c> (mayo.c mayo_keypair_compact, from the seed on), which this method reads
	/// and leaves as it is.
	/// </summary>
	internal virtual byte[] ComputePublicKey(byte[] seed_sk) {
		// Retrieve parameters from p.
		int mVecLimbs = p.MVecLimbs;
		int m = p.M;
		int v = p.V;
		int o = p.O;
		int oBytes = p.GetOBytes();
		int p3Limbs = p.P3Limbs;
		int pkSeedBytes = p.PkSeedBytes;
		// cpk doubles as S = seed_pk || Encode(O); Upper(P3) later overwrites the encoded O
		byte[] cpk = new byte[p.CpkBytes];
		// L = P1 * O + P2; P1 is streamed a row at a time rather than materialised
		long[] L = new long[p.P2Limbs];
		long[] p1Row = new long[v * mVecLimbs];
		// Allocate P3 as a long array of size (O_MAX * O_MAX * M_VEC_LIMBS_MAX), zero-initialized.
		long[] P3 = new long[o * o * mVecLimbs];
		byte[] O = new byte[v * o];
		try {
			// S <- shake256(seed_sk), O <- Decode(tail of S), P1 and P2 streamed from seed_pk
			MVecKeystream ks;
			try {
				ks = ExpandSk(seed_sk, cpk, O);
			}
			finally {
				// clear the encoded O from cpk here: cpk is returned, so the outer finally cannot
				Arrays.Fill(cpk, pkSeedBytes, pkSeedBytes + oBytes, unchecked((byte)(0)));
			}
			P1TimesOPlusP2(mVecLimbs, ks, O, L, p1Row, v, o);
			// P3 = O^T * (P1 * O + P2) (mayo.c mul_add_mat_trans_x_m_mat), the (1, o) strides reading O transposed
			Gf16Utils.MulAddStridedMatXMMat(mVecLimbs, O, 1, o, L, 0, P3, o, v, o);
			// Allocate an array for the "upper" part of P3.
			long[] P3_upper = new long[p3Limbs];
			// Compute Upper(P3) and store the result in P3_upper.
			int mVecsStored = 0;
			int omVecLimbs = o * mVecLimbs;
			for (int r = 0, rmVecLimbs = 0, romVecLimbs = 0; r < o; r++, romVecLimbs += omVecLimbs, rmVecLimbs += mVecLimbs) {
				for (int c = r, cmVecLimbs = rmVecLimbs, comVecLimbs = romVecLimbs; c < o; c++, cmVecLimbs += mVecLimbs, comVecLimbs += omVecLimbs) {
					// Copy the vector at (r, c) into the output.
					JavaSystem.Arraycopy(P3, romVecLimbs + cmVecLimbs, P3_upper, mVecsStored, mVecLimbs);
					// If off-diagonal, add (XOR) the vector at (c, r) into the same output vector.
					if (r != c) {
						Nat.XorTo64(mVecLimbs, (ulong[])(object)(P3), comVecLimbs + rmVecLimbs, (ulong[])(object)(P3_upper), mVecsStored);
					}
					mVecsStored += mVecLimbs;
				}
			}
			// pack Upper(P3) into cpk after seed_pk
			Utils.PackMVecs(P3_upper, cpk, pkSeedBytes, p3Limbs / mVecLimbs, m);
			return cpk;
		}
		finally {
			// clear every array declared above but cpk and P3_upper (the returned public key) and p1Row (public)
			Arrays.Clear(O);
			Arrays.Clear(P3);
			Arrays.Clear(L);
		}
	}

	/// <summary>
	/// The compact public key of the private seed <c>seed_sk</c> under <c>params</c>, as key
	/// generation forms it, for a private key whose public key is asked for or checked. It takes
	/// about as long as generating a key pair.
	/// </summary>
	internal static byte[] DerivePublicKey(MayoParameters @params, byte[] seed_sk) {
		MayoKeyPairGenerator generator = new MayoKeyPairGenerator();
		generator.p = @params;
		return generator.ComputePublicKey(seed_sk);
	}

	/// <summary>
	/// S = seed_pk || Encode(O) at the head of <c>cpk</c>, the oil space decoded out of its tail
	/// into <c>O</c>, and the keystream P1 and P2 are read from opened on the public seed at its
	/// head - which is <c>Utils.expandSkStreamed</c>, called through a method of its own.
	/// </summary>
	/// <remarks>
	/// Package-private and not static for the reason <c>p1TimesOPlusP2</c> gives for being so:
	/// the expansion is a static helper that nothing outside this class can make fail, and this is
	/// the seam a test needs to reach the finally around the call - the one that clears the
	/// encoded oil space back out of the public key. It hands the buffer out at the same time,
	/// which a test otherwise has no way of seeing either, generateKeyPair returning nothing on
	/// the path in question.
	/// </remarks>
	internal virtual MVecKeystream ExpandSk(byte[] seed_sk, byte[] cpk, byte[] O) {
		return Utils.ExpandSkStreamed(p, seed_sk, cpk, O);
	}

	/// <summary>
	/// L &lt;- P1 * O + P2 (mayo.c P1_times_O), reading P1 and P2 straight out of the keystream that
	/// produces them rather than from an array of their own. Row r of P1's upper triangle is the
	/// v - r entries (r, r) .. (r, v - 1), and entry (r, c) weights row c of O into row r of L, so
	/// a row is all of P1 that has to exist at once; P2 follows it in the same keystream and is
	/// added last, which is the same sum the reference gets by accumulating P1 * O into P2 in
	/// place, GF(16) addition being XOR.
	/// </summary>
	/// <remarks>
	/// This is a method of its own rather than a block of <c>computePublicKey(byte[])</c> because it is
	/// where nearly all of key generation's time goes: inlined there it costs about a tenth more,
	/// the enclosing method being too large by then for the loops to be compiled as well. It is
	/// package-private and not static so that a test can override it and throw, which is the only
	/// seam this generator offers for reaching the path its finally exists for - the same reason
	/// MayoSigner.sampleSolution is overridable.
	/// </remarks>
	internal virtual void P1TimesOPlusP2(int mVecLimbs, MVecKeystream ks, byte[] O, long[] L, long[] p1Row, int v, int o) {
		for (int r = 0, accRow = 0; r < v; r++, accRow += o * mVecLimbs) {
			ks.Next(p1Row, v - r);
			Gf16Utils.MulAddMVecRowXMat(mVecLimbs, p1Row, v - r, O, r * o, o, L, accRow);
		}
		// What is left of the keystream is P2, which is added into L whole.
		ks.XorNextTo(p1Row, v, o, L);
	}
}
