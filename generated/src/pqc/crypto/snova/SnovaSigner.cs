namespace Org.BouncyCastle.Pqc.Crypto.Snova;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Gf16 = Org.BouncyCastle.Math.Raw.Gf16;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// Implementation of the SNOVA digital signature scheme, following the round 3 specification
/// (SNOVA v3.0). This class provides functionality for both signature generation and verification.
/// </summary>
/// <remarks>
/// <para>SNOVA is a candidate in the NIST Post-Quantum Cryptography: Additional Digital Signature Schemes project,
/// currently in Round 3 of evaluations. For more details about the NIST standardization process, see:
/// <see href="https://csrc.nist.gov/Projects/pqc-dig-sig">NIST PQC Additional Digital Signatures</see>.</para>
///
/// <para>References:</para>
/// <list type="bullet">
///   <item><description><see href="https://snova.pqclab.org/">SNOVA Official Website</see></description></item>
///   <item><description><see href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf">SNOVA Specification, version 3.0</see></description></item>
///   <item><description><see href="https://github.com/PQCLAB-SNOVA/SNOVA">SNOVA Reference Implementation</see></description></item>
/// </list>
/// </remarks>
public partial class SnovaSigner : IMessageSigner {
	private const int digestLength = 64;

	// signing gives up when the attempt counter, a single byte, reaches 255, as the reference does
	private const int maxAttemptCounter = 255;

	private SnovaParameters @params;

	private SnovaEngine engine;

	private SecureRandom random;

	private readonly ShakeDigest shake = new ShakeDigest(256);

	private SnovaPublicKeyParameters pubKey;

	// the hash of the public key that the signed hash absorbs, formed once when initialised to verify
	private byte[] pubKeyHash;

	private SnovaPrivateKeyParameters privKey;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		// an init that fails leaves the signer without a key, rather than with the key of an earlier init
		pubKey = null;
		pubKeyHash = null;
		privKey = null;
		random = null;
		if (forSigning) {
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (SnovaPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (SnovaPrivateKeyParameters)param;
				random = CryptoServicesRegistrar.SecureRandom;
			}
			@params = privKey.GetParameters();
		}
		else {
			SnovaPublicKeyParameters key = (SnovaPublicKeyParameters)param;
			byte[] pk = key.GetEncoded();
			byte[] pkHash = new byte[SnovaKeyPairGenerator.publicKeyHashLength];
			SnovaKeyPairGenerator.HashPublicKey(pk, pkHash, 0);
			pubKey = key;
			pubKeyHash = pkHash;
			@params = key.GetParameters();
		}
		engine = SnovaEngine.GetInstance(@params);
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		if (privKey == null) {
			throw new System.InvalidOperationException("SNOVA signer not initialised for signing");
		}
		byte[] digest = GetMessageHash(message);
		byte[] salt = new byte[@params.SaltLength];
		random.NextBytes(salt);
		byte[] signature = new byte[@params.GetSignatureLength()];
		byte[] sk = privKey.GetPrivateKey();
		try {
			SignDigestCore(signature, digest, salt, sk);
		}
		finally {
			Arrays.Fill(sk, unchecked((byte)(0)));
		}
		return signature;
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("SNOVA signer not initialised for verification");
		}
		// A SNOVA signature is exactly the encoded variables plus the salt, so require that
		// length: a shorter buffer would be indexed past its end, and accepting a longer one would
		// make the encoding non-unique - trailing bytes could be added to a valid signature and it
		// would still verify. Every parameter set has an even number of GF(16) elements in its
		// signature, so no byte carries an unused nibble.
		if (signature.Length != @params.GetSignatureLength()) {
			return false;
		}
		int m1 = @params.M1;
		int o = @params.O;
		int n = @params.N;
		int l = @params.L;
		int lsq = @params.Lsq;
		int lr = l * @params.R;
		int olr = o * lr;
		int saltLength = @params.SaltLength;
		byte[] digest = GetMessageHash(message);
		byte[] pk = pubKey.GetEncoded();
		// the signed hash absorbs a hash of the whole public key
		byte[] signedHash = new byte[(olr + 1) >>> 1];
		CreateSignedHash(pubKeyHash, 0, digest, signature, signature.Length - saltLength, signedHash);
		// the o * l * r GF(16) elements signing reads from the signed hash, so that the spare nibble an
		// odd count would leave in its last byte plays no part in the comparison
		byte[] hashInGF16 = new byte[olr];
		Gf16.Decode(signedHash, hashInGF16, olr);
		// the m1 public matrices, each n x n blocks of l x l: P11, P12 and P21 from the public
		// expansion, P22 from the public key, which the evaluation reads where they are
		byte[] p = engine.GenPublicMatrices(pk, 0);
		byte[] p22 = new byte[m1 * o * o * lsq];
		Gf16.Decode(pk, SnovaKeyPairGenerator.publicSeedLength, p22, 0, p22.Length);
		byte[] u = new byte[n * lr];
		Gf16.Decode(signature, u, u.Length);
		byte[] whipped = new byte[l * n * lr];
		long[] whippedRows = new long[n * l * engine.lrLongs];
		engine.Whip(u, n, whipped, whippedRows);
		long[] t0 = new long[m1 * n * l * engine.lrLongs];
		engine.MulMapsByWhipped(p, p22, n, whippedRows, t0);
		byte[] computed = new byte[olr];
		engine.Evaluate(n, whipped, t0, computed);
		return Arrays.ConstantTimeAreEqual(hashInGF16, computed);
	}

	/// <summary>The signed hash: SHAKE256 of the public key hash, the message digest and the salt.</summary>
	private void CreateSignedHash(byte[] pkHash, int pkHashOff, byte[] digest, byte[] salt, int saltOff, byte[] signedHashOut) {
		shake.BlockUpdate(pkHash, pkHashOff, SnovaKeyPairGenerator.publicKeyHashLength);
		shake.BlockUpdate(digest, 0, digestLength);
		shake.BlockUpdate(salt, saltOff, @params.SaltLength);
		shake.OutputFinal(signedHashOut, 0, signedHashOut.Length);
	}

	/// <summary>
	/// Sign a message digest (Algorithm 17): solve the whipped central map, with fresh vinegar
	/// variables for as long as the linear system for the oil variables is singular, and map the
	/// solution back through T12.
	/// </summary>
	private void SignDigestCore(byte[] signature, byte[] digest, byte[] salt, byte[] sk) {
		int m1 = @params.M1;
		int o = @params.O;
		int v = @params.V;
		int n = @params.N;
		int l = @params.L;
		int r = @params.R;
		int lsq = @params.Lsq;
		int lr = l * r;
		int olr = o * lr;
		int saltLength = @params.SaltLength;
		int publicSeedLength = SnovaKeyPairGenerator.publicSeedLength;
		int privateSeedLength = SnovaKeyPairGenerator.privateSeedLength;
		byte[] t12 = new byte[v * o * lsq];
		byte[] f12 = new byte[m1 * v * o * lsq];
		// the linear system for the oil variables, packed: olr rows of olr coefficients and the
		// right-hand side, gaussWords longs a row
		int gaussWords = (olr + 1 + 7) >>> 3;
		long[] gauss = new long[olr * gaussWords];
		byte[] solution = new byte[olr];
		byte[] u = new byte[n * lr];
		byte[] vinegarBytes = new byte[(v * lr + 1) >>> 1];
		byte[] whipped = new byte[l * v * lr];
		long[] whippedRows = new long[v * l * engine.lrLongs];
		long[] t0 = new long[m1 * v * l * engine.lrLongs];
		byte[] fvv = new byte[olr];
		long[] whippedF21 = new long[m1 * l * o * l];
		long[] whippedF12 = new long[m1 * l * o * l];
		long[] oilRows = new long[o * l];
		long[] oilAcc = new long[1];
		int flagRedo;
		int numSign = 0;
		try {
			// the private key is the public seed, the private seed and the public key hash
			engine.GenT12(sk, publicSeedLength, t12);
			byte[] p = engine.GenPublicMatrices(sk, 0);
			// F11 = P11 (which starts the public expansion) and F12; F21 is not formed, see whipF21
			engine.GenF12(p, t12, f12);
			byte[] signedHash = new byte[(olr + 1) >>> 1];
			CreateSignedHash(sk, publicSeedLength + privateSeedLength, digest, salt, 0, signedHash);
			byte[] hashInGF16 = new byte[olr];
			Gf16.Decode(signedHash, hashInGF16, olr);
			do {
				if (++numSign == maxAttemptCounter) {
					throw new System.InvalidOperationException("unable to generate SNOVA signature");
				}
				Arrays.Fill((ulong[])(object)(gauss), unchecked((ulong)(0L)));
				Arrays.Fill(fvv, unchecked((byte)(0)));
				// the vinegar variables, v blocks of l x r
				shake.BlockUpdate(sk, publicSeedLength, privateSeedLength);
				shake.BlockUpdate(digest, 0, digestLength);
				shake.BlockUpdate(salt, 0, saltLength);
				shake.Update((byte)numSign);
				shake.OutputFinal(vinegarBytes, 0, vinegarBytes.Length);
				Gf16.Decode(vinegarBytes, u, v * lr);
				engine.Whip(u, v, whipped, whippedRows);
				// the vinegar part of the central map, which F11 = P11 alone gives
				engine.MulMapsByWhipped(p, null, v, whippedRows, t0);
				engine.Evaluate(v, whipped, t0, fvv);
				for (int i = 0; i < olr; i++) {
					Gf16Utils.XorLanes(gauss, i * gaussWords, olr, ((sbyte)hashInGF16[i] ^ (sbyte)fvv[i]) & 0x0F, 1);
				}
				// whipped F21 and F12: F21[i][k] * S^b * V and transpose(F12[i][k]) * S^b * V, summed over
				// the vinegar blocks
				engine.WhipF21(p, t12, whippedRows, t0, whippedF21);
				engine.WhipF12(f12, whippedRows, whippedF12);
				// the coefficients of the oil variables
				engine.AddOilCoefficients(whippedF21, whippedF12, gauss, gaussWords);
				flagRedo = PerformGaussianElimination(gauss, gaussWords, solution, olr);
			} while (flagRedo != 0);
			// the signature: the vinegar blocks plus T12 times the oil blocks, then the oil blocks
			for (int kk = 0; kk < o * l; kk++) {
				oilRows[kk] = Gf16Utils.Pack(solution, kk * r, r);
			}
			for (int j = 0; j < v; j++) {
				for (int i = 0; i < l; i++) {
					oilAcc[0] = 0;
					Gf16Utils.MulAddRun(t12, j * o * lsq + i * l, lsq, 1, o, l, oilRows, 0, 1, oilAcc);
					Gf16Utils.UnpackXor(Gf16Utils.Reduce(oilAcc[0]), u, j * lr + i * r, r);
				}
			}
			JavaSystem.Arraycopy(solution, 0, u, v * lr, olr);
			Gf16.Encode(u, signature, n * lr);
			JavaSystem.Arraycopy(salt, 0, signature, signature.Length - saltLength, saltLength);
		}
		finally {
			Arrays.Fill(t12, unchecked((byte)(0)));
			Arrays.Fill(f12, unchecked((byte)(0)));
			Arrays.Fill((ulong[])(object)(gauss), unchecked((ulong)(0L)));
			Arrays.Fill(solution, unchecked((byte)(0)));
			Arrays.Fill(u, unchecked((byte)(0)));
			Arrays.Fill(vinegarBytes, unchecked((byte)(0)));
			Arrays.Fill(whipped, unchecked((byte)(0)));
			Arrays.Fill((ulong[])(object)(whippedRows), unchecked((ulong)(0L)));
			Arrays.Fill((ulong[])(object)(t0), unchecked((ulong)(0L)));
			Arrays.Fill(fvv, unchecked((byte)(0)));
			Arrays.Fill((ulong[])(object)(whippedF21), unchecked((ulong)(0L)));
			Arrays.Fill((ulong[])(object)(whippedF12), unchecked((ulong)(0L)));
			Arrays.Fill((ulong[])(object)(oilRows), unchecked((ulong)(0L)));
			Arrays.Fill((ulong[])(object)(oilAcc), unchecked((ulong)(0L)));
		}
	}

	/// <summary>
	/// Solve the size x size system whose augmented rows are packed in gauss, words longs a row
	/// (see <see cref="Gf16Utils"/>), row i holding its coefficients in lanes 0 to size - 1 and its
	/// right-hand side in lane size, by Gauss-Jordan elimination: 0 with the solution in solution,
	/// or 1 if the system is singular.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A row operation multiplies whole words of the pivot row by one element at a time. The rows
	/// below a pivot are left unreduced, each lane holding a sum of carryless products that still
	/// fits its byte (see <see cref="Gf16Utils"/>); a pivot row is reduced before it is normalised, and an
	/// element read as a pivot or a factor is reduced when it is read. The lanes before a pivot that
	/// a whole-word operation also touches hold, in a solvable system, elements already eliminated,
	/// whose reduced value is zero, so the solution is the one the element-wise elimination gives.
	/// </para>
	/// <para>
	/// The matrix comes from the private key and the vinegar variables of the signature, so nothing
	/// here branches on it: there is no search for a pivot, no row swap and no skipped row operation,
	/// and a singular system is reported only once every row has been worked through.
	/// </para>
	/// </remarks>
	private static int PerformGaussianElimination(long[] gauss, int words, byte[] solution, int size) {
		int flagRedo = 0;
		for (int i = 0; i < size; i++) {
			int wi = i >>> 3;
			int shift = (i & 7) << 3;
			int ri = i * words;
			// Branchless pivot: add every lower row under a mask that is all-ones only while the pivot is still zero.
			int mask = Gf16Utils.CtGF16IsNotZero(Gf16Utils.ReducedLane(gauss[ri + wi], shift)) - 1;
			for (int j = i + 1; j < size; j++) {
				long wordMask = mask;
				for (int w = wi, rj = j * words; w < words; w++) {
					gauss[ri + w] ^= gauss[rj + w] & wordMask;
				}
				mask = Gf16Utils.CtGF16IsNotZero(Gf16Utils.ReducedLane(gauss[ri + wi], shift)) - 1;
			}
			// Still zero after trying every lower row => singular. Accumulate rather than
			// returning here, so the loop trip count does not depend on the matrix.
			flagRedo |= mask;
			// Reduce and normalize the pivot row
			long inv = (sbyte)Gf16.Inv(Gf16Utils.ReducedLane(gauss[ri + wi], shift));
			long m0 = (inv << 63) >> 63;
			long m1 = (inv << 62) >> 63;
			long m2 = (inv << 61) >> 63;
			long m3 = (inv << 60) >> 63;
			for (int w = wi; w < words; w++) {
				long x = Gf16Utils.Reduce(gauss[ri + w]);
				gauss[ri + w] = Gf16Utils.Reduce((x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3));
			}
			// Eliminate below; a zero factor gives a zero product, so no if-guard is needed
			for (int j = i + 1; j < size; j++) {
				int rj = j * words;
				long factor = (sbyte)Gf16Utils.ReducedLane(gauss[rj + wi], shift);
				m0 = (factor << 63) >> 63;
				m1 = (factor << 62) >> 63;
				m2 = (factor << 61) >> 63;
				m3 = (factor << 60) >> 63;
				for (int w = wi; w < words; w++) {
					long x = gauss[ri + w];
					gauss[rj + w] ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
				}
			}
		}
		if (flagRedo != 0) {
			return 1;
			// singular system, the caller resamples (matches the reference do-while)
		}
		// Back substitution, from the normalized rows, which are reduced
		for (int i = size - 1; i >= 0; i--) {
			int ri = i * words;
			int tmp = (int)(gauss[ri + (size >>> 3)] >>> ((size & 7) << 3)) & 0x0F;
			for (int j = i + 1; j < size; j++) {
				tmp ^= Gf16.Mul((int)(gauss[ri + (j >>> 3)] >>> ((j & 7) << 3)) & 0x0F, (sbyte)solution[j]);
			}
			solution[i] = (byte)tmp;
		}
		return 0;
	}

	private byte[] GetMessageHash(byte[] message) {
		byte[] hash = new byte[digestLength];
		shake.BlockUpdate(message, 0, message.Length);
		shake.OutputFinal(hash, 0, hash.Length);
		return hash;
	}
}
