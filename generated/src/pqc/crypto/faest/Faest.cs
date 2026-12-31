namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>Top-level FAEST sign and verify orchestrator.</summary>
/// <remarks>
/// <para>
/// Wires together <c>VOLE.commit</c>/<c>VOLE.reconstruct</c>, the
/// <c>vole-hash</c>, the witness expansion
/// (<see cref="AesWitnessExtension"/>), the constraint prover/verifier
/// (<see cref="FaestProof"/>), <c>BAVC.open</c>, and the H_2/H_3/H_4 transcript
/// hashes from <see cref="RandomOracle"/> into the FAEST sign/verify pair.
/// </para><para>
/// Signature layout (faest-ref <c>faest.c:22-94</c>):
/// <code>
///   c[0..tau-2]   (tau-1) * (ell/8 + 3*lambda/8 + UNIVERSAL_HASH_B)  bytes
///   u_tilde        lambda/8 + UNIVERSAL_HASH_B                      bytes
///   d              ell/8                                            bytes
///   a1_tilde       lambda/8                                         bytes
///   a2_tilde       lambda/8                                         bytes
///   decom_i        (variable, ends sig_size - lambda/8 - IV_SIZE - 4)
///   chall_3        lambda/8                                         bytes
///   iv_pre         IV_SIZE                                          bytes
///   ctr            4                                                bytes
/// </code>
/// faest-ref source of truth: <c>faest.c</c>.</para>
/// </remarks>
internal sealed partial class Faest {
	private Faest() {
	}

	// ----- signature layout helpers -----
	private static int EllHatBytes(FaestParameters p) {
		return p.Ell / 8 + 3 * p.LambdaBytes + FaestParameters.UniversalHashB;
	}

	private static int UtildeBytes(FaestParameters p) {
		return p.LambdaBytes + FaestParameters.UniversalHashB;
	}

	internal static int SigOffsetC(int i, FaestParameters p) {
		return i * EllHatBytes(p);
	}

	internal static int SigOffsetUTilde(FaestParameters p) {
		return (p.Tau - 1) * EllHatBytes(p);
	}

	internal static int SigOffsetD(FaestParameters p) {
		return SigOffsetUTilde(p) + UtildeBytes(p);
	}

	internal static int SigOffsetA1Tilde(FaestParameters p) {
		return SigOffsetD(p) + p.Ell / 8;
	}

	internal static int SigOffsetA2Tilde(FaestParameters p) {
		return SigOffsetA1Tilde(p) + p.LambdaBytes;
	}

	internal static int SigOffsetDecomI(FaestParameters p) {
		return SigOffsetA2Tilde(p) + p.LambdaBytes;
	}

	internal static int SigOffsetChall3(FaestParameters p) {
		return p.SigSize - 4 - FaestParameters.IvSize - p.LambdaBytes;
	}

	internal static int SigOffsetIvPre(FaestParameters p) {
		return p.SigSize - 4 - FaestParameters.IvSize;
	}

	internal static int SigOffsetCtr(FaestParameters p) {
		return p.SigSize - 4;
	}

	internal static int SigSizeDecomI(FaestParameters p) {
		return SigOffsetChall3(p) - SigOffsetDecomI(p);
	}

	// ----- hash helpers (faest.c:175-282) -----
	private static void HashMu(byte[] mu, byte[] owfIn, byte[] owfOut, byte[] msg, int msgOff, int msgLen, int lambda) {
		int lambdaBytes = lambda / 8;
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(owfIn);
		ro.Absorb(owfOut);
		ro.Absorb(msg, msgOff, msgLen);
		ro.AbsorbByte(RandomOracle.DOMAIN_H2_0);
		ro.Squeeze(mu, 0, 2 * lambdaBytes);
	}

	private static void HashIv(byte[] iv, int ivOff, byte[] ivPre, int ivPreOff, int lambda) {
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(ivPre, ivPreOff, FaestParameters.IvSize);
		ro.AbsorbByte(RandomOracle.DOMAIN_H4);
		ro.Squeeze(iv, ivOff, FaestParameters.IvSize);
	}

	private static void HashRIv(byte[] rootKey, byte[] sig, int ivPreSigOff, byte[] iv, byte[] owfKey, byte[] mu, byte[] rho, int lambda) {
		int lambdaBytes = lambda / 8;
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(owfKey);
		ro.Absorb(mu, 0, 2 * lambdaBytes);
		if (rho != null && rho.Length > 0) {
			ro.Absorb(rho);
		}
		ro.AbsorbByte(RandomOracle.DOMAIN_H3);
		ro.Squeeze(rootKey, 0, lambdaBytes);
		ro.Squeeze(sig, ivPreSigOff, FaestParameters.IvSize);
		HashIv(iv, 0, sig, ivPreSigOff, lambda);
	}

	private static void HashChallenge1(byte[] chall1, byte[] mu, byte[] hcom, byte[] sig, int cOff, byte[] iv, int lambda, int ell, int tau) {
		int lambdaBytes = lambda / 8;
		int ellHatBytes = ell / 8 + 3 * lambdaBytes + FaestParameters.UniversalHashB;
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(mu, 0, 2 * lambdaBytes);
		ro.Absorb(hcom, 0, 2 * lambdaBytes);
		ro.Absorb(sig, cOff, ellHatBytes * (tau - 1));
		ro.Absorb(iv, 0, FaestParameters.IvSize);
		ro.AbsorbByte(RandomOracle.DOMAIN_H2_1);
		ro.Squeeze(chall1, 0, 5 * lambdaBytes + 8);
	}

	private static RandomOracle HashChallenge2Init(byte[] chall1, byte[] sig, int uTildeOff, int lambda) {
		int lambdaBytes = lambda / 8;
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(chall1, 0, 5 * lambdaBytes + 8);
		ro.Absorb(sig, uTildeOff, lambdaBytes + FaestParameters.UniversalHashB);
		return ro;
	}

	private static void HashChallenge2UpdateVTilde(RandomOracle ctx, byte[] vTilde, int lambda) {
		int lambdaBytes = lambda / 8;
		ctx.Absorb(vTilde, 0, lambdaBytes + FaestParameters.UniversalHashB);
	}

	private static void HashChallenge2Finalize(byte[] chall2, RandomOracle ctx, byte[] sig, int dOff, int lambda, int ell) {
		int lambdaBytes = lambda / 8;
		ctx.Absorb(sig, dOff, ell / 8);
		ctx.AbsorbByte(RandomOracle.DOMAIN_H2_2);
		ctx.Squeeze(chall2, 0, 3 * lambdaBytes + 8);
	}

	private static RandomOracle HashChallenge3Init(byte[] chall2, byte[] a0Tilde, byte[] sig, int a1SigOff, int a2SigOff, int lambda) {
		int lambdaBytes = lambda / 8;
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(chall2, 0, 3 * lambdaBytes + 8);
		ro.Absorb(a0Tilde);
		ro.Absorb(sig, a1SigOff, lambdaBytes);
		ro.Absorb(sig, a2SigOff, lambdaBytes);
		return ro;
	}

	private static void HashChallenge3Final(byte[] sig, int chall3Off, RandomOracle ctx, int ctr, int lambda) {
		int lambdaBytes = lambda / 8;
		// Copy then update so the original context can be re-used for another ctr.
		RandomOracle copy = ctx.Copy();
		byte[] le = new byte[4];
		le[0] = (byte)ctr;
		le[1] = (byte)(ctr >>> 8);
		le[2] = (byte)(ctr >>> 16);
		le[3] = (byte)(ctr >>> 24);
		copy.Absorb(le);
		copy.AbsorbByte(RandomOracle.DOMAIN_H2_3);
		copy.Squeeze(sig, chall3Off, lambdaBytes);
	}

	private static void HashChallenge3OneShot(byte[] chall3, byte[] chall2, byte[] a0Tilde, byte[] sig, int a1SigOff, int a2SigOff, int ctr, int lambda) {
		int lambdaBytes = lambda / 8;
		RandomOracle ro = HashChallenge3Init(chall2, a0Tilde, sig, a1SigOff, a2SigOff, lambda);
		byte[] le = new byte[4];
		le[0] = (byte)ctr;
		le[1] = (byte)(ctr >>> 8);
		le[2] = (byte)(ctr >>> 16);
		le[3] = (byte)(ctr >>> 24);
		ro.Absorb(le);
		ro.AbsorbByte(RandomOracle.DOMAIN_H2_3);
		ro.Squeeze(chall3, 0, lambdaBytes);
	}

	/// <summary>
	/// True iff bits <c>start..lambda</c> of <c>chall3</c> are all zero — the
	///  proof-of-work grind condition (faest-ref <c>check_challenge_3</c>).
	///  Constant-time: OR-folds every bit in the range and tests once at the end,
	///  rather than early-returning on the first set bit. During the sign-time
	///  grind loop the candidate <c>chall3</c> is secret-derived; the accepted
	///  iteration count is published via the signature counter anyway, but
	///  avoiding the per-bit branch keeps timing of the rejected candidates from
	///  leaking which high bit fired the rejection.
	/// </summary>
	private static bool CheckChallenge3(byte[] chall3, int start, int lambda) {
		int acc = 0;
		for (int b = start; b < lambda; b++) {
			acc |= ((sbyte)chall3[b >> 3] >>> (b & 7)) & 1;
		}
		return acc == 0;
	}

	/// <summary>
	/// Decode chall_3 into tau indices, each k or k-1 bits long. Returns null if
	///  any index exceeds the corresponding <c>Ni</c>. faest-ref:
	///  <c>decode_all_chall_3</c>.
	/// </summary>
	/// <remarks>
	/// Constant-time: walks the full index list and OR-accumulates an
	///  out-of-range flag; only the final return distinguishes valid from
	///  invalid, so the per-byte timing of the decoded indices doesn't leak.
	/// </remarks>
	private static int[] DecodeAllChall3(byte[] chall3, FaestParameters @params) {
		int tau = @params.Tau;
		int tau1 = @params.Tau1;
		int k = @params.K;
		int[] @out = new int[tau];
		int oob = 0;
		for (int i = 0; i < tau; i++) {
			int lo;
			int hi;
			if (i < tau1) {
				lo = i * k;
				hi = (i + 1) * k;
			}
			else {
				int t = i - tau1;
				lo = tau1 * k + t * (k - 1);
				hi = tau1 * k + (t + 1) * (k - 1);
			}
			int v = 0;
			for (int j = lo; j < hi; j++) {
				v |= (((sbyte)chall3[j >> 3] >>> (j & 7)) & 1) << (j - lo);
			}
			int ni = Bavc.MaxNodeIndex(i, tau1, k);
			oob |= (ni - 1 - v) >>> 31;
			@out[i] = v;
		}
		return oob != 0 ? null : @out;
	}

	/// <summary>
	/// Compute the FAEST one-way function output <c>y = OWF(key, input)</c> per
	/// the parameter set.
	/// </summary>
	/// <remarks>
	/// <list type="bullet">
	///   <item><description>Non-EM (lambda=128): AES-128 encryption.</description></item>
	///   <item><description>Non-EM (lambda=192/256): two parallel AES-192/AES-256 encryptions of
	///       <c>(input, input XOR 1)</c> concatenated.</description></item>
	///   <item><description>EM (lambda=128): AES-128 with key = <c>input</c>, plaintext = <c>key</c>;
	///       result XOR'd with <c>key</c>.</description></item>
	///   <item><description>EM (lambda=192/256): Rijndael-192/256 (192/256-bit block) analogue.</description></item>
	/// </list>
	/// </remarks>
	internal static void Owf(byte[] key, byte[] input, byte[] output, FaestParameters p) {
		int lambda = p.Lambda;
		if (p.IsEm) {
			if (lambda == 128) {
				FaestAes.Aes128EncryptBlock(input, 0, key, 0, output, 0);
			}
			else if (lambda == 192) {
				FaestAes.Rijndael192EncryptBlock(input, 0, key, 0, output, 0);
			}
			else {
				FaestAes.Rijndael256EncryptBlock(input, 0, key, 0, output, 0);
			}
			for (int i = 0; i < output.Length; i++) {
				output[i] ^= key[i];
			}
			return;
		}
		if (lambda == 128) {
			FaestAes.Aes128EncryptBlock(key, 0, input, 0, output, 0);
		}
		else if (lambda == 192) {
			FaestAes.Aes192EncryptBlock(key, 0, input, 0, output, 0);
			byte[] in2 = (byte[])((byte[])input.Clone());
			in2[0] = unchecked((byte)(in2[0] ^ (0x01)));
			FaestAes.Aes192EncryptBlock(key, 0, in2, 0, output, 16);
		}
		else {
			FaestAes.Aes256EncryptBlock(key, 0, input, 0, output, 0);
			byte[] in2 = (byte[])((byte[])input.Clone());
			in2[0] = unchecked((byte)(in2[0] ^ (0x01)));
			FaestAes.Aes256EncryptBlock(key, 0, in2, 0, output, 16);
		}
	}

	// ----- public API -----
	/// <summary>
	/// FAEST sign. Writes the signature to <c>sig[0..p.getSigSize()]</c>.
	/// faest-ref: <c>faest_sign</c>, faest.c:304.
	/// </summary>
	internal static void Sign(byte[] sig, byte[] msg, byte[] owfKey, byte[] owfInput, byte[] owfOutput, byte[] rho, FaestParameters p) {
		int ell = p.Ell;
		int ellBytes = ell / 8;
		int lambda = p.Lambda;
		int lambdaBytes = p.LambdaBytes;
		int tau = p.Tau;
		int ellHat = ell + 3 * lambda + 8 * FaestParameters.UniversalHashB;
		int ellHatBytes = ellHat / 8;
		int wGrind = p.WGrind;
		byte[] mu = new byte[2 * lambdaBytes];
		HashMu(mu, owfInput, owfOutput, msg, 0, msg.Length, lambda);
		byte[] rootKey = new byte[lambdaBytes];
		byte[] iv = new byte[FaestParameters.IvSize];
		HashRIv(rootKey, sig, SigOffsetIvPre(p), iv, owfKey, mu, rho, lambda);
		Vole.Commit voleCommit = Vole.DoCommit(rootKey, iv, ellHat, p);
		// Copy c into the signature.
		JavaSystem.Arraycopy(voleCommit.c, 0, sig, SigOffsetC(0, p), voleCommit.c.Length);
		byte[] chall1 = new byte[5 * lambdaBytes + 8];
		HashChallenge1(chall1, mu, voleCommit.bavc.h, sig, SigOffsetC(0, p), iv, lambda, ell, tau);
		// Compute u_tilde = vole_hash(chall1, u).
		UniversalHashing.VoleHash(sig, SigOffsetUTilde(p), chall1, 0, voleCommit.u, 0, ell, lambda);
		// chall_2 = H2(chall_1 || u_tilde || V_tilde[0..lambda] || d) with DOMAIN_H2_2.
		RandomOracle chall2Ctx = HashChallenge2Init(chall1, sig, SigOffsetUTilde(p), lambda);
		byte[] vTilde = new byte[lambdaBytes + FaestParameters.UniversalHashB];
		for (int i = 0; i < lambda; i++) {
			UniversalHashing.VoleHash(vTilde, 0, chall1, 0, voleCommit.v[i], 0, ell, lambda);
			HashChallenge2UpdateVTilde(chall2Ctx, vTilde, lambda);
		}
		byte[] w = AesWitnessExtension.ExtendWitness(owfKey, owfInput, p);
		// d = w XOR u (only ell/8 bytes — w is exactly ell bits packed)
		for (int i = 0; i < ellBytes; i++) {
			sig[SigOffsetD(p) + i] = (byte)((sbyte)w[i] ^ (sbyte)voleCommit.u[i]);
		}
		byte[] chall2 = new byte[3 * lambdaBytes + 8];
		HashChallenge2Finalize(chall2, chall2Ctx, sig, SigOffsetD(p), lambda, ell);
		byte[] wBits = new byte[ell];
		for (int i = 0; i < ell; i++) {
			wBits[i] = (byte)(((sbyte)w[i >> 3] >>> (i & 7)) & 1);
		}
		byte[] uBits = new byte[2 * lambda];
		for (int i = 0; i < 2 * lambda; i++) {
			int srcBit = ell + i;
			uBits[i] = (byte)(((sbyte)voleCommit.u[srcBit >> 3] >>> (srcBit & 7)) & 1);
		}
		byte[] a0Tilde = new byte[lambdaBytes];
		byte[] a1Tilde = new byte[lambdaBytes];
		byte[] a2Tilde = new byte[lambdaBytes];
		FaestProof.AesProve(a0Tilde, a1Tilde, a2Tilde, wBits, uBits, voleCommit.v, owfInput, owfOutput, chall2, p);
		JavaSystem.Arraycopy(a1Tilde, 0, sig, SigOffsetA1Tilde(p), lambdaBytes);
		JavaSystem.Arraycopy(a2Tilde, 0, sig, SigOffsetA2Tilde(p), lambdaBytes);
		// Counter-based grind: try ctr until chall_3 satisfies check_challenge_3 and
		// decode_all_chall_3, and BAVC.open succeeds.
		RandomOracle chall3Ctx = HashChallenge3Init(chall2, a0Tilde, sig, SigOffsetA1Tilde(p), SigOffsetA2Tilde(p), lambda);
		int ctr = 0;
		byte[] decomI = null;
		while (true) {
			HashChallenge3Final(sig, SigOffsetChall3(p), chall3Ctx, ctr, lambda);
			byte[] chall3 = Arrays.CopyOfRange(sig, SigOffsetChall3(p), SigOffsetChall3(p) + lambdaBytes);
			if (!CheckChallenge3(chall3, lambda - wGrind, lambda)) {
				ctr++;
				continue;
			}
			int[] decoded = DecodeAllChall3(chall3, p);
			if (decoded == null) {
				ctr++;
				continue;
			}
			byte[] candidate = Bavc.Open(voleCommit.bavc, decoded, p);
			if (candidate != null) {
				decomI = candidate;
				break;
			}
			ctr++;
		}
		JavaSystem.Arraycopy(decomI, 0, sig, SigOffsetDecomI(p), decomI.Length);
		// counter (little-endian uint32)
		sig[SigOffsetCtr(p)] = (byte)ctr;
		sig[SigOffsetCtr(p) + 1] = (byte)(ctr >>> 8);
		sig[SigOffsetCtr(p) + 2] = (byte)(ctr >>> 16);
		sig[SigOffsetCtr(p) + 3] = (byte)(ctr >>> 24);
	}

	/// <summary>
	/// FAEST verify. Returns 0 on success, a negative value on failure.
	/// faest-ref: <c>faest_verify</c>, faest.c:426.
	/// </summary>
	internal static int Verify(byte[] msg, byte[] sig, byte[] owfInput, byte[] owfOutput, FaestParameters p) {
		int ell = p.Ell;
		int lambda = p.Lambda;
		int lambdaBytes = p.LambdaBytes;
		int tau = p.Tau;
		int ellHat = ell + 3 * lambda + 8 * FaestParameters.UniversalHashB;
		int ellHatBytes = ellHat / 8;
		int utildeBytes = lambdaBytes + FaestParameters.UniversalHashB;
		byte[] chall3 = Arrays.CopyOfRange(sig, SigOffsetChall3(p), SigOffsetChall3(p) + lambdaBytes);
		if (!CheckChallenge3(chall3, lambda - p.WGrind, lambda)) {
			return -2;
		}
		byte[] mu = new byte[2 * lambdaBytes];
		HashMu(mu, owfInput, owfOutput, msg, 0, msg.Length, lambda);
		byte[] iv = new byte[FaestParameters.IvSize];
		HashIv(iv, 0, sig, SigOffsetIvPre(p), lambda);
		int[] decoded = DecodeAllChall3(chall3, p);
		if (decoded == null) {
			return -2;
		}
		// Reconstruct VOLE matrix Q.
		byte[] decomI = Arrays.CopyOfRange(sig, SigOffsetDecomI(p), SigOffsetDecomI(p) + SigSizeDecomI(p));
		byte[] c = Arrays.CopyOfRange(sig, SigOffsetC(0, p), SigOffsetC(0, p) + (tau - 1) * ellHatBytes);
		Vole.Reconstruct rec = Vole.DoReconstruct(decomI, decoded, iv, c, ellHat, p);
		if (rec == null) {
			return -3;
		}
		byte[] chall1 = new byte[5 * lambdaBytes + 8];
		HashChallenge1(chall1, mu, rec.com, sig, SigOffsetC(0, p), iv, lambda, ell, tau);
		RandomOracle chall2Ctx = HashChallenge2Init(chall1, sig, SigOffsetUTilde(p), lambda);
		byte[] qTilde = new byte[lambdaBytes + FaestParameters.UniversalHashB];
		for (int i = 0; i < lambda; i++) {
			UniversalHashing.VoleHash(qTilde, 0, chall1, 0, rec.q[i], 0, ell, lambda);
			int chall3Bit = ((sbyte)chall3[i >> 3] >>> (i & 7)) & 1;
			if (chall3Bit != 0) {
				for (int b = 0; b < utildeBytes; b++) {
					qTilde[b] ^= sig[SigOffsetUTilde(p) + b];
				}
			}
			HashChallenge2UpdateVTilde(chall2Ctx, qTilde, lambda);
		}
		byte[] chall2 = new byte[3 * lambdaBytes + 8];
		HashChallenge2Finalize(chall2, chall2Ctx, sig, SigOffsetD(p), lambda, ell);
		byte[] dBits = new byte[ell];
		for (int i = 0; i < ell; i++) {
			dBits[i] = (byte)(((sbyte)sig[SigOffsetD(p) + (i >> 3)] >>> (i & 7)) & 1);
		}
		byte[] a1Tilde = Arrays.CopyOfRange(sig, SigOffsetA1Tilde(p), SigOffsetA1Tilde(p) + lambdaBytes);
		byte[] a2Tilde = Arrays.CopyOfRange(sig, SigOffsetA2Tilde(p), SigOffsetA2Tilde(p) + lambdaBytes);
		byte[] a0Tilde = FaestProof.AesVerify(dBits, rec.q, chall2, chall3, a1Tilde, a2Tilde, owfInput, owfOutput, p);
		int ctr = (sig[SigOffsetCtr(p)] & 0xff) | ((sig[SigOffsetCtr(p) + 1] & 0xff) << 8) | ((sig[SigOffsetCtr(p) + 2] & 0xff) << 16) | ((sig[SigOffsetCtr(p) + 3] & 0xff) << 24);
		byte[] expected = new byte[lambdaBytes];
		HashChallenge3OneShot(expected, chall2, a0Tilde, sig, SigOffsetA1Tilde(p), SigOffsetA2Tilde(p), ctr, lambda);
		return Arrays.ConstantTimeAreEqual(expected, chall3) ? 0 : -1;
	}
}
