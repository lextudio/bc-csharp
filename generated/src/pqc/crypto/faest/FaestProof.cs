namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Top-level FAEST AES prover and verifier — the QuickSilver-style proof
/// generator that ties VOLE commitments into the constraint accumulator from
/// <see cref="FaestAesConstraints"/>.
/// </summary>
/// <remarks>faest-ref source of truth: <c>faest_aes.c</c> (lines 4992-5375).</remarks>
internal sealed partial class FaestProof {
	private FaestProof() {
	}

	/// <summary>
	/// Column-to-row-major reshape of the VOLE matrix V (or Q). Each column
	/// <c>V[col]</c> is a packed bit array of length <c>(ell + 2*lambda + 7) / 8</c>
	/// bytes. The output is an array of <c>ell + 2*lambda</c> field elements,
	/// where the i-th element holds bit <c>i</c> of every column packed across
	/// its <c>lambda</c> bits.
	/// </summary>
	internal static void ColumnToRowMajorAndShrinkV128(long[] @out, byte[][] V, int ell) {
		int rows = ell + 2 * 128;
		byte[] rowBytes = new byte[Bf128.BYTES];
		for (int row = 0; row < rows; row++) {
			Arrays.Fill(rowBytes, unchecked((byte)(0)));
			for (int col = 0; col < 128; col++) {
				int bit = ((sbyte)V[col][row >> 3] >>> (row & 7)) & 1;
				rowBytes[col >> 3] |= (byte)(bit << (col & 7));
			}
			Bf128.Load(@out, row * Bf128.LIMBS, rowBytes, 0);
		}
	}

	internal static void ColumnToRowMajorAndShrinkV192(long[] @out, byte[][] V, int ell) {
		int rows = ell + 2 * 192;
		byte[] rowBytes = new byte[Bf192.BYTES];
		for (int row = 0; row < rows; row++) {
			Arrays.Fill(rowBytes, unchecked((byte)(0)));
			for (int col = 0; col < 192; col++) {
				int bit = ((sbyte)V[col][row >> 3] >>> (row & 7)) & 1;
				rowBytes[col >> 3] |= (byte)(bit << (col & 7));
			}
			Bf192.Load(@out, row * Bf192.LIMBS, rowBytes, 0);
		}
	}

	internal static void ColumnToRowMajorAndShrinkV256(long[] @out, byte[][] V, int ell) {
		int rows = ell + 2 * 256;
		byte[] rowBytes = new byte[Bf256.BYTES];
		for (int row = 0; row < rows; row++) {
			Arrays.Fill(rowBytes, unchecked((byte)(0)));
			for (int col = 0; col < 256; col++) {
				int bit = ((sbyte)V[col][row >> 3] >>> (row & 7)) & 1;
				rowBytes[col >> 3] |= (byte)(bit << (col & 7));
			}
			Bf256.Load(@out, row * Bf256.LIMBS, rowBytes, 0);
		}
	}

	// ====== aes_<lambda>_prover ======
	// faest_aes.c:4992 (128) / 5050 (192) / 5107 (256).
	//
	// Outputs three lambda-byte values (a0_tilde, a1_tilde, a2_tilde) that
	// collectively prove the AES (or Rijndael, for EM) constraint polynomial.
	// The challenge {@code chall2} keys the zk_hash universal hash.
	internal static void AesProver128(byte[] a0Tilde, byte[] a1Tilde, byte[] a2Tilde, byte[] wBits, byte[] uBits, byte[][] V, byte[] owfIn, byte[] owfOut, byte[] chall2, FaestParameters @params) {
		int lambda = @params.Lambda;
		int c = @params.GetC();
		int ell = @params.Ell;
		long[] wTag = new long[(ell + 2 * lambda) * Bf128.LIMBS];
		ColumnToRowMajorAndShrinkV128(wTag, V, ell);
		// bf_u_bits[i] = from_bit(u_bits[i]) for i in 0..2*lambda
		long[] bfUBits = new long[2 * lambda * Bf128.LIMBS];
		for (int i = 0; i < 2 * lambda; i++) {
			Bf128.FromBit(bfUBits, i * Bf128.LIMBS, (sbyte)uBits[i]);
		}
		long[] bfUStar0 = new long[Bf128.LIMBS];
		Bf128.SumPoly(bfUStar0, 0, bfUBits, 0);
		long[] bfUStar1 = new long[Bf128.LIMBS];
		Bf128.SumPoly(bfUStar1, 0, bfUBits, lambda * Bf128.LIMBS);
		long[] bfVStar0 = new long[Bf128.LIMBS];
		Bf128.SumPoly(bfVStar0, 0, wTag, ell * Bf128.LIMBS);
		long[] bfVStar1 = new long[Bf128.LIMBS];
		Bf128.SumPoly(bfVStar1, 0, wTag, (ell + lambda) * Bf128.LIMBS);
		long[] z0Tag = new long[c * Bf128.LIMBS];
		long[] z1Val = new long[c * Bf128.LIMBS];
		long[] z2Gamma = new long[c * Bf128.LIMBS];
		FaestAesConstraints.ConstraintsProver128(z0Tag, z1Val, z2Gamma, wBits, wTag, owfIn, owfOut, @params);
		UniversalHashing.ZkHash128 a0Ctx = new UniversalHashing.ZkHash128(chall2, 0);
		UniversalHashing.ZkHash128 a1Ctx = new UniversalHashing.ZkHash128(chall2, 0);
		UniversalHashing.ZkHash128 a2Ctx = new UniversalHashing.ZkHash128(chall2, 0);
		for (int i = 0; i < c; i++) {
			a0Ctx.Update(z0Tag, i * Bf128.LIMBS);
			a1Ctx.Update(z1Val, i * Bf128.LIMBS);
			a2Ctx.Update(z2Gamma, i * Bf128.LIMBS);
		}
		a0Ctx.Finalize(a0Tilde, 0, bfVStar0, 0);
		long[] u0v1 = new long[Bf128.LIMBS];
		Bf128.Add(u0v1, 0, bfUStar0, 0, bfVStar1, 0);
		a1Ctx.Finalize(a1Tilde, 0, u0v1, 0);
		a2Ctx.Finalize(a2Tilde, 0, bfUStar1, 0);
	}

	internal static void AesProver192(byte[] a0Tilde, byte[] a1Tilde, byte[] a2Tilde, byte[] wBits, byte[] uBits, byte[][] V, byte[] owfIn, byte[] owfOut, byte[] chall2, FaestParameters @params) {
		int lambda = @params.Lambda;
		int c = @params.GetC();
		int ell = @params.Ell;
		long[] wTag = new long[(ell + 2 * lambda) * Bf192.LIMBS];
		ColumnToRowMajorAndShrinkV192(wTag, V, ell);
		long[] bfUBits = new long[2 * lambda * Bf192.LIMBS];
		for (int i = 0; i < 2 * lambda; i++) {
			Bf192.FromBit(bfUBits, i * Bf192.LIMBS, (sbyte)uBits[i]);
		}
		long[] bfUStar0 = new long[Bf192.LIMBS];
		Bf192.SumPoly(bfUStar0, 0, bfUBits, 0);
		long[] bfUStar1 = new long[Bf192.LIMBS];
		Bf192.SumPoly(bfUStar1, 0, bfUBits, lambda * Bf192.LIMBS);
		long[] bfVStar0 = new long[Bf192.LIMBS];
		Bf192.SumPoly(bfVStar0, 0, wTag, ell * Bf192.LIMBS);
		long[] bfVStar1 = new long[Bf192.LIMBS];
		Bf192.SumPoly(bfVStar1, 0, wTag, (ell + lambda) * Bf192.LIMBS);
		long[] z0Tag = new long[c * Bf192.LIMBS];
		long[] z1Val = new long[c * Bf192.LIMBS];
		long[] z2Gamma = new long[c * Bf192.LIMBS];
		FaestAesConstraints.ConstraintsProver192(z0Tag, z1Val, z2Gamma, wBits, wTag, owfIn, owfOut, @params);
		UniversalHashing.ZkHash192 a0Ctx = new UniversalHashing.ZkHash192(chall2, 0);
		UniversalHashing.ZkHash192 a1Ctx = new UniversalHashing.ZkHash192(chall2, 0);
		UniversalHashing.ZkHash192 a2Ctx = new UniversalHashing.ZkHash192(chall2, 0);
		for (int i = 0; i < c; i++) {
			a0Ctx.Update(z0Tag, i * Bf192.LIMBS);
			a1Ctx.Update(z1Val, i * Bf192.LIMBS);
			a2Ctx.Update(z2Gamma, i * Bf192.LIMBS);
		}
		a0Ctx.Finalize(a0Tilde, 0, bfVStar0, 0);
		long[] u0v1 = new long[Bf192.LIMBS];
		Bf192.Add(u0v1, 0, bfUStar0, 0, bfVStar1, 0);
		a1Ctx.Finalize(a1Tilde, 0, u0v1, 0);
		a2Ctx.Finalize(a2Tilde, 0, bfUStar1, 0);
	}

	internal static void AesProver256(byte[] a0Tilde, byte[] a1Tilde, byte[] a2Tilde, byte[] wBits, byte[] uBits, byte[][] V, byte[] owfIn, byte[] owfOut, byte[] chall2, FaestParameters @params) {
		int lambda = @params.Lambda;
		int c = @params.GetC();
		int ell = @params.Ell;
		long[] wTag = new long[(ell + 2 * lambda) * Bf256.LIMBS];
		ColumnToRowMajorAndShrinkV256(wTag, V, ell);
		long[] bfUBits = new long[2 * lambda * Bf256.LIMBS];
		for (int i = 0; i < 2 * lambda; i++) {
			Bf256.FromBit(bfUBits, i * Bf256.LIMBS, (sbyte)uBits[i]);
		}
		long[] bfUStar0 = new long[Bf256.LIMBS];
		Bf256.SumPoly(bfUStar0, 0, bfUBits, 0);
		long[] bfUStar1 = new long[Bf256.LIMBS];
		Bf256.SumPoly(bfUStar1, 0, bfUBits, lambda * Bf256.LIMBS);
		long[] bfVStar0 = new long[Bf256.LIMBS];
		Bf256.SumPoly(bfVStar0, 0, wTag, ell * Bf256.LIMBS);
		long[] bfVStar1 = new long[Bf256.LIMBS];
		Bf256.SumPoly(bfVStar1, 0, wTag, (ell + lambda) * Bf256.LIMBS);
		long[] z0Tag = new long[c * Bf256.LIMBS];
		long[] z1Val = new long[c * Bf256.LIMBS];
		long[] z2Gamma = new long[c * Bf256.LIMBS];
		FaestAesConstraints.ConstraintsProver256(z0Tag, z1Val, z2Gamma, wBits, wTag, owfIn, owfOut, @params);
		UniversalHashing.ZkHash256 a0Ctx = new UniversalHashing.ZkHash256(chall2, 0);
		UniversalHashing.ZkHash256 a1Ctx = new UniversalHashing.ZkHash256(chall2, 0);
		UniversalHashing.ZkHash256 a2Ctx = new UniversalHashing.ZkHash256(chall2, 0);
		for (int i = 0; i < c; i++) {
			a0Ctx.Update(z0Tag, i * Bf256.LIMBS);
			a1Ctx.Update(z1Val, i * Bf256.LIMBS);
			a2Ctx.Update(z2Gamma, i * Bf256.LIMBS);
		}
		a0Ctx.Finalize(a0Tilde, 0, bfVStar0, 0);
		long[] u0v1 = new long[Bf256.LIMBS];
		Bf256.Add(u0v1, 0, bfUStar0, 0, bfVStar1, 0);
		a1Ctx.Finalize(a1Tilde, 0, u0v1, 0);
		a2Ctx.Finalize(a2Tilde, 0, bfUStar1, 0);
	}

	// ====== aes_<lambda>_verifier ======
	// faest_aes.c:5167 (128) / 5225 (192) / 5283 (256).
	//
	// Computes the reconstructed {@code a0_tilde}: combine the constraint
	// polynomial evaluation z2_key with q_star (the universal-hash-finalize term
	// from the verifier-side VOLE projection) and the prover's a1_tilde/a2_tilde
	// adjustments, all evaluated at delta = chall3.
	internal static void AesVerifier128(byte[] a0TildeOut, byte[] dBits, byte[][] Q, byte[] owfIn, byte[] owfOut, byte[] chall2, byte[] chall3, byte[] a1Tilde, byte[] a2Tilde, FaestParameters @params) {
		int lambda = @params.Lambda;
		int c = @params.GetC();
		int ell = @params.Ell;
		long[] bfDelta = new long[Bf128.LIMBS];
		Bf128.Load(bfDelta, 0, chall3, 0);
		long[] bfDeltaSq = new long[Bf128.LIMBS];
		Bf128.Mul(bfDeltaSq, 0, bfDelta, 0, bfDelta, 0);
		long[] qKey = new long[(ell + 2 * lambda) * Bf128.LIMBS];
		ColumnToRowMajorAndShrinkV128(qKey, Q, ell);
		long[] qStar0 = new long[Bf128.LIMBS];
		Bf128.SumPoly(qStar0, 0, qKey, ell * Bf128.LIMBS);
		long[] qStar1 = new long[Bf128.LIMBS];
		Bf128.SumPoly(qStar1, 0, qKey, (ell + lambda) * Bf128.LIMBS);
		long[] qStar = new long[Bf128.LIMBS];
		long[] tmp = new long[Bf128.LIMBS];
		Bf128.Mul(tmp, 0, bfDelta, 0, qStar1, 0);
		Bf128.Add(qStar, 0, qStar0, 0, tmp, 0);
		long[] wKey = new long[ell * Bf128.LIMBS];
		for (int i = 0; i < ell; i++) {
			Bf128.MulBit(tmp, 0, bfDelta, 0, (sbyte)dBits[i]);
			Bf128.Add(wKey, i * Bf128.LIMBS, qKey, i * Bf128.LIMBS, tmp, 0);
		}
		long[] z2Key = new long[c * Bf128.LIMBS];
		FaestAesConstraints.ConstraintsVerifier128(z2Key, wKey, owfIn, owfOut, bfDelta, @params);
		UniversalHashing.ZkHash128 bCtx = new UniversalHashing.ZkHash128(chall2, 0);
		for (int i = 0; i < c; i++) {
			bCtx.Update(z2Key, i * Bf128.LIMBS);
		}
		byte[] qTilde = new byte[Bf128.BYTES];
		bCtx.Finalize(qTilde, 0, qStar, 0);
		long[] qTildeF = new long[Bf128.LIMBS];
		Bf128.Load(qTildeF, 0, qTilde, 0);
		long[] a1F = new long[Bf128.LIMBS];
		Bf128.Load(a1F, 0, a1Tilde, 0);
		long[] a2F = new long[Bf128.LIMBS];
		Bf128.Load(a2F, 0, a2Tilde, 0);
		long[] tmp1 = new long[Bf128.LIMBS];
		Bf128.Mul(tmp1, 0, a1F, 0, bfDelta, 0);
		long[] tmp2 = new long[Bf128.LIMBS];
		Bf128.Mul(tmp2, 0, a2F, 0, bfDeltaSq, 0);
		long[] ret = new long[Bf128.LIMBS];
		Bf128.Add(ret, 0, qTildeF, 0, tmp1, 0);
		Bf128.AddInPlace(ret, 0, tmp2, 0);
		Bf128.Store(a0TildeOut, 0, ret, 0);
	}

	internal static void AesVerifier192(byte[] a0TildeOut, byte[] dBits, byte[][] Q, byte[] owfIn, byte[] owfOut, byte[] chall2, byte[] chall3, byte[] a1Tilde, byte[] a2Tilde, FaestParameters @params) {
		int lambda = @params.Lambda;
		int c = @params.GetC();
		int ell = @params.Ell;
		long[] bfDelta = new long[Bf192.LIMBS];
		Bf192.Load(bfDelta, 0, chall3, 0);
		long[] bfDeltaSq = new long[Bf192.LIMBS];
		Bf192.Mul(bfDeltaSq, 0, bfDelta, 0, bfDelta, 0);
		long[] qKey = new long[(ell + 2 * lambda) * Bf192.LIMBS];
		ColumnToRowMajorAndShrinkV192(qKey, Q, ell);
		long[] qStar0 = new long[Bf192.LIMBS];
		Bf192.SumPoly(qStar0, 0, qKey, ell * Bf192.LIMBS);
		long[] qStar1 = new long[Bf192.LIMBS];
		Bf192.SumPoly(qStar1, 0, qKey, (ell + lambda) * Bf192.LIMBS);
		long[] qStar = new long[Bf192.LIMBS];
		long[] tmp = new long[Bf192.LIMBS];
		Bf192.Mul(tmp, 0, bfDelta, 0, qStar1, 0);
		Bf192.Add(qStar, 0, qStar0, 0, tmp, 0);
		long[] wKey = new long[ell * Bf192.LIMBS];
		for (int i = 0; i < ell; i++) {
			Bf192.MulBit(tmp, 0, bfDelta, 0, (sbyte)dBits[i]);
			Bf192.Add(wKey, i * Bf192.LIMBS, qKey, i * Bf192.LIMBS, tmp, 0);
		}
		long[] z2Key = new long[c * Bf192.LIMBS];
		FaestAesConstraints.ConstraintsVerifier192(z2Key, wKey, owfIn, owfOut, bfDelta, @params);
		UniversalHashing.ZkHash192 bCtx = new UniversalHashing.ZkHash192(chall2, 0);
		for (int i = 0; i < c; i++) {
			bCtx.Update(z2Key, i * Bf192.LIMBS);
		}
		byte[] qTilde = new byte[Bf192.BYTES];
		bCtx.Finalize(qTilde, 0, qStar, 0);
		long[] qTildeF = new long[Bf192.LIMBS];
		Bf192.Load(qTildeF, 0, qTilde, 0);
		long[] a1F = new long[Bf192.LIMBS];
		Bf192.Load(a1F, 0, a1Tilde, 0);
		long[] a2F = new long[Bf192.LIMBS];
		Bf192.Load(a2F, 0, a2Tilde, 0);
		long[] tmp1 = new long[Bf192.LIMBS];
		Bf192.Mul(tmp1, 0, a1F, 0, bfDelta, 0);
		long[] tmp2 = new long[Bf192.LIMBS];
		Bf192.Mul(tmp2, 0, a2F, 0, bfDeltaSq, 0);
		long[] ret = new long[Bf192.LIMBS];
		Bf192.Add(ret, 0, qTildeF, 0, tmp1, 0);
		Bf192.AddInPlace(ret, 0, tmp2, 0);
		Bf192.Store(a0TildeOut, 0, ret, 0);
	}

	internal static void AesVerifier256(byte[] a0TildeOut, byte[] dBits, byte[][] Q, byte[] owfIn, byte[] owfOut, byte[] chall2, byte[] chall3, byte[] a1Tilde, byte[] a2Tilde, FaestParameters @params) {
		int lambda = @params.Lambda;
		int c = @params.GetC();
		int ell = @params.Ell;
		long[] bfDelta = new long[Bf256.LIMBS];
		Bf256.Load(bfDelta, 0, chall3, 0);
		long[] bfDeltaSq = new long[Bf256.LIMBS];
		Bf256.Mul(bfDeltaSq, 0, bfDelta, 0, bfDelta, 0);
		long[] qKey = new long[(ell + 2 * lambda) * Bf256.LIMBS];
		ColumnToRowMajorAndShrinkV256(qKey, Q, ell);
		long[] qStar0 = new long[Bf256.LIMBS];
		Bf256.SumPoly(qStar0, 0, qKey, ell * Bf256.LIMBS);
		long[] qStar1 = new long[Bf256.LIMBS];
		Bf256.SumPoly(qStar1, 0, qKey, (ell + lambda) * Bf256.LIMBS);
		long[] qStar = new long[Bf256.LIMBS];
		long[] tmp = new long[Bf256.LIMBS];
		Bf256.Mul(tmp, 0, bfDelta, 0, qStar1, 0);
		Bf256.Add(qStar, 0, qStar0, 0, tmp, 0);
		long[] wKey = new long[ell * Bf256.LIMBS];
		for (int i = 0; i < ell; i++) {
			Bf256.MulBit(tmp, 0, bfDelta, 0, (sbyte)dBits[i]);
			Bf256.Add(wKey, i * Bf256.LIMBS, qKey, i * Bf256.LIMBS, tmp, 0);
		}
		long[] z2Key = new long[c * Bf256.LIMBS];
		FaestAesConstraints.ConstraintsVerifier256(z2Key, wKey, owfIn, owfOut, bfDelta, @params);
		UniversalHashing.ZkHash256 bCtx = new UniversalHashing.ZkHash256(chall2, 0);
		for (int i = 0; i < c; i++) {
			bCtx.Update(z2Key, i * Bf256.LIMBS);
		}
		byte[] qTilde = new byte[Bf256.BYTES];
		bCtx.Finalize(qTilde, 0, qStar, 0);
		long[] qTildeF = new long[Bf256.LIMBS];
		Bf256.Load(qTildeF, 0, qTilde, 0);
		long[] a1F = new long[Bf256.LIMBS];
		Bf256.Load(a1F, 0, a1Tilde, 0);
		long[] a2F = new long[Bf256.LIMBS];
		Bf256.Load(a2F, 0, a2Tilde, 0);
		long[] tmp1 = new long[Bf256.LIMBS];
		Bf256.Mul(tmp1, 0, a1F, 0, bfDelta, 0);
		long[] tmp2 = new long[Bf256.LIMBS];
		Bf256.Mul(tmp2, 0, a2F, 0, bfDeltaSq, 0);
		long[] ret = new long[Bf256.LIMBS];
		Bf256.Add(ret, 0, qTildeF, 0, tmp1, 0);
		Bf256.AddInPlace(ret, 0, tmp2, 0);
		Bf256.Store(a0TildeOut, 0, ret, 0);
	}

	// ====== dispatchers ======
	// faest_aes.c:5343 (aes_prove) / 5361 (aes_verify).
	/// <summary>Lambda-dispatching FAEST prover.</summary>
	internal static void AesProve(byte[] a0Tilde, byte[] a1Tilde, byte[] a2Tilde, byte[] wBits, byte[] uBits, byte[][] V, byte[] owfIn, byte[] owfOut, byte[] chall2, FaestParameters @params) {
		switch (@params.Lambda) {
		case 256:
			AesProver256(a0Tilde, a1Tilde, a2Tilde, wBits, uBits, V, owfIn, owfOut, chall2, @params);
			break;
		case 192:
			AesProver192(a0Tilde, a1Tilde, a2Tilde, wBits, uBits, V, owfIn, owfOut, chall2, @params);
			break;
		default:
			AesProver128(a0Tilde, a1Tilde, a2Tilde, wBits, uBits, V, owfIn, owfOut, chall2, @params);
			break;
		}
	}

	/// <summary>
	/// Lambda-dispatching FAEST verifier. Returns the lambda-byte reconstructed
	///  <c>a0_tilde</c>; the caller compares against the prover-supplied value.
	/// </summary>
	internal static byte[] AesVerify(byte[] dBits, byte[][] Q, byte[] chall2, byte[] chall3, byte[] a1Tilde, byte[] a2Tilde, byte[] owfIn, byte[] owfOut, FaestParameters @params) {
		byte[] a0 = new byte[@params.LambdaBytes];
		switch (@params.Lambda) {
		case 256:
			AesVerifier256(a0, dBits, Q, owfIn, owfOut, chall2, chall3, a1Tilde, a2Tilde, @params);
			break;
		case 192:
			AesVerifier192(a0, dBits, Q, owfIn, owfOut, chall2, chall3, a1Tilde, a2Tilde, @params);
			break;
		default:
			AesVerifier128(a0, dBits, Q, owfIn, owfOut, chall2, chall3, a1Tilde, a2Tilde, @params);
			break;
		}
		return a0;
	}
}
