namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// FAEST AES constraint orchestration: encryption-round constraint accumulation
/// (<c>enc_constraints</c>) and the top-level <c>constraints</c> that wires
/// key-expansion and encryption constraints into the polynomial that proves an
/// AES (or Rijndael, for FAEST-EM) one-way-function evaluation.
/// </summary>
/// <remarks>faest-ref source of truth: <c>faest_aes.c</c> (lines 3167-4990).</remarks>
internal sealed partial class FaestAesConstraints {
	private FaestAesConstraints() {
	}

	// ====== enc_constraints prover (128) ======
	// faest_aes.c:3167.
	//
	// For each of R/2 "double rounds" emit:
	//  - per-byte inv_norm_constraint (3 deg-2 constraints per byte at offset 3*r*Nstbytes)
	//  - per-byte SBox/MixColumns/round-key constraint pair (2 deg-2 constraints per byte at offset (3*r+1)*Nstbytes)
	// Total z_deg* output size: 3 * Senc / 2 entries where Senc = R * Nstbits.
	internal static void EncConstraintsProver128(long[] zDeg0, long[] zDeg1, long[] zDeg2, byte[] owfIn, long[] owfInTag, byte[] owfOut, long[] owfOutTag, byte[] w, long[] wTag, byte[] k, long[] kTag, FaestParameters @params) {
		int Nst = @params.GetNst();
		int Nstbits = 32 * Nst;
		int R = @params.GetR();
		int Nstbytes = Nstbits / 8;
		byte[] stateBits = new byte[Nstbits];
		long[] stateBitsTag = new long[Nstbits * Bf128.LIMBS];
		FaestProofPrimitives.AddRoundKeyProver128(stateBits, stateBitsTag, owfIn, owfInTag, k, kTag, Nst);
		long[] stateConj = new long[8 * Nstbytes * Bf128.LIMBS];
		long[] stateConjTag = new long[8 * Nstbytes * Bf128.LIMBS];
		long[] stDashDeg2 = new long[8 * Nstbytes * Bf128.LIMBS];
		long[] stDashDeg1 = new long[8 * Nstbytes * Bf128.LIMBS];
		long[] stDashDeg0 = new long[8 * Nstbytes * Bf128.LIMBS];
		long[] y = new long[4 * Bf128.LIMBS];
		long[] yTag = new long[4 * Bf128.LIMBS];
		long[] k0Deg0 = new long[Nstbytes * Bf128.LIMBS];
		long[] k0Deg1 = new long[Nstbytes * Bf128.LIMBS];
		long[] k1Deg0 = new long[Nstbytes * Bf128.LIMBS];
		long[] k1Deg1 = new long[Nstbytes * Bf128.LIMBS];
		long[] k1Deg2 = new long[Nstbytes * Bf128.LIMBS];
		long[][] stBDeg0 = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[][] stBDeg1 = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[][] stBDeg2 = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[][] stBDeg0Tmp = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[][] stBDeg1Tmp = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[][] stBDeg2Tmp = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[] dummyKey = new long[Nstbytes * Bf128.LIMBS];
		byte[] sTilde = new byte[Nstbits];
		long[] sTildeTag = new long[Nstbits * Bf128.LIMBS];
		byte[] sDashDash = new byte[Nstbits];
		long[] sDashDashTag = new long[Nstbits * Bf128.LIMBS];
		byte[] s = new byte[Nstbits];
		long[] sTag = new long[Nstbits * Bf128.LIMBS];
		long[] sDeg0 = new long[Bf128.LIMBS];
		long[] sDeg1 = new long[Bf128.LIMBS];
		long[] sSqDeg0 = new long[Bf128.LIMBS];
		long[] sSqDeg1 = new long[Bf128.LIMBS];
		long[] tmp = new long[Bf128.LIMBS];
		long[] tmp2 = new long[Bf128.LIMBS];
		// Scratch for invNormConstraintsProver128's internal field operations,
		// hoisted out of the r×i inner loop.
		long[] invNormT1 = new long[Bf128.LIMBS];
		long[] invNormT2 = new long[Bf128.LIMBS];
		byte[] tmpState = new byte[Nstbits];
		long[] tmpStateTag = new long[Nstbits * Bf128.LIMBS];
		for (int r = 0; r < R / 2; r++) {
			FaestProofPrimitives.F256F2Conjugates1_128(stateConj, stateBits, Nst);
			FaestProofPrimitives.F256F2ConjugatesLambda_128(stateConjTag, stateBitsTag, Nst);
			int normsOff = (3 * Nstbits * r) / 2;
			int normTagsOff = ((3 * Nstbits * r) / 2) * Bf128.LIMBS;
			for (int i = 0; i < Nstbytes; i++) {
				FaestProofPrimitives.InvNormToConjugatesProver128(y, yTag, SliceBits(w, normsOff + 4 * i, 4), SliceLongs(wTag, normTagsOff + 4 * i * Bf128.LIMBS, 4 * Bf128.LIMBS));
				int zOff = (3 * r * Nstbytes + i) * Bf128.LIMBS;
				FaestProofPrimitives.InvNormConstraintsProver128(zDeg0, zOff, zDeg1, zOff, zDeg2, zOff, SliceLongs(stateConj, 8 * i * Bf128.LIMBS, 8 * Bf128.LIMBS), SliceLongs(stateConjTag, 8 * i * Bf128.LIMBS, 8 * Bf128.LIMBS), y, yTag, invNormT1, invNormT2);
				for (int j = 0; j < 8; j++) {
					int conjIndex = (i * 8 + ((j + 4) % 8)) * Bf128.LIMBS;
					int yIndex = (j % 4) * Bf128.LIMBS;
					int dst = (i * 8 + j) * Bf128.LIMBS;
					// st_dash_deg2 = state_conj * y
					Bf128.Mul(stDashDeg2, dst, stateConj, conjIndex, y, yIndex);
					// st_dash_deg1 = state_conj * y_tag + state_conj_tag * y
					Bf128.Mul(tmp, 0, stateConj, conjIndex, yTag, yIndex);
					Bf128.Mul(tmp2, 0, stateConjTag, conjIndex, y, yIndex);
					Bf128.Add(stDashDeg1, dst, tmp, 0, tmp2, 0);
					// st_dash_deg0 = state_conj_tag * y_tag
					Bf128.Mul(stDashDeg0, dst, stateConjTag, conjIndex, yTag, yIndex);
				}
			}
			// k_0 = state_to_bytes(k[(2r+1)*Nstbits..])
			// Note: upstream signature is (k_0_deg1, k_0_deg0, k, k_tag) — deg1 is the
			// byte_combine_bits output (value), deg0 is the byte_combine output (tag).
			FaestProofPrimitives.StateToBytesProver128(k0Deg1, k0Deg0, SliceBits(k, (2 * r + 1) * Nstbits, Nstbits), SliceLongs(kTag, (2 * r + 1) * Nstbits * Bf128.LIMBS, Nstbits * Bf128.LIMBS), Nst);
			// k_1 = k_0^2 — squaring of the byte-level deg-0/1 elements
			for (int b = 0; b < Nstbytes; b++) {
				int off = b * Bf128.LIMBS;
				Bf128.Mul(k1Deg0, off, k0Deg0, off, k0Deg0, off);
				Arrays.Fill(k1Deg1, off, off + Bf128.LIMBS, 0L);
				Bf128.Mul(k1Deg2, off, k0Deg1, off, k0Deg1, off);
			}
			// Zero the st_b accumulators.
			for (int b = 0; b < 2; b++) {
				Arrays.Fill(stBDeg0[b], 0, Nstbytes * Bf128.LIMBS, 0L);
				Arrays.Fill(stBDeg1[b], 0, Nstbytes * Bf128.LIMBS, 0L);
				Arrays.Fill(stBDeg2[b], 0, Nstbytes * Bf128.LIMBS, 0L);
			}
			Arrays.Fill(dummyKey, 0L);
			for (int b = 0; b < 2; b++) {
				FaestProofPrimitives.SboxAffineProver128(stBDeg0[b], stBDeg1[b], stBDeg2[b], stDashDeg0, stDashDeg1, stDashDeg2, b == 1, Nst);
				FaestProofPrimitives.ShiftRowsProver128(stBDeg0Tmp[b], stBDeg1Tmp[b], stBDeg2Tmp[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], Nst);
				JavaSystem.Arraycopy(stBDeg0Tmp[b], 0, stBDeg0[b], 0, Nstbytes * Bf128.LIMBS);
				JavaSystem.Arraycopy(stBDeg1Tmp[b], 0, stBDeg1[b], 0, Nstbytes * Bf128.LIMBS);
				JavaSystem.Arraycopy(stBDeg2Tmp[b], 0, stBDeg2[b], 0, Nstbytes * Bf128.LIMBS);
				FaestProofPrimitives.MixColumnsProver128(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0Tmp[b], stBDeg1Tmp[b], stBDeg2Tmp[b], b == 1, Nst);
				if (b == 0) {
					FaestProofPrimitives.AddRoundKeyBytesProver128(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], dummyKey, k0Deg0, k0Deg1, Nst);
				}
				else {
					FaestProofPrimitives.AddRoundKeyBytesProver128(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], k1Deg0, k1Deg1, k1Deg2, Nst);
				}
			}
			// s_tilde
			if (r == R / 2 - 1) {
				FaestProofPrimitives.AddRoundKeyProver128(sTilde, sTildeTag, owfOut, owfOutTag, SliceBits(k, R * Nstbits, Nstbits), SliceLongs(kTag, R * Nstbits * Bf128.LIMBS, Nstbits * Bf128.LIMBS), Nst);
			}
			else {
				int srcOff = Nstbits / 2 + (3 * Nstbits / 2) * r;
				JavaSystem.Arraycopy(w, srcOff, sTilde, 0, Nstbits);
				JavaSystem.Arraycopy(wTag, srcOff * Bf128.LIMBS, sTildeTag, 0, Nstbits * Bf128.LIMBS);
			}
			FaestProofPrimitives.InverseShiftRowsProver128(sDashDash, sDashDashTag, sTilde, sTildeTag, Nst);
			FaestProofPrimitives.InverseAffineProver128(s, sTag, sDashDash, sDashDashTag, Nst);
			for (int byteI = 0; byteI < Nstbytes; byteI++) {
				Bf128.ByteCombineBits(sDeg1, 0, s, 8 * byteI);
				Bf128.ByteCombine(sDeg0, 0, sTag, 8 * byteI * Bf128.LIMBS);
				Bf128.ByteCombineBitsSq(sSqDeg1, 0, s, 8 * byteI);
				Bf128.ByteCombineSq(sSqDeg0, 0, sTag, 8 * byteI * Bf128.LIMBS);
				int dst0 = ((3 * r + 1) * Nstbytes + 2 * byteI) * Bf128.LIMBS;
				int dst1 = ((3 * r + 1) * Nstbytes + 2 * byteI + 1) * Bf128.LIMBS;
				int stOff = byteI * Bf128.LIMBS;
				// z_deg0[2byte_i]   = s_sq_deg0 * st_b_deg0[0]
				Bf128.Mul(zDeg0, dst0, sSqDeg0, 0, stBDeg0[0], stOff);
				// z_deg1[2byte_i]   = s_sq_deg0 * st_b_deg1[0] + s_sq_deg1 * st_b_deg0[0]
				Bf128.Mul(tmp, 0, sSqDeg0, 0, stBDeg1[0], stOff);
				Bf128.Mul(tmp2, 0, sSqDeg1, 0, stBDeg0[0], stOff);
				Bf128.Add(zDeg1, dst0, tmp, 0, tmp2, 0);
				// z_deg2[2byte_i]   = s_sq_deg0 * st_b_deg2[0] + s_sq_deg1 * st_b_deg1[0] + s_deg0
				Bf128.Mul(tmp, 0, sSqDeg0, 0, stBDeg2[0], stOff);
				Bf128.Mul(tmp2, 0, sSqDeg1, 0, stBDeg1[0], stOff);
				Bf128.Add(zDeg2, dst0, tmp, 0, tmp2, 0);
				Bf128.AddInPlace(zDeg2, dst0, sDeg0, 0);
				// z_deg0[2byte_i+1] = s_deg0 * st_b_deg0[1]
				Bf128.Mul(zDeg0, dst1, sDeg0, 0, stBDeg0[1], stOff);
				// z_deg1[2byte_i+1] = s_deg0 * st_b_deg1[1] + s_deg1 * st_b_deg0[1] + st_b_deg0[0]
				Bf128.Mul(tmp, 0, sDeg0, 0, stBDeg1[1], stOff);
				Bf128.Mul(tmp2, 0, sDeg1, 0, stBDeg0[1], stOff);
				Bf128.Add(zDeg1, dst1, tmp, 0, tmp2, 0);
				Bf128.AddInPlace(zDeg1, dst1, stBDeg0[0], stOff);
				// z_deg2[2byte_i+1] = s_deg0 * st_b_deg2[1] + s_deg1 * st_b_deg1[1] + st_b_deg1[0]
				Bf128.Mul(tmp, 0, sDeg0, 0, stBDeg2[1], stOff);
				Bf128.Mul(tmp2, 0, sDeg1, 0, stBDeg1[1], stOff);
				Bf128.Add(zDeg2, dst1, tmp, 0, tmp2, 0);
				Bf128.AddInPlace(zDeg2, dst1, stBDeg1[0], stOff);
			}
			if (r != R / 2 - 1) {
				FaestProofPrimitives.BitwiseMixColumnProver128(tmpState, tmpStateTag, sTilde, sTildeTag, Nst);
				FaestProofPrimitives.AddRoundKeyProver128(stateBits, stateBitsTag, tmpState, tmpStateTag, SliceBits(k, (2 * r + 2) * Nstbits, Nstbits), SliceLongs(kTag, (2 * r + 2) * Nstbits * Bf128.LIMBS, Nstbits * Bf128.LIMBS), Nst);
			}
		}
	}

	// ====== enc_constraints verifier (128) ======
	// faest_aes.c:3864.
	internal static void EncConstraintsVerifier128(long[] zKey, long[] owfInKey, long[] owfOutKey, long[] wKey, long[] rkeysKey, long[] delta, FaestParameters @params) {
		int Nst = @params.GetNst();
		int Nstbits = 32 * Nst;
		int R = @params.GetR();
		int Nstbytes = Nstbits / 8;
		long[] stateBitsKey = new long[Nstbits * Bf128.LIMBS];
		FaestProofPrimitives.AddRoundKeyVerifier128(stateBitsKey, owfInKey, rkeysKey, Nst);
		long[] stateConjKey = new long[8 * Nstbytes * Bf128.LIMBS];
		long[] stDashKey = new long[8 * Nstbytes * Bf128.LIMBS];
		long[] yKey = new long[4 * Bf128.LIMBS];
		long[] k0Key = new long[Nstbytes * Bf128.LIMBS];
		long[] k1Key = new long[Nstbytes * Bf128.LIMBS];
		long[][] stBKey = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[][] stBTmpKey = Arrays.New<long>(2, Nstbytes * Bf128.LIMBS);
		long[] sTildeKey = new long[Nstbits * Bf128.LIMBS];
		long[] sDashDashKey = new long[Nstbits * Bf128.LIMBS];
		long[] sStateKey = new long[Nstbits * Bf128.LIMBS];
		long[] sKey = new long[Bf128.LIMBS];
		long[] sSqKey = new long[Bf128.LIMBS];
		long[] tmp = new long[Bf128.LIMBS];
		long[] d2 = new long[Bf128.LIMBS];
		Bf128.Mul(d2, 0, delta, 0, delta, 0);
		// Scratch for invNormConstraintsVerifier128, hoisted out of the r×i inner loop.
		long[] invNormT = new long[Bf128.LIMBS];
		long[] tmpStateKey = new long[Nstbits * Bf128.LIMBS];
		for (int r = 0; r < R / 2; r++) {
			FaestProofPrimitives.F256F2ConjugatesLambda_128(stateConjKey, stateBitsKey, Nst);
			int normKeysOff = ((3 * Nstbits * r) / 2) * Bf128.LIMBS;
			for (int i = 0; i < Nstbytes; i++) {
				FaestProofPrimitives.InvNormToConjugatesVerifier128(yKey, SliceLongs(wKey, normKeysOff + 4 * i * Bf128.LIMBS, 4 * Bf128.LIMBS));
				int zOff = (3 * r * Nstbytes + i) * Bf128.LIMBS;
				FaestProofPrimitives.InvNormConstraintsVerifier128(zKey, zOff, SliceLongs(stateConjKey, 8 * i * Bf128.LIMBS, 8 * Bf128.LIMBS), yKey, d2, invNormT);
				for (int j = 0; j < 8; j++) {
					int conjIndex = (i * 8 + ((j + 4) % 8)) * Bf128.LIMBS;
					int yIndex = (j % 4) * Bf128.LIMBS;
					int dst = (i * 8 + j) * Bf128.LIMBS;
					Bf128.Mul(stDashKey, dst, stateConjKey, conjIndex, yKey, yIndex);
				}
			}
			FaestProofPrimitives.StateToBytesVerifier128(k0Key, SliceLongs(rkeysKey, (2 * r + 1) * Nstbits * Bf128.LIMBS, Nstbits * Bf128.LIMBS), Nst);
			for (int b = 0; b < Nstbytes; b++) {
				int off = b * Bf128.LIMBS;
				Bf128.Mul(k1Key, off, k0Key, off, k0Key, off);
			}
			for (int b = 0; b < 2; b++) {
				Arrays.Fill(stBKey[b], 0, Nstbytes * Bf128.LIMBS, 0L);
				Arrays.Fill(stBTmpKey[b], 0, Nstbytes * Bf128.LIMBS, 0L);
			}
			for (int b = 0; b < 2; b++) {
				FaestProofPrimitives.SboxAffineVerifier128(stBKey[b], stDashKey, delta, b == 1, Nst);
				FaestProofPrimitives.ShiftRowsVerifier128(stBTmpKey[b], stBKey[b], Nst);
				JavaSystem.Arraycopy(stBTmpKey[b], 0, stBKey[b], 0, Nstbytes * Bf128.LIMBS);
				FaestProofPrimitives.MixColumnsVerifier128(stBTmpKey[b], stBKey[b], b == 1, Nst);
				JavaSystem.Arraycopy(stBTmpKey[b], 0, stBKey[b], 0, Nstbytes * Bf128.LIMBS);
				if (b == 0) {
					FaestProofPrimitives.AddRoundKeyBytesVerifier128(stBKey[b], stBKey[b], k0Key, delta, true, Nst);
				}
				else {
					FaestProofPrimitives.AddRoundKeyBytesVerifier128(stBKey[b], stBKey[b], k1Key, delta, false, Nst);
				}
			}
			if (r == R / 2 - 1) {
				FaestProofPrimitives.AddRoundKeyVerifier128(sTildeKey, owfOutKey, SliceLongs(rkeysKey, R * Nstbits * Bf128.LIMBS, Nstbits * Bf128.LIMBS), Nst);
			}
			else {
				int srcOff = (Nstbits / 2 + (3 * Nstbits / 2) * r) * Bf128.LIMBS;
				JavaSystem.Arraycopy(wKey, srcOff, sTildeKey, 0, Nstbits * Bf128.LIMBS);
			}
			FaestProofPrimitives.InverseShiftRowsVerifier128(sDashDashKey, sTildeKey, Nst);
			FaestProofPrimitives.InverseAffineVerifier128(sStateKey, sDashDashKey, delta, Nst);
			for (int byteI = 0; byteI < Nstbytes; byteI++) {
				Bf128.ByteCombine(sKey, 0, sStateKey, 8 * byteI * Bf128.LIMBS);
				Bf128.ByteCombineSq(sSqKey, 0, sStateKey, 8 * byteI * Bf128.LIMBS);
				int dst0 = ((3 * r + 1) * Nstbytes + 2 * byteI) * Bf128.LIMBS;
				int dst1 = ((3 * r + 1) * Nstbytes + 2 * byteI + 1) * Bf128.LIMBS;
				int stOff = byteI * Bf128.LIMBS;
				// z_key[2byte_i] = s_sq_key * st_b_key[0] + delta^2 * s_key
				Bf128.Mul(zKey, dst0, sSqKey, 0, stBKey[0], stOff);
				Bf128.Mul(tmp, 0, d2, 0, sKey, 0);
				Bf128.AddInPlace(zKey, dst0, tmp, 0);
				// z_key[2byte_i+1] = s_key * st_b_key[1] + delta * st_b_key[0]
				Bf128.Mul(zKey, dst1, sKey, 0, stBKey[1], stOff);
				Bf128.Mul(tmp, 0, delta, 0, stBKey[0], stOff);
				Bf128.AddInPlace(zKey, dst1, tmp, 0);
			}
			if (r != R / 2 - 1) {
				FaestProofPrimitives.BitwiseMixColumnVerifier128(tmpStateKey, sTildeKey, Nst);
				FaestProofPrimitives.AddRoundKeyVerifier128(stateBitsKey, tmpStateKey, SliceLongs(rkeysKey, (2 * r + 2) * Nstbits * Bf128.LIMBS, Nstbits * Bf128.LIMBS), Nst);
			}
		}
	}

	// ====== constraints orchestrator (128) ======
	// faest_aes.c:4278 (prover) / faest_aes.c:4692 (verifier).
	//
	// Wires expkey_constraints + enc_constraints into the full FAEST AES constraint
	// polynomial. For FAEST-EM (Even-Mansour), the OWF key is public and round keys
	// are derived by running expand_key on owf_in; expkey_constraints is skipped.
	internal static void ConstraintsProver128(long[] zDeg0, long[] zDeg1, long[] zDeg2, byte[] w, long[] wTag, byte[] owfIn, byte[] owfOut, FaestParameters @params) {
		int lambda = @params.Lambda;
		int R = @params.GetR();
		int Ske = @params.GetSke();
		int Lke = @params.GetLke();
		int Lenc = @params.GetLenc();
		int Senc = @params.GetSenc();
		int Nk = lambda / 32;
		int Nst = @params.GetNst();
		int numEncConstraints = 3 * Senc / 2;
		int blocksize = 32 * Nst;
		int beta = (lambda + blocksize - 1) / blocksize;
		bool isEM = @params.IsEm;
		// z_deg0[0] = 0; z_deg1[0] = w_tag[0] * w_tag[1]; z_deg2[0] = w_tag[0]*w[1] + w_tag[1]*w[0]
		Arrays.Fill(zDeg0, 0, Bf128.LIMBS, 0L);
		Bf128.Mul(zDeg1, 0, wTag, 0, wTag, Bf128.LIMBS);
		long[] t1 = new long[Bf128.LIMBS];
		long[] t2 = new long[Bf128.LIMBS];
		Bf128.MulBit(t1, 0, wTag, 0, (sbyte)w[1]);
		Bf128.MulBit(t2, 0, wTag, Bf128.LIMBS, (sbyte)w[0]);
		Bf128.Add(zDeg2, 0, t1, 0, t2, 0);
		byte[] @in = new byte[blocksize];
		long[] inTag = new long[blocksize * Bf128.LIMBS];
		byte[] @out = new byte[beta * blocksize];
		long[] outTag = new long[beta * blocksize * Bf128.LIMBS];
		byte[] rkeys = new byte[(R + 1) * blocksize];
		long[] rkeysTag = new long[(R + 1) * blocksize * Bf128.LIMBS];
		if (isEM) {
			// Derive round keys from owf_in (public).
			byte[] rkBytes = new byte[(R + 1) * 4 * Nk];
			FaestAes.ExpandKey(rkBytes, owfIn, 0, Nk, Nk, R);
			int idx = 0;
			for (int rr = 0; rr < R + 1; rr++) {
				for (int n = 0; n < Nst; n++) {
					for (int i = 0; i < 4; i++) {
						int rk = rkBytes[rr * 4 * Nk + n * 4 + i] & 0xff;
						for (int j = 0; j < 8; j++) {
							rkeys[8 * idx + j] = (byte)((rk >>> j) & 1);
							// rkeys_tag[8*idx + j] = 0
						}
						idx++;
					}
				}
			}
			for (int i = 0; i < blocksize; i++) {
				@in[i] = w[i];
				JavaSystem.Arraycopy(wTag, i * Bf128.LIMBS, inTag, i * Bf128.LIMBS, Bf128.LIMBS);
			}
			for (int i = 0; i < blocksize; i++) {
				@out[i] = (byte)(((sbyte)w[i] ^ (((sbyte)owfOut[i / 8] >>> (i % 8)) & 1)) & 1);
				JavaSystem.Arraycopy(wTag, i * Bf128.LIMBS, outTag, i * Bf128.LIMBS, Bf128.LIMBS);
			}
		}
		else {
			// AES: in and out are public.
			for (int i = 0; i < blocksize; i++) {
				@in[i] = (byte)((((sbyte)owfIn[i / 8] >>> (i % 8)) & 1) & 1);
			}
			FaestProofPrimitives.ConstantToVoleProver128(inTag, blocksize);
			for (int i = 0; i < beta * blocksize; i++) {
				@out[i] = (byte)((((sbyte)owfOut[i / 8] >>> (i % 8)) & 1) & 1);
			}
			FaestProofPrimitives.ConstantToVoleProver128(outTag, blocksize);
			long[] zTildeDeg0Tag = new long[2 * Ske * Bf128.LIMBS];
			long[] zTildeDeg1Val = new long[2 * Ske * Bf128.LIMBS];
			FaestKeyExpansion.ExpkeyConstraintsProver128(zTildeDeg0Tag, zTildeDeg1Val, rkeys, rkeysTag, w, wTag, @params);
			// Raise degree: z_deg0[1+i]=0, z_deg1[1+i]=z_tilde_deg0_tag, z_deg2[1+i]=z_tilde_deg1_val
			for (int i = 0; i < 2 * Ske; i++) {
				int off = (1 + i) * Bf128.LIMBS;
				Arrays.Fill(zDeg0, off, off + Bf128.LIMBS, 0L);
				JavaSystem.Arraycopy(zTildeDeg0Tag, i * Bf128.LIMBS, zDeg1, off, Bf128.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg1Val, i * Bf128.LIMBS, zDeg2, off, Bf128.LIMBS);
			}
		}
		byte[] wTilde = new byte[Lenc];
		long[] wTildeTag = new long[Lenc * Bf128.LIMBS];
		long[] zTildeDeg0 = new long[numEncConstraints * Bf128.LIMBS];
		long[] zTildeDeg1 = new long[numEncConstraints * Bf128.LIMBS];
		long[] zTildeDeg2 = new long[numEncConstraints * Bf128.LIMBS];
		int outOff = 0;
		for (int b = 0; b < beta; b++) {
			for (int i = 0; i < Lenc; i++) {
				wTilde[i] = w[Lke + b * Lenc + i];
				JavaSystem.Arraycopy(wTag, (Lke + b * Lenc + i) * Bf128.LIMBS, wTildeTag, i * Bf128.LIMBS, Bf128.LIMBS);
			}
			Arrays.Fill(zTildeDeg0, 0L);
			Arrays.Fill(zTildeDeg1, 0L);
			Arrays.Fill(zTildeDeg2, 0L);
			if (b == 1) {
				@in[0] = (byte)(((sbyte)@in[0] ^ 1) & 1);
				// in_tag[0] += 1: add one to the low byte of in_tag's first element
				long[] one = new long[Bf128.LIMBS];
				Bf128.One(one, 0);
				Bf128.AddInPlace(inTag, 0, one, 0);
				outOff = blocksize;
			}
			EncConstraintsProver128(zTildeDeg0, zTildeDeg1, zTildeDeg2, @in, inTag, SliceBits(@out, outOff, blocksize), SliceLongs(outTag, outOff * Bf128.LIMBS, blocksize * Bf128.LIMBS), wTilde, wTildeTag, rkeys, rkeysTag, @params);
			for (int i = 0; i < numEncConstraints; i++) {
				int dst = (1 + 2 * Ske + b * numEncConstraints + i) * Bf128.LIMBS;
				int src = i * Bf128.LIMBS;
				JavaSystem.Arraycopy(zTildeDeg0, src, zDeg0, dst, Bf128.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg1, src, zDeg1, dst, Bf128.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg2, src, zDeg2, dst, Bf128.LIMBS);
			}
		}
	}

	internal static void ConstraintsVerifier128(long[] zKey, long[] wKey, byte[] owfIn, byte[] owfOut, long[] delta, FaestParameters @params) {
		int lambda = @params.Lambda;
		int R = @params.GetR();
		int Lke = @params.GetLke();
		int Lenc = @params.GetLenc();
		int Senc = @params.GetSenc();
		int Ske = @params.GetSke();
		int Nk = lambda / 32;
		int Nst = @params.GetNst();
		int numEncConstraints = 3 * Senc / 2;
		int numKsConstraints = 2 * Ske;
		int blocksize = 32 * Nst;
		int beta = (lambda + blocksize - 1) / blocksize;
		bool isEM = @params.IsEm;
		// z_key[0] = delta * w_key[0] * w_key[1]
		long[] t = new long[Bf128.LIMBS];
		Bf128.Mul(t, 0, wKey, 0, wKey, Bf128.LIMBS);
		Bf128.Mul(zKey, 0, delta, 0, t, 0);
		long[] rkeysKey = new long[(R + 1) * blocksize * Bf128.LIMBS];
		long[] inKey = new long[blocksize * Bf128.LIMBS];
		long[] outKey = new long[beta * blocksize * Bf128.LIMBS];
		if (isEM) {
			byte[] rkBytes = new byte[(R + 1) * 4 * Nk];
			FaestAes.ExpandKey(rkBytes, owfIn, 0, Nk, Nk, R);
			int idx = 0;
			for (int rr = 0; rr < R + 1; rr++) {
				for (int n = 0; n < Nst; n++) {
					for (int i = 0; i < 4; i++) {
						int rk = rkBytes[rr * 4 * Nk + n * 4 + i] & 0xff;
						for (int j = 0; j < 8; j++) {
							Bf128.MulBit(rkeysKey, (8 * idx + j) * Bf128.LIMBS, delta, 0, (rk >>> j) & 1);
						}
						idx++;
					}
				}
			}
			for (int i = 0; i < blocksize; i++) {
				JavaSystem.Arraycopy(wKey, i * Bf128.LIMBS, inKey, i * Bf128.LIMBS, Bf128.LIMBS);
				int bit = ((sbyte)owfOut[i / 8] >>> (i % 8)) & 1;
				long[] bd = new long[Bf128.LIMBS];
				Bf128.MulBit(bd, 0, delta, 0, bit);
				Bf128.Add(outKey, i * Bf128.LIMBS, wKey, i * Bf128.LIMBS, bd, 0);
			}
		}
		else {
			FaestProofPrimitives.ConstantToVoleVerifier128(inKey, owfIn, delta, blocksize);
			FaestProofPrimitives.ConstantToVoleVerifier128(outKey, owfOut, delta, beta * blocksize);
			long[] zTildeKey = new long[2 * Ske * Bf128.LIMBS];
			FaestKeyExpansion.ExpkeyConstraintsVerifier128(zTildeKey, rkeysKey, wKey, delta, @params);
			for (int i = 0; i < numKsConstraints; i++) {
				Bf128.Mul(zKey, (1 + i) * Bf128.LIMBS, delta, 0, zTildeKey, i * Bf128.LIMBS);
			}
		}
		long[] wTildeKey = new long[Lenc * Bf128.LIMBS];
		long[] zTildeEncKey = new long[numEncConstraints * Bf128.LIMBS];
		int outOff = 0;
		for (int b = 0; b < beta; b++) {
			for (int i = 0; i < Lenc; i++) {
				JavaSystem.Arraycopy(wKey, (Lke + b * Lenc + i) * Bf128.LIMBS, wTildeKey, i * Bf128.LIMBS, Bf128.LIMBS);
			}
			Arrays.Fill(zTildeEncKey, 0L);
			if (b == 1) {
				Bf128.AddInPlace(inKey, 0, delta, 0);
				outOff = blocksize;
			}
			EncConstraintsVerifier128(zTildeEncKey, inKey, SliceLongs(outKey, outOff * Bf128.LIMBS, blocksize * Bf128.LIMBS), wTildeKey, rkeysKey, delta, @params);
			for (int i = 0; i < numEncConstraints; i++) {
				int dst = (1 + numKsConstraints + b * numEncConstraints + i) * Bf128.LIMBS;
				int src = i * Bf128.LIMBS;
				JavaSystem.Arraycopy(zTildeEncKey, src, zKey, dst, Bf128.LIMBS);
			}
		}
	}

	// ====== helpers ======
	/// <summary>
	/// Returns a copy of <c>src[off..off+n]</c> so we can pass slices into routines
	/// that require offset-0 access. Slightly wasteful but keeps the code readable.
	/// </summary>
	private static byte[] SliceBits(byte[] src, int off, int n) {
		byte[] r = new byte[n];
		JavaSystem.Arraycopy(src, off, r, 0, n);
		return r;
	}

	private static long[] SliceLongs(long[] src, int off, int n) {
		long[] r = new long[n];
		JavaSystem.Arraycopy(src, off, r, 0, n);
		return r;
	}

	// ====== enc_constraints prover (192) ======
	// faest_aes.c:3167.
	//
	// For each of R/2 "double rounds" emit:
	//  - per-byte inv_norm_constraint (3 deg-2 constraints per byte at offset 3*r*Nstbytes)
	//  - per-byte SBox/MixColumns/round-key constraint pair (2 deg-2 constraints per byte at offset (3*r+1)*Nstbytes)
	// Total z_deg* output size: 3 * Senc / 2 entries where Senc = R * Nstbits.
	internal static void EncConstraintsProver192(long[] zDeg0, long[] zDeg1, long[] zDeg2, byte[] owfIn, long[] owfInTag, byte[] owfOut, long[] owfOutTag, byte[] w, long[] wTag, byte[] k, long[] kTag, FaestParameters @params) {
		int Nst = @params.GetNst();
		int Nstbits = 32 * Nst;
		int R = @params.GetR();
		int Nstbytes = Nstbits / 8;
		byte[] stateBits = new byte[Nstbits];
		long[] stateBitsTag = new long[Nstbits * Bf192.LIMBS];
		FaestProofPrimitives.AddRoundKeyProver192(stateBits, stateBitsTag, owfIn, owfInTag, k, kTag, Nst);
		long[] stateConj = new long[8 * Nstbytes * Bf192.LIMBS];
		long[] stateConjTag = new long[8 * Nstbytes * Bf192.LIMBS];
		long[] stDashDeg2 = new long[8 * Nstbytes * Bf192.LIMBS];
		long[] stDashDeg1 = new long[8 * Nstbytes * Bf192.LIMBS];
		long[] stDashDeg0 = new long[8 * Nstbytes * Bf192.LIMBS];
		long[] y = new long[4 * Bf192.LIMBS];
		long[] yTag = new long[4 * Bf192.LIMBS];
		long[] k0Deg0 = new long[Nstbytes * Bf192.LIMBS];
		long[] k0Deg1 = new long[Nstbytes * Bf192.LIMBS];
		long[] k1Deg0 = new long[Nstbytes * Bf192.LIMBS];
		long[] k1Deg1 = new long[Nstbytes * Bf192.LIMBS];
		long[] k1Deg2 = new long[Nstbytes * Bf192.LIMBS];
		long[][] stBDeg0 = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[][] stBDeg1 = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[][] stBDeg2 = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[][] stBDeg0Tmp = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[][] stBDeg1Tmp = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[][] stBDeg2Tmp = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[] dummyKey = new long[Nstbytes * Bf192.LIMBS];
		byte[] sTilde = new byte[Nstbits];
		long[] sTildeTag = new long[Nstbits * Bf192.LIMBS];
		byte[] sDashDash = new byte[Nstbits];
		long[] sDashDashTag = new long[Nstbits * Bf192.LIMBS];
		byte[] s = new byte[Nstbits];
		long[] sTag = new long[Nstbits * Bf192.LIMBS];
		long[] sDeg0 = new long[Bf192.LIMBS];
		long[] sDeg1 = new long[Bf192.LIMBS];
		long[] sSqDeg0 = new long[Bf192.LIMBS];
		long[] sSqDeg1 = new long[Bf192.LIMBS];
		long[] tmp = new long[Bf192.LIMBS];
		long[] tmp2 = new long[Bf192.LIMBS];
		long[] invNormT1 = new long[Bf192.LIMBS];
		long[] invNormT2 = new long[Bf192.LIMBS];
		byte[] tmpState = new byte[Nstbits];
		long[] tmpStateTag = new long[Nstbits * Bf192.LIMBS];
		for (int r = 0; r < R / 2; r++) {
			FaestProofPrimitives.F256F2Conjugates1_192(stateConj, stateBits, Nst);
			FaestProofPrimitives.F256F2ConjugatesLambda_192(stateConjTag, stateBitsTag, Nst);
			int normsOff = (3 * Nstbits * r) / 2;
			int normTagsOff = ((3 * Nstbits * r) / 2) * Bf192.LIMBS;
			for (int i = 0; i < Nstbytes; i++) {
				FaestProofPrimitives.InvNormToConjugatesProver192(y, yTag, SliceBits(w, normsOff + 4 * i, 4), SliceLongs(wTag, normTagsOff + 4 * i * Bf192.LIMBS, 4 * Bf192.LIMBS));
				int zOff = (3 * r * Nstbytes + i) * Bf192.LIMBS;
				FaestProofPrimitives.InvNormConstraintsProver192(zDeg0, zOff, zDeg1, zOff, zDeg2, zOff, SliceLongs(stateConj, 8 * i * Bf192.LIMBS, 8 * Bf192.LIMBS), SliceLongs(stateConjTag, 8 * i * Bf192.LIMBS, 8 * Bf192.LIMBS), y, yTag, invNormT1, invNormT2);
				for (int j = 0; j < 8; j++) {
					int conjIndex = (i * 8 + ((j + 4) % 8)) * Bf192.LIMBS;
					int yIndex = (j % 4) * Bf192.LIMBS;
					int dst = (i * 8 + j) * Bf192.LIMBS;
					// st_dash_deg2 = state_conj * y
					Bf192.Mul(stDashDeg2, dst, stateConj, conjIndex, y, yIndex);
					// st_dash_deg1 = state_conj * y_tag + state_conj_tag * y
					Bf192.Mul(tmp, 0, stateConj, conjIndex, yTag, yIndex);
					Bf192.Mul(tmp2, 0, stateConjTag, conjIndex, y, yIndex);
					Bf192.Add(stDashDeg1, dst, tmp, 0, tmp2, 0);
					// st_dash_deg0 = state_conj_tag * y_tag
					Bf192.Mul(stDashDeg0, dst, stateConjTag, conjIndex, yTag, yIndex);
				}
			}
			// k_0 = state_to_bytes(k[(2r+1)*Nstbits..])
			// Note: upstream signature is (k_0_deg1, k_0_deg0, k, k_tag) — deg1 is the
			// byte_combine_bits output (value), deg0 is the byte_combine output (tag).
			FaestProofPrimitives.StateToBytesProver192(k0Deg1, k0Deg0, SliceBits(k, (2 * r + 1) * Nstbits, Nstbits), SliceLongs(kTag, (2 * r + 1) * Nstbits * Bf192.LIMBS, Nstbits * Bf192.LIMBS), Nst);
			// k_1 = k_0^2 — squaring of the byte-level deg-0/1 elements
			for (int b = 0; b < Nstbytes; b++) {
				int off = b * Bf192.LIMBS;
				Bf192.Mul(k1Deg0, off, k0Deg0, off, k0Deg0, off);
				Arrays.Fill(k1Deg1, off, off + Bf192.LIMBS, 0L);
				Bf192.Mul(k1Deg2, off, k0Deg1, off, k0Deg1, off);
			}
			// Zero the st_b accumulators.
			for (int b = 0; b < 2; b++) {
				Arrays.Fill(stBDeg0[b], 0, Nstbytes * Bf192.LIMBS, 0L);
				Arrays.Fill(stBDeg1[b], 0, Nstbytes * Bf192.LIMBS, 0L);
				Arrays.Fill(stBDeg2[b], 0, Nstbytes * Bf192.LIMBS, 0L);
			}
			Arrays.Fill(dummyKey, 0L);
			for (int b = 0; b < 2; b++) {
				FaestProofPrimitives.SboxAffineProver192(stBDeg0[b], stBDeg1[b], stBDeg2[b], stDashDeg0, stDashDeg1, stDashDeg2, b == 1, Nst);
				FaestProofPrimitives.ShiftRowsProver192(stBDeg0Tmp[b], stBDeg1Tmp[b], stBDeg2Tmp[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], Nst);
				JavaSystem.Arraycopy(stBDeg0Tmp[b], 0, stBDeg0[b], 0, Nstbytes * Bf192.LIMBS);
				JavaSystem.Arraycopy(stBDeg1Tmp[b], 0, stBDeg1[b], 0, Nstbytes * Bf192.LIMBS);
				JavaSystem.Arraycopy(stBDeg2Tmp[b], 0, stBDeg2[b], 0, Nstbytes * Bf192.LIMBS);
				FaestProofPrimitives.MixColumnsProver192(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0Tmp[b], stBDeg1Tmp[b], stBDeg2Tmp[b], b == 1, Nst);
				if (b == 0) {
					FaestProofPrimitives.AddRoundKeyBytesProver192(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], dummyKey, k0Deg0, k0Deg1, Nst);
				}
				else {
					FaestProofPrimitives.AddRoundKeyBytesProver192(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], k1Deg0, k1Deg1, k1Deg2, Nst);
				}
			}
			// s_tilde
			if (r == R / 2 - 1) {
				FaestProofPrimitives.AddRoundKeyProver192(sTilde, sTildeTag, owfOut, owfOutTag, SliceBits(k, R * Nstbits, Nstbits), SliceLongs(kTag, R * Nstbits * Bf192.LIMBS, Nstbits * Bf192.LIMBS), Nst);
			}
			else {
				int srcOff = Nstbits / 2 + (3 * Nstbits / 2) * r;
				JavaSystem.Arraycopy(w, srcOff, sTilde, 0, Nstbits);
				JavaSystem.Arraycopy(wTag, srcOff * Bf192.LIMBS, sTildeTag, 0, Nstbits * Bf192.LIMBS);
			}
			FaestProofPrimitives.InverseShiftRowsProver192(sDashDash, sDashDashTag, sTilde, sTildeTag, Nst);
			FaestProofPrimitives.InverseAffineProver192(s, sTag, sDashDash, sDashDashTag, Nst);
			for (int byteI = 0; byteI < Nstbytes; byteI++) {
				Bf192.ByteCombineBits(sDeg1, 0, s, 8 * byteI);
				Bf192.ByteCombine(sDeg0, 0, sTag, 8 * byteI * Bf192.LIMBS);
				Bf192.ByteCombineBitsSq(sSqDeg1, 0, s, 8 * byteI);
				Bf192.ByteCombineSq(sSqDeg0, 0, sTag, 8 * byteI * Bf192.LIMBS);
				int dst0 = ((3 * r + 1) * Nstbytes + 2 * byteI) * Bf192.LIMBS;
				int dst1 = ((3 * r + 1) * Nstbytes + 2 * byteI + 1) * Bf192.LIMBS;
				int stOff = byteI * Bf192.LIMBS;
				// z_deg0[2byte_i]   = s_sq_deg0 * st_b_deg0[0]
				Bf192.Mul(zDeg0, dst0, sSqDeg0, 0, stBDeg0[0], stOff);
				// z_deg1[2byte_i]   = s_sq_deg0 * st_b_deg1[0] + s_sq_deg1 * st_b_deg0[0]
				Bf192.Mul(tmp, 0, sSqDeg0, 0, stBDeg1[0], stOff);
				Bf192.Mul(tmp2, 0, sSqDeg1, 0, stBDeg0[0], stOff);
				Bf192.Add(zDeg1, dst0, tmp, 0, tmp2, 0);
				// z_deg2[2byte_i]   = s_sq_deg0 * st_b_deg2[0] + s_sq_deg1 * st_b_deg1[0] + s_deg0
				Bf192.Mul(tmp, 0, sSqDeg0, 0, stBDeg2[0], stOff);
				Bf192.Mul(tmp2, 0, sSqDeg1, 0, stBDeg1[0], stOff);
				Bf192.Add(zDeg2, dst0, tmp, 0, tmp2, 0);
				Bf192.AddInPlace(zDeg2, dst0, sDeg0, 0);
				// z_deg0[2byte_i+1] = s_deg0 * st_b_deg0[1]
				Bf192.Mul(zDeg0, dst1, sDeg0, 0, stBDeg0[1], stOff);
				// z_deg1[2byte_i+1] = s_deg0 * st_b_deg1[1] + s_deg1 * st_b_deg0[1] + st_b_deg0[0]
				Bf192.Mul(tmp, 0, sDeg0, 0, stBDeg1[1], stOff);
				Bf192.Mul(tmp2, 0, sDeg1, 0, stBDeg0[1], stOff);
				Bf192.Add(zDeg1, dst1, tmp, 0, tmp2, 0);
				Bf192.AddInPlace(zDeg1, dst1, stBDeg0[0], stOff);
				// z_deg2[2byte_i+1] = s_deg0 * st_b_deg2[1] + s_deg1 * st_b_deg1[1] + st_b_deg1[0]
				Bf192.Mul(tmp, 0, sDeg0, 0, stBDeg2[1], stOff);
				Bf192.Mul(tmp2, 0, sDeg1, 0, stBDeg1[1], stOff);
				Bf192.Add(zDeg2, dst1, tmp, 0, tmp2, 0);
				Bf192.AddInPlace(zDeg2, dst1, stBDeg1[0], stOff);
			}
			if (r != R / 2 - 1) {
				FaestProofPrimitives.BitwiseMixColumnProver192(tmpState, tmpStateTag, sTilde, sTildeTag, Nst);
				FaestProofPrimitives.AddRoundKeyProver192(stateBits, stateBitsTag, tmpState, tmpStateTag, SliceBits(k, (2 * r + 2) * Nstbits, Nstbits), SliceLongs(kTag, (2 * r + 2) * Nstbits * Bf192.LIMBS, Nstbits * Bf192.LIMBS), Nst);
			}
		}
	}

	// ====== enc_constraints verifier (192) ======
	// faest_aes.c:3864.
	internal static void EncConstraintsVerifier192(long[] zKey, long[] owfInKey, long[] owfOutKey, long[] wKey, long[] rkeysKey, long[] delta, FaestParameters @params) {
		int Nst = @params.GetNst();
		int Nstbits = 32 * Nst;
		int R = @params.GetR();
		int Nstbytes = Nstbits / 8;
		long[] stateBitsKey = new long[Nstbits * Bf192.LIMBS];
		FaestProofPrimitives.AddRoundKeyVerifier192(stateBitsKey, owfInKey, rkeysKey, Nst);
		long[] stateConjKey = new long[8 * Nstbytes * Bf192.LIMBS];
		long[] stDashKey = new long[8 * Nstbytes * Bf192.LIMBS];
		long[] yKey = new long[4 * Bf192.LIMBS];
		long[] k0Key = new long[Nstbytes * Bf192.LIMBS];
		long[] k1Key = new long[Nstbytes * Bf192.LIMBS];
		long[][] stBKey = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[][] stBTmpKey = Arrays.New<long>(2, Nstbytes * Bf192.LIMBS);
		long[] sTildeKey = new long[Nstbits * Bf192.LIMBS];
		long[] sDashDashKey = new long[Nstbits * Bf192.LIMBS];
		long[] sStateKey = new long[Nstbits * Bf192.LIMBS];
		long[] sKey = new long[Bf192.LIMBS];
		long[] sSqKey = new long[Bf192.LIMBS];
		long[] tmp = new long[Bf192.LIMBS];
		long[] d2 = new long[Bf192.LIMBS];
		Bf192.Mul(d2, 0, delta, 0, delta, 0);
		long[] invNormT = new long[Bf192.LIMBS];
		long[] tmpStateKey = new long[Nstbits * Bf192.LIMBS];
		for (int r = 0; r < R / 2; r++) {
			FaestProofPrimitives.F256F2ConjugatesLambda_192(stateConjKey, stateBitsKey, Nst);
			int normKeysOff = ((3 * Nstbits * r) / 2) * Bf192.LIMBS;
			for (int i = 0; i < Nstbytes; i++) {
				FaestProofPrimitives.InvNormToConjugatesVerifier192(yKey, SliceLongs(wKey, normKeysOff + 4 * i * Bf192.LIMBS, 4 * Bf192.LIMBS));
				int zOff = (3 * r * Nstbytes + i) * Bf192.LIMBS;
				FaestProofPrimitives.InvNormConstraintsVerifier192(zKey, zOff, SliceLongs(stateConjKey, 8 * i * Bf192.LIMBS, 8 * Bf192.LIMBS), yKey, d2, invNormT);
				for (int j = 0; j < 8; j++) {
					int conjIndex = (i * 8 + ((j + 4) % 8)) * Bf192.LIMBS;
					int yIndex = (j % 4) * Bf192.LIMBS;
					int dst = (i * 8 + j) * Bf192.LIMBS;
					Bf192.Mul(stDashKey, dst, stateConjKey, conjIndex, yKey, yIndex);
				}
			}
			FaestProofPrimitives.StateToBytesVerifier192(k0Key, SliceLongs(rkeysKey, (2 * r + 1) * Nstbits * Bf192.LIMBS, Nstbits * Bf192.LIMBS), Nst);
			for (int b = 0; b < Nstbytes; b++) {
				int off = b * Bf192.LIMBS;
				Bf192.Mul(k1Key, off, k0Key, off, k0Key, off);
			}
			for (int b = 0; b < 2; b++) {
				Arrays.Fill(stBKey[b], 0, Nstbytes * Bf192.LIMBS, 0L);
				Arrays.Fill(stBTmpKey[b], 0, Nstbytes * Bf192.LIMBS, 0L);
			}
			for (int b = 0; b < 2; b++) {
				FaestProofPrimitives.SboxAffineVerifier192(stBKey[b], stDashKey, delta, b == 1, Nst);
				FaestProofPrimitives.ShiftRowsVerifier192(stBTmpKey[b], stBKey[b], Nst);
				JavaSystem.Arraycopy(stBTmpKey[b], 0, stBKey[b], 0, Nstbytes * Bf192.LIMBS);
				FaestProofPrimitives.MixColumnsVerifier192(stBTmpKey[b], stBKey[b], b == 1, Nst);
				JavaSystem.Arraycopy(stBTmpKey[b], 0, stBKey[b], 0, Nstbytes * Bf192.LIMBS);
				if (b == 0) {
					FaestProofPrimitives.AddRoundKeyBytesVerifier192(stBKey[b], stBKey[b], k0Key, delta, true, Nst);
				}
				else {
					FaestProofPrimitives.AddRoundKeyBytesVerifier192(stBKey[b], stBKey[b], k1Key, delta, false, Nst);
				}
			}
			if (r == R / 2 - 1) {
				FaestProofPrimitives.AddRoundKeyVerifier192(sTildeKey, owfOutKey, SliceLongs(rkeysKey, R * Nstbits * Bf192.LIMBS, Nstbits * Bf192.LIMBS), Nst);
			}
			else {
				int srcOff = (Nstbits / 2 + (3 * Nstbits / 2) * r) * Bf192.LIMBS;
				JavaSystem.Arraycopy(wKey, srcOff, sTildeKey, 0, Nstbits * Bf192.LIMBS);
			}
			FaestProofPrimitives.InverseShiftRowsVerifier192(sDashDashKey, sTildeKey, Nst);
			FaestProofPrimitives.InverseAffineVerifier192(sStateKey, sDashDashKey, delta, Nst);
			for (int byteI = 0; byteI < Nstbytes; byteI++) {
				Bf192.ByteCombine(sKey, 0, sStateKey, 8 * byteI * Bf192.LIMBS);
				Bf192.ByteCombineSq(sSqKey, 0, sStateKey, 8 * byteI * Bf192.LIMBS);
				int dst0 = ((3 * r + 1) * Nstbytes + 2 * byteI) * Bf192.LIMBS;
				int dst1 = ((3 * r + 1) * Nstbytes + 2 * byteI + 1) * Bf192.LIMBS;
				int stOff = byteI * Bf192.LIMBS;
				// z_key[2byte_i] = s_sq_key * st_b_key[0] + delta^2 * s_key
				Bf192.Mul(zKey, dst0, sSqKey, 0, stBKey[0], stOff);
				Bf192.Mul(tmp, 0, d2, 0, sKey, 0);
				Bf192.AddInPlace(zKey, dst0, tmp, 0);
				// z_key[2byte_i+1] = s_key * st_b_key[1] + delta * st_b_key[0]
				Bf192.Mul(zKey, dst1, sKey, 0, stBKey[1], stOff);
				Bf192.Mul(tmp, 0, delta, 0, stBKey[0], stOff);
				Bf192.AddInPlace(zKey, dst1, tmp, 0);
			}
			if (r != R / 2 - 1) {
				FaestProofPrimitives.BitwiseMixColumnVerifier192(tmpStateKey, sTildeKey, Nst);
				FaestProofPrimitives.AddRoundKeyVerifier192(stateBitsKey, tmpStateKey, SliceLongs(rkeysKey, (2 * r + 2) * Nstbits * Bf192.LIMBS, Nstbits * Bf192.LIMBS), Nst);
			}
		}
	}

	// ====== constraints orchestrator (192) ======
	// faest_aes.c:4278 (prover) / faest_aes.c:4692 (verifier).
	//
	// Wires expkey_constraints + enc_constraints into the full FAEST AES constraint
	// polynomial. For FAEST-EM (Even-Mansour), the OWF key is public and round keys
	// are derived by running expand_key on owf_in; expkey_constraints is skipped.
	internal static void ConstraintsProver192(long[] zDeg0, long[] zDeg1, long[] zDeg2, byte[] w, long[] wTag, byte[] owfIn, byte[] owfOut, FaestParameters @params) {
		int lambda = @params.Lambda;
		int R = @params.GetR();
		int Ske = @params.GetSke();
		int Lke = @params.GetLke();
		int Lenc = @params.GetLenc();
		int Senc = @params.GetSenc();
		int Nk = lambda / 32;
		int Nst = @params.GetNst();
		int numEncConstraints = 3 * Senc / 2;
		int blocksize = 32 * Nst;
		int beta = (lambda + blocksize - 1) / blocksize;
		bool isEM = @params.IsEm;
		// z_deg0[0] = 0; z_deg1[0] = w_tag[0] * w_tag[1]; z_deg2[0] = w_tag[0]*w[1] + w_tag[1]*w[0]
		Arrays.Fill(zDeg0, 0, Bf192.LIMBS, 0L);
		Bf192.Mul(zDeg1, 0, wTag, 0, wTag, Bf192.LIMBS);
		long[] t1 = new long[Bf192.LIMBS];
		long[] t2 = new long[Bf192.LIMBS];
		Bf192.MulBit(t1, 0, wTag, 0, (sbyte)w[1]);
		Bf192.MulBit(t2, 0, wTag, Bf192.LIMBS, (sbyte)w[0]);
		Bf192.Add(zDeg2, 0, t1, 0, t2, 0);
		byte[] @in = new byte[blocksize];
		long[] inTag = new long[blocksize * Bf192.LIMBS];
		byte[] @out = new byte[beta * blocksize];
		long[] outTag = new long[beta * blocksize * Bf192.LIMBS];
		byte[] rkeys = new byte[(R + 1) * blocksize];
		long[] rkeysTag = new long[(R + 1) * blocksize * Bf192.LIMBS];
		if (isEM) {
			// Derive round keys from owf_in (public).
			byte[] rkBytes = new byte[(R + 1) * 4 * Nk];
			FaestAes.ExpandKey(rkBytes, owfIn, 0, Nk, Nk, R);
			int idx = 0;
			for (int rr = 0; rr < R + 1; rr++) {
				for (int n = 0; n < Nst; n++) {
					for (int i = 0; i < 4; i++) {
						int rk = rkBytes[rr * 4 * Nk + n * 4 + i] & 0xff;
						for (int j = 0; j < 8; j++) {
							rkeys[8 * idx + j] = (byte)((rk >>> j) & 1);
							// rkeys_tag[8*idx + j] = 0
						}
						idx++;
					}
				}
			}
			for (int i = 0; i < blocksize; i++) {
				@in[i] = w[i];
				JavaSystem.Arraycopy(wTag, i * Bf192.LIMBS, inTag, i * Bf192.LIMBS, Bf192.LIMBS);
			}
			for (int i = 0; i < blocksize; i++) {
				@out[i] = (byte)(((sbyte)w[i] ^ (((sbyte)owfOut[i / 8] >>> (i % 8)) & 1)) & 1);
				JavaSystem.Arraycopy(wTag, i * Bf192.LIMBS, outTag, i * Bf192.LIMBS, Bf192.LIMBS);
			}
		}
		else {
			// AES: in and out are public.
			for (int i = 0; i < blocksize; i++) {
				@in[i] = (byte)((((sbyte)owfIn[i / 8] >>> (i % 8)) & 1) & 1);
			}
			FaestProofPrimitives.ConstantToVoleProver192(inTag, blocksize);
			for (int i = 0; i < beta * blocksize; i++) {
				@out[i] = (byte)((((sbyte)owfOut[i / 8] >>> (i % 8)) & 1) & 1);
			}
			FaestProofPrimitives.ConstantToVoleProver192(outTag, blocksize);
			long[] zTildeDeg0Tag = new long[2 * Ske * Bf192.LIMBS];
			long[] zTildeDeg1Val = new long[2 * Ske * Bf192.LIMBS];
			FaestKeyExpansion.ExpkeyConstraintsProver192(zTildeDeg0Tag, zTildeDeg1Val, rkeys, rkeysTag, w, wTag, @params);
			// Raise degree: z_deg0[1+i]=0, z_deg1[1+i]=z_tilde_deg0_tag, z_deg2[1+i]=z_tilde_deg1_val
			for (int i = 0; i < 2 * Ske; i++) {
				int off = (1 + i) * Bf192.LIMBS;
				Arrays.Fill(zDeg0, off, off + Bf192.LIMBS, 0L);
				JavaSystem.Arraycopy(zTildeDeg0Tag, i * Bf192.LIMBS, zDeg1, off, Bf192.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg1Val, i * Bf192.LIMBS, zDeg2, off, Bf192.LIMBS);
			}
		}
		byte[] wTilde = new byte[Lenc];
		long[] wTildeTag = new long[Lenc * Bf192.LIMBS];
		long[] zTildeDeg0 = new long[numEncConstraints * Bf192.LIMBS];
		long[] zTildeDeg1 = new long[numEncConstraints * Bf192.LIMBS];
		long[] zTildeDeg2 = new long[numEncConstraints * Bf192.LIMBS];
		int outOff = 0;
		for (int b = 0; b < beta; b++) {
			for (int i = 0; i < Lenc; i++) {
				wTilde[i] = w[Lke + b * Lenc + i];
				JavaSystem.Arraycopy(wTag, (Lke + b * Lenc + i) * Bf192.LIMBS, wTildeTag, i * Bf192.LIMBS, Bf192.LIMBS);
			}
			Arrays.Fill(zTildeDeg0, 0L);
			Arrays.Fill(zTildeDeg1, 0L);
			Arrays.Fill(zTildeDeg2, 0L);
			if (b == 1) {
				@in[0] = (byte)(((sbyte)@in[0] ^ 1) & 1);
				// 192 prover differs from 128: only in[] is toggled, inTag stays.
				outOff = blocksize;
			}
			EncConstraintsProver192(zTildeDeg0, zTildeDeg1, zTildeDeg2, @in, inTag, SliceBits(@out, outOff, blocksize), SliceLongs(outTag, outOff * Bf192.LIMBS, blocksize * Bf192.LIMBS), wTilde, wTildeTag, rkeys, rkeysTag, @params);
			for (int i = 0; i < numEncConstraints; i++) {
				int dst = (1 + 2 * Ske + b * numEncConstraints + i) * Bf192.LIMBS;
				int src = i * Bf192.LIMBS;
				JavaSystem.Arraycopy(zTildeDeg0, src, zDeg0, dst, Bf192.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg1, src, zDeg1, dst, Bf192.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg2, src, zDeg2, dst, Bf192.LIMBS);
			}
		}
	}

	internal static void ConstraintsVerifier192(long[] zKey, long[] wKey, byte[] owfIn, byte[] owfOut, long[] delta, FaestParameters @params) {
		int lambda = @params.Lambda;
		int R = @params.GetR();
		int Lke = @params.GetLke();
		int Lenc = @params.GetLenc();
		int Senc = @params.GetSenc();
		int Ske = @params.GetSke();
		int Nk = lambda / 32;
		int Nst = @params.GetNst();
		int numEncConstraints = 3 * Senc / 2;
		int numKsConstraints = 2 * Ske;
		int blocksize = 32 * Nst;
		int beta = (lambda + blocksize - 1) / blocksize;
		bool isEM = @params.IsEm;
		// z_key[0] = delta * w_key[0] * w_key[1]
		long[] t = new long[Bf192.LIMBS];
		Bf192.Mul(t, 0, wKey, 0, wKey, Bf192.LIMBS);
		Bf192.Mul(zKey, 0, delta, 0, t, 0);
		long[] rkeysKey = new long[(R + 1) * blocksize * Bf192.LIMBS];
		long[] inKey = new long[blocksize * Bf192.LIMBS];
		long[] outKey = new long[beta * blocksize * Bf192.LIMBS];
		if (isEM) {
			byte[] rkBytes = new byte[(R + 1) * 4 * Nk];
			FaestAes.ExpandKey(rkBytes, owfIn, 0, Nk, Nk, R);
			int idx = 0;
			for (int rr = 0; rr < R + 1; rr++) {
				for (int n = 0; n < Nst; n++) {
					for (int i = 0; i < 4; i++) {
						int rk = rkBytes[rr * 4 * Nk + n * 4 + i] & 0xff;
						for (int j = 0; j < 8; j++) {
							Bf192.MulBit(rkeysKey, (8 * idx + j) * Bf192.LIMBS, delta, 0, (rk >>> j) & 1);
						}
						idx++;
					}
				}
			}
			for (int i = 0; i < blocksize; i++) {
				JavaSystem.Arraycopy(wKey, i * Bf192.LIMBS, inKey, i * Bf192.LIMBS, Bf192.LIMBS);
				int bit = ((sbyte)owfOut[i / 8] >>> (i % 8)) & 1;
				long[] bd = new long[Bf192.LIMBS];
				Bf192.MulBit(bd, 0, delta, 0, bit);
				Bf192.Add(outKey, i * Bf192.LIMBS, wKey, i * Bf192.LIMBS, bd, 0);
			}
		}
		else {
			FaestProofPrimitives.ConstantToVoleVerifier192(inKey, owfIn, delta, blocksize);
			FaestProofPrimitives.ConstantToVoleVerifier192(outKey, owfOut, delta, beta * blocksize);
			long[] zTildeKey = new long[2 * Ske * Bf192.LIMBS];
			FaestKeyExpansion.ExpkeyConstraintsVerifier192(zTildeKey, rkeysKey, wKey, delta, @params);
			for (int i = 0; i < numKsConstraints; i++) {
				Bf192.Mul(zKey, (1 + i) * Bf192.LIMBS, delta, 0, zTildeKey, i * Bf192.LIMBS);
			}
		}
		long[] wTildeKey = new long[Lenc * Bf192.LIMBS];
		long[] zTildeEncKey = new long[numEncConstraints * Bf192.LIMBS];
		int outOff = 0;
		for (int b = 0; b < beta; b++) {
			for (int i = 0; i < Lenc; i++) {
				JavaSystem.Arraycopy(wKey, (Lke + b * Lenc + i) * Bf192.LIMBS, wTildeKey, i * Bf192.LIMBS, Bf192.LIMBS);
			}
			Arrays.Fill(zTildeEncKey, 0L);
			if (b == 1) {
				Bf192.AddInPlace(inKey, 0, delta, 0);
				outOff = blocksize;
			}
			EncConstraintsVerifier192(zTildeEncKey, inKey, SliceLongs(outKey, outOff * Bf192.LIMBS, blocksize * Bf192.LIMBS), wTildeKey, rkeysKey, delta, @params);
			for (int i = 0; i < numEncConstraints; i++) {
				int dst = (1 + numKsConstraints + b * numEncConstraints + i) * Bf192.LIMBS;
				int src = i * Bf192.LIMBS;
				JavaSystem.Arraycopy(zTildeEncKey, src, zKey, dst, Bf192.LIMBS);
			}
		}
	}

	// ====== enc_constraints prover (256) ======
	// faest_aes.c:3167.
	//
	// For each of R/2 "double rounds" emit:
	//  - per-byte inv_norm_constraint (3 deg-2 constraints per byte at offset 3*r*Nstbytes)
	//  - per-byte SBox/MixColumns/round-key constraint pair (2 deg-2 constraints per byte at offset (3*r+1)*Nstbytes)
	// Total z_deg* output size: 3 * Senc / 2 entries where Senc = R * Nstbits.
	internal static void EncConstraintsProver256(long[] zDeg0, long[] zDeg1, long[] zDeg2, byte[] owfIn, long[] owfInTag, byte[] owfOut, long[] owfOutTag, byte[] w, long[] wTag, byte[] k, long[] kTag, FaestParameters @params) {
		int Nst = @params.GetNst();
		int Nstbits = 32 * Nst;
		int R = @params.GetR();
		int Nstbytes = Nstbits / 8;
		byte[] stateBits = new byte[Nstbits];
		long[] stateBitsTag = new long[Nstbits * Bf256.LIMBS];
		FaestProofPrimitives.AddRoundKeyProver256(stateBits, stateBitsTag, owfIn, owfInTag, k, kTag, Nst);
		long[] stateConj = new long[8 * Nstbytes * Bf256.LIMBS];
		long[] stateConjTag = new long[8 * Nstbytes * Bf256.LIMBS];
		long[] stDashDeg2 = new long[8 * Nstbytes * Bf256.LIMBS];
		long[] stDashDeg1 = new long[8 * Nstbytes * Bf256.LIMBS];
		long[] stDashDeg0 = new long[8 * Nstbytes * Bf256.LIMBS];
		long[] y = new long[4 * Bf256.LIMBS];
		long[] yTag = new long[4 * Bf256.LIMBS];
		long[] k0Deg0 = new long[Nstbytes * Bf256.LIMBS];
		long[] k0Deg1 = new long[Nstbytes * Bf256.LIMBS];
		long[] k1Deg0 = new long[Nstbytes * Bf256.LIMBS];
		long[] k1Deg1 = new long[Nstbytes * Bf256.LIMBS];
		long[] k1Deg2 = new long[Nstbytes * Bf256.LIMBS];
		long[][] stBDeg0 = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[][] stBDeg1 = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[][] stBDeg2 = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[][] stBDeg0Tmp = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[][] stBDeg1Tmp = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[][] stBDeg2Tmp = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[] dummyKey = new long[Nstbytes * Bf256.LIMBS];
		byte[] sTilde = new byte[Nstbits];
		long[] sTildeTag = new long[Nstbits * Bf256.LIMBS];
		byte[] sDashDash = new byte[Nstbits];
		long[] sDashDashTag = new long[Nstbits * Bf256.LIMBS];
		byte[] s = new byte[Nstbits];
		long[] sTag = new long[Nstbits * Bf256.LIMBS];
		long[] sDeg0 = new long[Bf256.LIMBS];
		long[] sDeg1 = new long[Bf256.LIMBS];
		long[] sSqDeg0 = new long[Bf256.LIMBS];
		long[] sSqDeg1 = new long[Bf256.LIMBS];
		long[] tmp = new long[Bf256.LIMBS];
		long[] tmp2 = new long[Bf256.LIMBS];
		long[] invNormT1 = new long[Bf256.LIMBS];
		long[] invNormT2 = new long[Bf256.LIMBS];
		byte[] tmpState = new byte[Nstbits];
		long[] tmpStateTag = new long[Nstbits * Bf256.LIMBS];
		for (int r = 0; r < R / 2; r++) {
			FaestProofPrimitives.F256F2Conjugates1_256(stateConj, stateBits, Nst);
			FaestProofPrimitives.F256F2ConjugatesLambda_256(stateConjTag, stateBitsTag, Nst);
			int normsOff = (3 * Nstbits * r) / 2;
			int normTagsOff = ((3 * Nstbits * r) / 2) * Bf256.LIMBS;
			for (int i = 0; i < Nstbytes; i++) {
				FaestProofPrimitives.InvNormToConjugatesProver256(y, yTag, SliceBits(w, normsOff + 4 * i, 4), SliceLongs(wTag, normTagsOff + 4 * i * Bf256.LIMBS, 4 * Bf256.LIMBS));
				int zOff = (3 * r * Nstbytes + i) * Bf256.LIMBS;
				FaestProofPrimitives.InvNormConstraintsProver256(zDeg0, zOff, zDeg1, zOff, zDeg2, zOff, SliceLongs(stateConj, 8 * i * Bf256.LIMBS, 8 * Bf256.LIMBS), SliceLongs(stateConjTag, 8 * i * Bf256.LIMBS, 8 * Bf256.LIMBS), y, yTag, invNormT1, invNormT2);
				for (int j = 0; j < 8; j++) {
					int conjIndex = (i * 8 + ((j + 4) % 8)) * Bf256.LIMBS;
					int yIndex = (j % 4) * Bf256.LIMBS;
					int dst = (i * 8 + j) * Bf256.LIMBS;
					// st_dash_deg2 = state_conj * y
					Bf256.Mul(stDashDeg2, dst, stateConj, conjIndex, y, yIndex);
					// st_dash_deg1 = state_conj * y_tag + state_conj_tag * y
					Bf256.Mul(tmp, 0, stateConj, conjIndex, yTag, yIndex);
					Bf256.Mul(tmp2, 0, stateConjTag, conjIndex, y, yIndex);
					Bf256.Add(stDashDeg1, dst, tmp, 0, tmp2, 0);
					// st_dash_deg0 = state_conj_tag * y_tag
					Bf256.Mul(stDashDeg0, dst, stateConjTag, conjIndex, yTag, yIndex);
				}
			}
			// k_0 = state_to_bytes(k[(2r+1)*Nstbits..])
			// Note: upstream signature is (k_0_deg1, k_0_deg0, k, k_tag) — deg1 is the
			// byte_combine_bits output (value), deg0 is the byte_combine output (tag).
			FaestProofPrimitives.StateToBytesProver256(k0Deg1, k0Deg0, SliceBits(k, (2 * r + 1) * Nstbits, Nstbits), SliceLongs(kTag, (2 * r + 1) * Nstbits * Bf256.LIMBS, Nstbits * Bf256.LIMBS), Nst);
			// k_1 = k_0^2 — squaring of the byte-level deg-0/1 elements
			for (int b = 0; b < Nstbytes; b++) {
				int off = b * Bf256.LIMBS;
				Bf256.Mul(k1Deg0, off, k0Deg0, off, k0Deg0, off);
				Arrays.Fill(k1Deg1, off, off + Bf256.LIMBS, 0L);
				Bf256.Mul(k1Deg2, off, k0Deg1, off, k0Deg1, off);
			}
			// Zero the st_b accumulators.
			for (int b = 0; b < 2; b++) {
				Arrays.Fill(stBDeg0[b], 0, Nstbytes * Bf256.LIMBS, 0L);
				Arrays.Fill(stBDeg1[b], 0, Nstbytes * Bf256.LIMBS, 0L);
				Arrays.Fill(stBDeg2[b], 0, Nstbytes * Bf256.LIMBS, 0L);
			}
			Arrays.Fill(dummyKey, 0L);
			for (int b = 0; b < 2; b++) {
				FaestProofPrimitives.SboxAffineProver256(stBDeg0[b], stBDeg1[b], stBDeg2[b], stDashDeg0, stDashDeg1, stDashDeg2, b == 1, Nst);
				FaestProofPrimitives.ShiftRowsProver256(stBDeg0Tmp[b], stBDeg1Tmp[b], stBDeg2Tmp[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], Nst);
				JavaSystem.Arraycopy(stBDeg0Tmp[b], 0, stBDeg0[b], 0, Nstbytes * Bf256.LIMBS);
				JavaSystem.Arraycopy(stBDeg1Tmp[b], 0, stBDeg1[b], 0, Nstbytes * Bf256.LIMBS);
				JavaSystem.Arraycopy(stBDeg2Tmp[b], 0, stBDeg2[b], 0, Nstbytes * Bf256.LIMBS);
				FaestProofPrimitives.MixColumnsProver256(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0Tmp[b], stBDeg1Tmp[b], stBDeg2Tmp[b], b == 1, Nst);
				if (b == 0) {
					FaestProofPrimitives.AddRoundKeyBytesProver256(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], dummyKey, k0Deg0, k0Deg1, Nst);
				}
				else {
					FaestProofPrimitives.AddRoundKeyBytesProver256(stBDeg0[b], stBDeg1[b], stBDeg2[b], stBDeg0[b], stBDeg1[b], stBDeg2[b], k1Deg0, k1Deg1, k1Deg2, Nst);
				}
			}
			// s_tilde
			if (r == R / 2 - 1) {
				FaestProofPrimitives.AddRoundKeyProver256(sTilde, sTildeTag, owfOut, owfOutTag, SliceBits(k, R * Nstbits, Nstbits), SliceLongs(kTag, R * Nstbits * Bf256.LIMBS, Nstbits * Bf256.LIMBS), Nst);
			}
			else {
				int srcOff = Nstbits / 2 + (3 * Nstbits / 2) * r;
				JavaSystem.Arraycopy(w, srcOff, sTilde, 0, Nstbits);
				JavaSystem.Arraycopy(wTag, srcOff * Bf256.LIMBS, sTildeTag, 0, Nstbits * Bf256.LIMBS);
			}
			FaestProofPrimitives.InverseShiftRowsProver256(sDashDash, sDashDashTag, sTilde, sTildeTag, Nst);
			FaestProofPrimitives.InverseAffineProver256(s, sTag, sDashDash, sDashDashTag, Nst);
			for (int byteI = 0; byteI < Nstbytes; byteI++) {
				Bf256.ByteCombineBits(sDeg1, 0, s, 8 * byteI);
				Bf256.ByteCombine(sDeg0, 0, sTag, 8 * byteI * Bf256.LIMBS);
				Bf256.ByteCombineBitsSq(sSqDeg1, 0, s, 8 * byteI);
				Bf256.ByteCombineSq(sSqDeg0, 0, sTag, 8 * byteI * Bf256.LIMBS);
				int dst0 = ((3 * r + 1) * Nstbytes + 2 * byteI) * Bf256.LIMBS;
				int dst1 = ((3 * r + 1) * Nstbytes + 2 * byteI + 1) * Bf256.LIMBS;
				int stOff = byteI * Bf256.LIMBS;
				// z_deg0[2byte_i]   = s_sq_deg0 * st_b_deg0[0]
				Bf256.Mul(zDeg0, dst0, sSqDeg0, 0, stBDeg0[0], stOff);
				// z_deg1[2byte_i]   = s_sq_deg0 * st_b_deg1[0] + s_sq_deg1 * st_b_deg0[0]
				Bf256.Mul(tmp, 0, sSqDeg0, 0, stBDeg1[0], stOff);
				Bf256.Mul(tmp2, 0, sSqDeg1, 0, stBDeg0[0], stOff);
				Bf256.Add(zDeg1, dst0, tmp, 0, tmp2, 0);
				// z_deg2[2byte_i]   = s_sq_deg0 * st_b_deg2[0] + s_sq_deg1 * st_b_deg1[0] + s_deg0
				Bf256.Mul(tmp, 0, sSqDeg0, 0, stBDeg2[0], stOff);
				Bf256.Mul(tmp2, 0, sSqDeg1, 0, stBDeg1[0], stOff);
				Bf256.Add(zDeg2, dst0, tmp, 0, tmp2, 0);
				Bf256.AddInPlace(zDeg2, dst0, sDeg0, 0);
				// z_deg0[2byte_i+1] = s_deg0 * st_b_deg0[1]
				Bf256.Mul(zDeg0, dst1, sDeg0, 0, stBDeg0[1], stOff);
				// z_deg1[2byte_i+1] = s_deg0 * st_b_deg1[1] + s_deg1 * st_b_deg0[1] + st_b_deg0[0]
				Bf256.Mul(tmp, 0, sDeg0, 0, stBDeg1[1], stOff);
				Bf256.Mul(tmp2, 0, sDeg1, 0, stBDeg0[1], stOff);
				Bf256.Add(zDeg1, dst1, tmp, 0, tmp2, 0);
				Bf256.AddInPlace(zDeg1, dst1, stBDeg0[0], stOff);
				// z_deg2[2byte_i+1] = s_deg0 * st_b_deg2[1] + s_deg1 * st_b_deg1[1] + st_b_deg1[0]
				Bf256.Mul(tmp, 0, sDeg0, 0, stBDeg2[1], stOff);
				Bf256.Mul(tmp2, 0, sDeg1, 0, stBDeg1[1], stOff);
				Bf256.Add(zDeg2, dst1, tmp, 0, tmp2, 0);
				Bf256.AddInPlace(zDeg2, dst1, stBDeg1[0], stOff);
			}
			if (r != R / 2 - 1) {
				FaestProofPrimitives.BitwiseMixColumnProver256(tmpState, tmpStateTag, sTilde, sTildeTag, Nst);
				FaestProofPrimitives.AddRoundKeyProver256(stateBits, stateBitsTag, tmpState, tmpStateTag, SliceBits(k, (2 * r + 2) * Nstbits, Nstbits), SliceLongs(kTag, (2 * r + 2) * Nstbits * Bf256.LIMBS, Nstbits * Bf256.LIMBS), Nst);
			}
		}
	}

	// ====== enc_constraints verifier (256) ======
	// faest_aes.c:3864.
	internal static void EncConstraintsVerifier256(long[] zKey, long[] owfInKey, long[] owfOutKey, long[] wKey, long[] rkeysKey, long[] delta, FaestParameters @params) {
		int Nst = @params.GetNst();
		int Nstbits = 32 * Nst;
		int R = @params.GetR();
		int Nstbytes = Nstbits / 8;
		long[] stateBitsKey = new long[Nstbits * Bf256.LIMBS];
		FaestProofPrimitives.AddRoundKeyVerifier256(stateBitsKey, owfInKey, rkeysKey, Nst);
		long[] stateConjKey = new long[8 * Nstbytes * Bf256.LIMBS];
		long[] stDashKey = new long[8 * Nstbytes * Bf256.LIMBS];
		long[] yKey = new long[4 * Bf256.LIMBS];
		long[] k0Key = new long[Nstbytes * Bf256.LIMBS];
		long[] k1Key = new long[Nstbytes * Bf256.LIMBS];
		long[][] stBKey = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[][] stBTmpKey = Arrays.New<long>(2, Nstbytes * Bf256.LIMBS);
		long[] sTildeKey = new long[Nstbits * Bf256.LIMBS];
		long[] sDashDashKey = new long[Nstbits * Bf256.LIMBS];
		long[] sStateKey = new long[Nstbits * Bf256.LIMBS];
		long[] sKey = new long[Bf256.LIMBS];
		long[] sSqKey = new long[Bf256.LIMBS];
		long[] tmp = new long[Bf256.LIMBS];
		long[] d2 = new long[Bf256.LIMBS];
		Bf256.Mul(d2, 0, delta, 0, delta, 0);
		long[] invNormT = new long[Bf256.LIMBS];
		long[] tmpStateKey = new long[Nstbits * Bf256.LIMBS];
		for (int r = 0; r < R / 2; r++) {
			FaestProofPrimitives.F256F2ConjugatesLambda_256(stateConjKey, stateBitsKey, Nst);
			int normKeysOff = ((3 * Nstbits * r) / 2) * Bf256.LIMBS;
			for (int i = 0; i < Nstbytes; i++) {
				FaestProofPrimitives.InvNormToConjugatesVerifier256(yKey, SliceLongs(wKey, normKeysOff + 4 * i * Bf256.LIMBS, 4 * Bf256.LIMBS));
				int zOff = (3 * r * Nstbytes + i) * Bf256.LIMBS;
				FaestProofPrimitives.InvNormConstraintsVerifier256(zKey, zOff, SliceLongs(stateConjKey, 8 * i * Bf256.LIMBS, 8 * Bf256.LIMBS), yKey, d2, invNormT);
				for (int j = 0; j < 8; j++) {
					int conjIndex = (i * 8 + ((j + 4) % 8)) * Bf256.LIMBS;
					int yIndex = (j % 4) * Bf256.LIMBS;
					int dst = (i * 8 + j) * Bf256.LIMBS;
					Bf256.Mul(stDashKey, dst, stateConjKey, conjIndex, yKey, yIndex);
				}
			}
			FaestProofPrimitives.StateToBytesVerifier256(k0Key, SliceLongs(rkeysKey, (2 * r + 1) * Nstbits * Bf256.LIMBS, Nstbits * Bf256.LIMBS), Nst);
			for (int b = 0; b < Nstbytes; b++) {
				int off = b * Bf256.LIMBS;
				Bf256.Mul(k1Key, off, k0Key, off, k0Key, off);
			}
			for (int b = 0; b < 2; b++) {
				Arrays.Fill(stBKey[b], 0, Nstbytes * Bf256.LIMBS, 0L);
				Arrays.Fill(stBTmpKey[b], 0, Nstbytes * Bf256.LIMBS, 0L);
			}
			for (int b = 0; b < 2; b++) {
				FaestProofPrimitives.SboxAffineVerifier256(stBKey[b], stDashKey, delta, b == 1, Nst);
				FaestProofPrimitives.ShiftRowsVerifier256(stBTmpKey[b], stBKey[b], Nst);
				JavaSystem.Arraycopy(stBTmpKey[b], 0, stBKey[b], 0, Nstbytes * Bf256.LIMBS);
				FaestProofPrimitives.MixColumnsVerifier256(stBTmpKey[b], stBKey[b], b == 1, Nst);
				JavaSystem.Arraycopy(stBTmpKey[b], 0, stBKey[b], 0, Nstbytes * Bf256.LIMBS);
				if (b == 0) {
					FaestProofPrimitives.AddRoundKeyBytesVerifier256(stBKey[b], stBKey[b], k0Key, delta, true, Nst);
				}
				else {
					FaestProofPrimitives.AddRoundKeyBytesVerifier256(stBKey[b], stBKey[b], k1Key, delta, false, Nst);
				}
			}
			if (r == R / 2 - 1) {
				FaestProofPrimitives.AddRoundKeyVerifier256(sTildeKey, owfOutKey, SliceLongs(rkeysKey, R * Nstbits * Bf256.LIMBS, Nstbits * Bf256.LIMBS), Nst);
			}
			else {
				int srcOff = (Nstbits / 2 + (3 * Nstbits / 2) * r) * Bf256.LIMBS;
				JavaSystem.Arraycopy(wKey, srcOff, sTildeKey, 0, Nstbits * Bf256.LIMBS);
			}
			FaestProofPrimitives.InverseShiftRowsVerifier256(sDashDashKey, sTildeKey, Nst);
			FaestProofPrimitives.InverseAffineVerifier256(sStateKey, sDashDashKey, delta, Nst);
			for (int byteI = 0; byteI < Nstbytes; byteI++) {
				Bf256.ByteCombine(sKey, 0, sStateKey, 8 * byteI * Bf256.LIMBS);
				Bf256.ByteCombineSq(sSqKey, 0, sStateKey, 8 * byteI * Bf256.LIMBS);
				int dst0 = ((3 * r + 1) * Nstbytes + 2 * byteI) * Bf256.LIMBS;
				int dst1 = ((3 * r + 1) * Nstbytes + 2 * byteI + 1) * Bf256.LIMBS;
				int stOff = byteI * Bf256.LIMBS;
				// z_key[2byte_i] = s_sq_key * st_b_key[0] + delta^2 * s_key
				Bf256.Mul(zKey, dst0, sSqKey, 0, stBKey[0], stOff);
				Bf256.Mul(tmp, 0, d2, 0, sKey, 0);
				Bf256.AddInPlace(zKey, dst0, tmp, 0);
				// z_key[2byte_i+1] = s_key * st_b_key[1] + delta * st_b_key[0]
				Bf256.Mul(zKey, dst1, sKey, 0, stBKey[1], stOff);
				Bf256.Mul(tmp, 0, delta, 0, stBKey[0], stOff);
				Bf256.AddInPlace(zKey, dst1, tmp, 0);
			}
			if (r != R / 2 - 1) {
				FaestProofPrimitives.BitwiseMixColumnVerifier256(tmpStateKey, sTildeKey, Nst);
				FaestProofPrimitives.AddRoundKeyVerifier256(stateBitsKey, tmpStateKey, SliceLongs(rkeysKey, (2 * r + 2) * Nstbits * Bf256.LIMBS, Nstbits * Bf256.LIMBS), Nst);
			}
		}
	}

	// ====== constraints orchestrator (256) ======
	// faest_aes.c:4278 (prover) / faest_aes.c:4692 (verifier).
	//
	// Wires expkey_constraints + enc_constraints into the full FAEST AES constraint
	// polynomial. For FAEST-EM (Even-Mansour), the OWF key is public and round keys
	// are derived by running expand_key on owf_in; expkey_constraints is skipped.
	internal static void ConstraintsProver256(long[] zDeg0, long[] zDeg1, long[] zDeg2, byte[] w, long[] wTag, byte[] owfIn, byte[] owfOut, FaestParameters @params) {
		int lambda = @params.Lambda;
		int R = @params.GetR();
		int Ske = @params.GetSke();
		int Lke = @params.GetLke();
		int Lenc = @params.GetLenc();
		int Senc = @params.GetSenc();
		int Nk = lambda / 32;
		int Nst = @params.GetNst();
		int numEncConstraints = 3 * Senc / 2;
		int blocksize = 32 * Nst;
		int beta = (lambda + blocksize - 1) / blocksize;
		bool isEM = @params.IsEm;
		// z_deg0[0] = 0; z_deg1[0] = w_tag[0] * w_tag[1]; z_deg2[0] = w_tag[0]*w[1] + w_tag[1]*w[0]
		Arrays.Fill(zDeg0, 0, Bf256.LIMBS, 0L);
		Bf256.Mul(zDeg1, 0, wTag, 0, wTag, Bf256.LIMBS);
		long[] t1 = new long[Bf256.LIMBS];
		long[] t2 = new long[Bf256.LIMBS];
		Bf256.MulBit(t1, 0, wTag, 0, (sbyte)w[1]);
		Bf256.MulBit(t2, 0, wTag, Bf256.LIMBS, (sbyte)w[0]);
		Bf256.Add(zDeg2, 0, t1, 0, t2, 0);
		byte[] @in = new byte[blocksize];
		long[] inTag = new long[blocksize * Bf256.LIMBS];
		byte[] @out = new byte[beta * blocksize];
		long[] outTag = new long[beta * blocksize * Bf256.LIMBS];
		byte[] rkeys = new byte[(R + 1) * blocksize];
		long[] rkeysTag = new long[(R + 1) * blocksize * Bf256.LIMBS];
		if (isEM) {
			// Derive round keys from owf_in (public).
			byte[] rkBytes = new byte[(R + 1) * 4 * Nk];
			FaestAes.ExpandKey(rkBytes, owfIn, 0, Nk, Nk, R);
			int idx = 0;
			for (int rr = 0; rr < R + 1; rr++) {
				for (int n = 0; n < Nst; n++) {
					for (int i = 0; i < 4; i++) {
						int rk = rkBytes[rr * 4 * Nk + n * 4 + i] & 0xff;
						for (int j = 0; j < 8; j++) {
							rkeys[8 * idx + j] = (byte)((rk >>> j) & 1);
							// rkeys_tag[8*idx + j] = 0
						}
						idx++;
					}
				}
			}
			for (int i = 0; i < blocksize; i++) {
				@in[i] = w[i];
				JavaSystem.Arraycopy(wTag, i * Bf256.LIMBS, inTag, i * Bf256.LIMBS, Bf256.LIMBS);
			}
			for (int i = 0; i < blocksize; i++) {
				@out[i] = (byte)(((sbyte)w[i] ^ (((sbyte)owfOut[i / 8] >>> (i % 8)) & 1)) & 1);
				JavaSystem.Arraycopy(wTag, i * Bf256.LIMBS, outTag, i * Bf256.LIMBS, Bf256.LIMBS);
			}
		}
		else {
			// AES: in and out are public.
			for (int i = 0; i < blocksize; i++) {
				@in[i] = (byte)((((sbyte)owfIn[i / 8] >>> (i % 8)) & 1) & 1);
			}
			FaestProofPrimitives.ConstantToVoleProver256(inTag, blocksize);
			for (int i = 0; i < beta * blocksize; i++) {
				@out[i] = (byte)((((sbyte)owfOut[i / 8] >>> (i % 8)) & 1) & 1);
			}
			FaestProofPrimitives.ConstantToVoleProver256(outTag, blocksize);
			long[] zTildeDeg0Tag = new long[2 * Ske * Bf256.LIMBS];
			long[] zTildeDeg1Val = new long[2 * Ske * Bf256.LIMBS];
			FaestKeyExpansion.ExpkeyConstraintsProver256(zTildeDeg0Tag, zTildeDeg1Val, rkeys, rkeysTag, w, wTag, @params);
			// Raise degree: z_deg0[1+i]=0, z_deg1[1+i]=z_tilde_deg0_tag, z_deg2[1+i]=z_tilde_deg1_val
			for (int i = 0; i < 2 * Ske; i++) {
				int off = (1 + i) * Bf256.LIMBS;
				Arrays.Fill(zDeg0, off, off + Bf256.LIMBS, 0L);
				JavaSystem.Arraycopy(zTildeDeg0Tag, i * Bf256.LIMBS, zDeg1, off, Bf256.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg1Val, i * Bf256.LIMBS, zDeg2, off, Bf256.LIMBS);
			}
		}
		byte[] wTilde = new byte[Lenc];
		long[] wTildeTag = new long[Lenc * Bf256.LIMBS];
		long[] zTildeDeg0 = new long[numEncConstraints * Bf256.LIMBS];
		long[] zTildeDeg1 = new long[numEncConstraints * Bf256.LIMBS];
		long[] zTildeDeg2 = new long[numEncConstraints * Bf256.LIMBS];
		int outOff = 0;
		for (int b = 0; b < beta; b++) {
			for (int i = 0; i < Lenc; i++) {
				wTilde[i] = w[Lke + b * Lenc + i];
				JavaSystem.Arraycopy(wTag, (Lke + b * Lenc + i) * Bf256.LIMBS, wTildeTag, i * Bf256.LIMBS, Bf256.LIMBS);
			}
			Arrays.Fill(zTildeDeg0, 0L);
			Arrays.Fill(zTildeDeg1, 0L);
			Arrays.Fill(zTildeDeg2, 0L);
			if (b == 1) {
				@in[0] = (byte)(((sbyte)@in[0] ^ 1) & 1);
				// 256 prover differs from 128: only in[] is toggled, inTag stays.
				outOff = blocksize;
			}
			EncConstraintsProver256(zTildeDeg0, zTildeDeg1, zTildeDeg2, @in, inTag, SliceBits(@out, outOff, blocksize), SliceLongs(outTag, outOff * Bf256.LIMBS, blocksize * Bf256.LIMBS), wTilde, wTildeTag, rkeys, rkeysTag, @params);
			for (int i = 0; i < numEncConstraints; i++) {
				int dst = (1 + 2 * Ske + b * numEncConstraints + i) * Bf256.LIMBS;
				int src = i * Bf256.LIMBS;
				JavaSystem.Arraycopy(zTildeDeg0, src, zDeg0, dst, Bf256.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg1, src, zDeg1, dst, Bf256.LIMBS);
				JavaSystem.Arraycopy(zTildeDeg2, src, zDeg2, dst, Bf256.LIMBS);
			}
		}
	}

	internal static void ConstraintsVerifier256(long[] zKey, long[] wKey, byte[] owfIn, byte[] owfOut, long[] delta, FaestParameters @params) {
		int lambda = @params.Lambda;
		int R = @params.GetR();
		int Lke = @params.GetLke();
		int Lenc = @params.GetLenc();
		int Senc = @params.GetSenc();
		int Ske = @params.GetSke();
		int Nk = lambda / 32;
		int Nst = @params.GetNst();
		int numEncConstraints = 3 * Senc / 2;
		int numKsConstraints = 2 * Ske;
		int blocksize = 32 * Nst;
		int beta = (lambda + blocksize - 1) / blocksize;
		bool isEM = @params.IsEm;
		// z_key[0] = delta * w_key[0] * w_key[1]
		long[] t = new long[Bf256.LIMBS];
		Bf256.Mul(t, 0, wKey, 0, wKey, Bf256.LIMBS);
		Bf256.Mul(zKey, 0, delta, 0, t, 0);
		long[] rkeysKey = new long[(R + 1) * blocksize * Bf256.LIMBS];
		long[] inKey = new long[blocksize * Bf256.LIMBS];
		long[] outKey = new long[beta * blocksize * Bf256.LIMBS];
		if (isEM) {
			byte[] rkBytes = new byte[(R + 1) * 4 * Nk];
			FaestAes.ExpandKey(rkBytes, owfIn, 0, Nk, Nk, R);
			int idx = 0;
			for (int rr = 0; rr < R + 1; rr++) {
				for (int n = 0; n < Nst; n++) {
					for (int i = 0; i < 4; i++) {
						int rk = rkBytes[rr * 4 * Nk + n * 4 + i] & 0xff;
						for (int j = 0; j < 8; j++) {
							Bf256.MulBit(rkeysKey, (8 * idx + j) * Bf256.LIMBS, delta, 0, (rk >>> j) & 1);
						}
						idx++;
					}
				}
			}
			for (int i = 0; i < blocksize; i++) {
				JavaSystem.Arraycopy(wKey, i * Bf256.LIMBS, inKey, i * Bf256.LIMBS, Bf256.LIMBS);
				int bit = ((sbyte)owfOut[i / 8] >>> (i % 8)) & 1;
				long[] bd = new long[Bf256.LIMBS];
				Bf256.MulBit(bd, 0, delta, 0, bit);
				Bf256.Add(outKey, i * Bf256.LIMBS, wKey, i * Bf256.LIMBS, bd, 0);
			}
		}
		else {
			FaestProofPrimitives.ConstantToVoleVerifier256(inKey, owfIn, delta, blocksize);
			FaestProofPrimitives.ConstantToVoleVerifier256(outKey, owfOut, delta, beta * blocksize);
			long[] zTildeKey = new long[2 * Ske * Bf256.LIMBS];
			FaestKeyExpansion.ExpkeyConstraintsVerifier256(zTildeKey, rkeysKey, wKey, delta, @params);
			for (int i = 0; i < numKsConstraints; i++) {
				Bf256.Mul(zKey, (1 + i) * Bf256.LIMBS, delta, 0, zTildeKey, i * Bf256.LIMBS);
			}
		}
		long[] wTildeKey = new long[Lenc * Bf256.LIMBS];
		long[] zTildeEncKey = new long[numEncConstraints * Bf256.LIMBS];
		int outOff = 0;
		for (int b = 0; b < beta; b++) {
			for (int i = 0; i < Lenc; i++) {
				JavaSystem.Arraycopy(wKey, (Lke + b * Lenc + i) * Bf256.LIMBS, wTildeKey, i * Bf256.LIMBS, Bf256.LIMBS);
			}
			Arrays.Fill(zTildeEncKey, 0L);
			if (b == 1) {
				Bf256.AddInPlace(inKey, 0, delta, 0);
				outOff = blocksize;
			}
			EncConstraintsVerifier256(zTildeEncKey, inKey, SliceLongs(outKey, outOff * Bf256.LIMBS, blocksize * Bf256.LIMBS), wTildeKey, rkeysKey, delta, @params);
			for (int i = 0; i < numEncConstraints; i++) {
				int dst = (1 + numKsConstraints + b * numEncConstraints + i) * Bf256.LIMBS;
				int src = i * Bf256.LIMBS;
				JavaSystem.Arraycopy(zTildeEncKey, src, zKey, dst, Bf256.LIMBS);
			}
		}
	}
}
