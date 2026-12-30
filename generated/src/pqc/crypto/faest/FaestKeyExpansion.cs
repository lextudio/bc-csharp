namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/*
 * Key-expansion primitives for the FAEST AES constraint system.
 * <p>
 * These implement the witness layout used by the FAEST prover/verifier for the
 * AES key schedule: {@code keyexpForward} regenerates the expanded round-key
 * bits/tags from the witness, {@code keyexpBackward} undoes one S-box layer
 * (peeling off the affine and round-constant) to recover the round-key bytes
 * that would have been input to {@code Inv} during key expansion, and
 * {@code expkeyConstraintsProver/Verifier} emit the key-schedule constraint
 * polynomial.
 * <p>
 * faest-ref source of truth: {@code faest_aes.c} (lines 2247-3166).
 */
internal sealed partial class FaestKeyExpansion {
	/* AES round constants. faest-ref: faest_aes.c:82. */
	internal static readonly byte[] RCON = new byte[] { unchecked((byte)(0x01)), unchecked((byte)(0x02)), unchecked((byte)(0x04)), unchecked((byte)(0x08)), unchecked((byte)(0x10)), unchecked((byte)(0x20)), unchecked((byte)(0x40)), unchecked((byte)(0x80)), unchecked((byte)(0x1b)), unchecked((byte)(0x36)), unchecked((byte)(0x6c)), unchecked((byte)(0xd8)), unchecked((byte)(0xab)), unchecked((byte)(0x4d)), unchecked((byte)(0x9a)), unchecked((byte)(0x2f)), unchecked((byte)(0x5e)), unchecked((byte)(0xbc)), unchecked((byte)(0x63)), unchecked((byte)(0xc6)), unchecked((byte)(0x97)), unchecked((byte)(0x35)), unchecked((byte)(0x6a)), unchecked((byte)(0xd4)), unchecked((byte)(0xb3)), unchecked((byte)(0x7d)), unchecked((byte)(0xfa)), unchecked((byte)(0xef)), unchecked((byte)(0xc5)), unchecked((byte)(0x91)) };

	private FaestKeyExpansion() {
	}

	// ====== keyexp_forward ======
	// faest_aes.c:2501 (prover) / faest_aes.c:2607 (verifier).
	//
	// Witness layout: bits 0..lambda-1 are the master key; bits lambda..lambda+Lke
	// are the prover's chosen "linking" bits for non-S-box-derived round-key words.
	// We reconstruct y[32*j ..] for j = 0..R+1:
	//   - For j < Nk: y[32*j] = w[32*j]                (master key)
	//   - For j ≥ Nk where word j is fresh (j%Nk==0 or (Nk>6 && j%Nk==4)):
	//       y[32*j] = w[i_wd]                          (next 32 linking bits)
	//   - Otherwise y[32*j] = y[32*(j-Nk)] XOR y[32*(j-1)] (standard XOR chain)
	internal static void KeyexpForwardProver128(byte[] y, long[] yTag, byte[] w, long[] wTag, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		int R = @params.GetR();
		for (int i = 0; i < lambda; i++) {
			y[i] = w[i];
			JavaSystem.Arraycopy(wTag, i * Bf128.LIMBS, yTag, i * Bf128.LIMBS, Bf128.LIMBS);
		}
		int iWd = lambda;
		for (int j = Nk; j < 4 * (R + 1); j++) {
			if ((j % Nk == 0) || ((Nk > 6) && (j % Nk == 4))) {
				JavaSystem.Arraycopy(w, iWd, y, 32 * j, 32);
				JavaSystem.Arraycopy(wTag, iWd * Bf128.LIMBS, yTag, 32 * j * Bf128.LIMBS, 32 * Bf128.LIMBS);
				iWd += 32;
			}
			else {
				for (int b = 0; b < 32; b++) {
					y[32 * j + b] = (byte)(((sbyte)y[32 * (j - Nk) + b] ^ (sbyte)y[32 * (j - 1) + b]) & 1);
					Bf128.Add(yTag, (32 * j + b) * Bf128.LIMBS, yTag, (32 * (j - Nk) + b) * Bf128.LIMBS, yTag, (32 * (j - 1) + b) * Bf128.LIMBS);
				}
			}
		}
	}

	internal static void KeyexpForwardProver192(byte[] y, long[] yTag, byte[] w, long[] wTag, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		int R = @params.GetR();
		for (int i = 0; i < lambda; i++) {
			y[i] = w[i];
			JavaSystem.Arraycopy(wTag, i * Bf192.LIMBS, yTag, i * Bf192.LIMBS, Bf192.LIMBS);
		}
		int iWd = lambda;
		for (int j = Nk; j < 4 * (R + 1); j++) {
			if ((j % Nk == 0) || ((Nk > 6) && (j % Nk == 4))) {
				JavaSystem.Arraycopy(w, iWd, y, 32 * j, 32);
				JavaSystem.Arraycopy(wTag, iWd * Bf192.LIMBS, yTag, 32 * j * Bf192.LIMBS, 32 * Bf192.LIMBS);
				iWd += 32;
			}
			else {
				for (int b = 0; b < 32; b++) {
					y[32 * j + b] = (byte)(((sbyte)y[32 * (j - Nk) + b] ^ (sbyte)y[32 * (j - 1) + b]) & 1);
					Bf192.Add(yTag, (32 * j + b) * Bf192.LIMBS, yTag, (32 * (j - Nk) + b) * Bf192.LIMBS, yTag, (32 * (j - 1) + b) * Bf192.LIMBS);
				}
			}
		}
	}

	internal static void KeyexpForwardProver256(byte[] y, long[] yTag, byte[] w, long[] wTag, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		int R = @params.GetR();
		for (int i = 0; i < lambda; i++) {
			y[i] = w[i];
			JavaSystem.Arraycopy(wTag, i * Bf256.LIMBS, yTag, i * Bf256.LIMBS, Bf256.LIMBS);
		}
		int iWd = lambda;
		for (int j = Nk; j < 4 * (R + 1); j++) {
			if ((j % Nk == 0) || ((Nk > 6) && (j % Nk == 4))) {
				JavaSystem.Arraycopy(w, iWd, y, 32 * j, 32);
				JavaSystem.Arraycopy(wTag, iWd * Bf256.LIMBS, yTag, 32 * j * Bf256.LIMBS, 32 * Bf256.LIMBS);
				iWd += 32;
			}
			else {
				for (int b = 0; b < 32; b++) {
					y[32 * j + b] = (byte)(((sbyte)y[32 * (j - Nk) + b] ^ (sbyte)y[32 * (j - 1) + b]) & 1);
					Bf256.Add(yTag, (32 * j + b) * Bf256.LIMBS, yTag, (32 * (j - Nk) + b) * Bf256.LIMBS, yTag, (32 * (j - 1) + b) * Bf256.LIMBS);
				}
			}
		}
	}

	internal static void KeyexpForwardVerifier128(long[] yKey, long[] wKey, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		int R = @params.GetR();
		for (int i = 0; i < lambda; i++) {
			JavaSystem.Arraycopy(wKey, i * Bf128.LIMBS, yKey, i * Bf128.LIMBS, Bf128.LIMBS);
		}
		int iWd = lambda;
		for (int j = Nk; j < 4 * (R + 1); j++) {
			if ((j % Nk == 0) || ((Nk > 6) && (j % Nk == 4))) {
				JavaSystem.Arraycopy(wKey, iWd * Bf128.LIMBS, yKey, 32 * j * Bf128.LIMBS, 32 * Bf128.LIMBS);
				iWd += 32;
			}
			else {
				for (int b = 0; b < 32; b++) {
					Bf128.Add(yKey, (32 * j + b) * Bf128.LIMBS, yKey, (32 * (j - Nk) + b) * Bf128.LIMBS, yKey, (32 * (j - 1) + b) * Bf128.LIMBS);
				}
			}
		}
	}

	internal static void KeyexpForwardVerifier192(long[] yKey, long[] wKey, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		int R = @params.GetR();
		for (int i = 0; i < lambda; i++) {
			JavaSystem.Arraycopy(wKey, i * Bf192.LIMBS, yKey, i * Bf192.LIMBS, Bf192.LIMBS);
		}
		int iWd = lambda;
		for (int j = Nk; j < 4 * (R + 1); j++) {
			if ((j % Nk == 0) || ((Nk > 6) && (j % Nk == 4))) {
				JavaSystem.Arraycopy(wKey, iWd * Bf192.LIMBS, yKey, 32 * j * Bf192.LIMBS, 32 * Bf192.LIMBS);
				iWd += 32;
			}
			else {
				for (int b = 0; b < 32; b++) {
					Bf192.Add(yKey, (32 * j + b) * Bf192.LIMBS, yKey, (32 * (j - Nk) + b) * Bf192.LIMBS, yKey, (32 * (j - 1) + b) * Bf192.LIMBS);
				}
			}
		}
	}

	internal static void KeyexpForwardVerifier256(long[] yKey, long[] wKey, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		int R = @params.GetR();
		for (int i = 0; i < lambda; i++) {
			JavaSystem.Arraycopy(wKey, i * Bf256.LIMBS, yKey, i * Bf256.LIMBS, Bf256.LIMBS);
		}
		int iWd = lambda;
		for (int j = Nk; j < 4 * (R + 1); j++) {
			if ((j % Nk == 0) || ((Nk > 6) && (j % Nk == 4))) {
				JavaSystem.Arraycopy(wKey, iWd * Bf256.LIMBS, yKey, 32 * j * Bf256.LIMBS, 32 * Bf256.LIMBS);
				iWd += 32;
			}
			else {
				for (int b = 0; b < 32; b++) {
					Bf256.Add(yKey, (32 * j + b) * Bf256.LIMBS, yKey, (32 * (j - Nk) + b) * Bf256.LIMBS, yKey, (32 * (j - 1) + b) * Bf256.LIMBS);
				}
			}
		}
	}

	// ====== keyexp_backward ======
	// faest_aes.c:2247 (prover) / faest_aes.c:2377 (verifier).
	//
	// For each of Ske S-box invocations during key expansion, compute the
	// pre-affine "x_tilde" byte (= x XOR appropriate round-key byte, plus Rcon
	// when applicable) and apply inverse_affine_byte to it. The result y is the
	// input to the S-box's GF(2^8) inverse — the part FAEST proves separately.
	internal static void KeyexpBackwardProver128(byte[] y, long[] yTag, byte[] x, long[] xTag, byte[] key, long[] keyTag, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		byte[] xt = new byte[8];
		long[] xtTag = new long[8 * Bf128.LIMBS];
		int iwd = 0;
		bool rmvRcon = true;
		for (int j = 0; j < Ske; j++) {
			int rcOff = (lambda == 256) ? j / 8 : j / 4;
			int rc = RCON[rcOff] & 0xff;
			for (int bi = 0; bi < 8; bi++) {
				xt[bi] = (byte)(((sbyte)x[j * 8 + bi] ^ (sbyte)key[iwd + (j % 4) * 8 + bi]) & 1);
				Bf128.Add(xtTag, bi * Bf128.LIMBS, xTag, (j * 8 + bi) * Bf128.LIMBS, keyTag, (iwd + (j % 4) * 8 + bi) * Bf128.LIMBS);
				if (rmvRcon && (j % 4 == 0)) {
					xt[bi] = (byte)(((sbyte)xt[bi] ^ ((rc >>> bi) & 1)) & 1);
				}
			}
			FaestProofPrimitives.InverseAffineByteProver128(y, 8 * j, yTag, 8 * j * Bf128.LIMBS, xt, 0, xtTag, 0);
			if (j % 4 == 3) {
				if (lambda == 192) {
					iwd += 192;
				}
				else {
					iwd += 128;
					if (lambda == 256) {
						rmvRcon = !rmvRcon;
					}
				}
			}
		}
	}

	internal static void KeyexpBackwardProver192(byte[] y, long[] yTag, byte[] x, long[] xTag, byte[] key, long[] keyTag, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		byte[] xt = new byte[8];
		long[] xtTag = new long[8 * Bf192.LIMBS];
		int iwd = 0;
		bool rmvRcon = true;
		for (int j = 0; j < Ske; j++) {
			int rcOff = (lambda == 256) ? j / 8 : j / 4;
			int rc = RCON[rcOff] & 0xff;
			for (int bi = 0; bi < 8; bi++) {
				xt[bi] = (byte)(((sbyte)x[j * 8 + bi] ^ (sbyte)key[iwd + (j % 4) * 8 + bi]) & 1);
				Bf192.Add(xtTag, bi * Bf192.LIMBS, xTag, (j * 8 + bi) * Bf192.LIMBS, keyTag, (iwd + (j % 4) * 8 + bi) * Bf192.LIMBS);
				if (rmvRcon && (j % 4 == 0)) {
					xt[bi] = (byte)(((sbyte)xt[bi] ^ ((rc >>> bi) & 1)) & 1);
				}
			}
			FaestProofPrimitives.InverseAffineByteProver192(y, 8 * j, yTag, 8 * j * Bf192.LIMBS, xt, 0, xtTag, 0);
			if (j % 4 == 3) {
				if (lambda == 192) {
					iwd += 192;
				}
				else {
					iwd += 128;
					if (lambda == 256) {
						rmvRcon = !rmvRcon;
					}
				}
			}
		}
	}

	internal static void KeyexpBackwardProver256(byte[] y, long[] yTag, byte[] x, long[] xTag, byte[] key, long[] keyTag, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		byte[] xt = new byte[8];
		long[] xtTag = new long[8 * Bf256.LIMBS];
		int iwd = 0;
		bool rmvRcon = true;
		for (int j = 0; j < Ske; j++) {
			int rcOff = (lambda == 256) ? j / 8 : j / 4;
			int rc = RCON[rcOff] & 0xff;
			for (int bi = 0; bi < 8; bi++) {
				xt[bi] = (byte)(((sbyte)x[j * 8 + bi] ^ (sbyte)key[iwd + (j % 4) * 8 + bi]) & 1);
				Bf256.Add(xtTag, bi * Bf256.LIMBS, xTag, (j * 8 + bi) * Bf256.LIMBS, keyTag, (iwd + (j % 4) * 8 + bi) * Bf256.LIMBS);
				if (rmvRcon && (j % 4 == 0)) {
					xt[bi] = (byte)(((sbyte)xt[bi] ^ ((rc >>> bi) & 1)) & 1);
				}
			}
			FaestProofPrimitives.InverseAffineByteProver256(y, 8 * j, yTag, 8 * j * Bf256.LIMBS, xt, 0, xtTag, 0);
			if (j % 4 == 3) {
				if (lambda == 192) {
					iwd += 192;
				}
				else {
					iwd += 128;
					if (lambda == 256) {
						rmvRcon = !rmvRcon;
					}
				}
			}
		}
	}

	internal static void KeyexpBackwardVerifier128(long[] yKey, long[] xKey, long[] keyKey, long[] delta, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		long[] xtKey = new long[8 * Bf128.LIMBS];
		long[] rcKey = new long[Bf128.LIMBS];
		int iwd = 0;
		bool rmvRcon = true;
		for (int j = 0; j < Ske; j++) {
			int rcOff = (lambda == 256) ? j / 8 : j / 4;
			int rc = RCON[rcOff] & 0xff;
			for (int bi = 0; bi < 8; bi++) {
				Bf128.Add(xtKey, bi * Bf128.LIMBS, xKey, (j * 8 + bi) * Bf128.LIMBS, keyKey, (iwd + (j % 4) * 8 + bi) * Bf128.LIMBS);
				if (rmvRcon && (j % 4 == 0)) {
					int c = (rc >>> bi) & 1;
					Bf128.MulBit(rcKey, 0, delta, 0, c);
					Bf128.AddInPlace(xtKey, bi * Bf128.LIMBS, rcKey, 0);
				}
			}
			FaestProofPrimitives.InverseAffineByteVerifier128(yKey, 8 * j * Bf128.LIMBS, xtKey, 0, delta);
			if (j % 4 == 3) {
				if (lambda == 192) {
					iwd += 192;
				}
				else {
					iwd += 128;
					if (lambda == 256) {
						rmvRcon = !rmvRcon;
					}
				}
			}
		}
	}

	internal static void KeyexpBackwardVerifier192(long[] yKey, long[] xKey, long[] keyKey, long[] delta, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		long[] xtKey = new long[8 * Bf192.LIMBS];
		long[] rcKey = new long[Bf192.LIMBS];
		int iwd = 0;
		bool rmvRcon = true;
		for (int j = 0; j < Ske; j++) {
			int rcOff = (lambda == 256) ? j / 8 : j / 4;
			int rc = RCON[rcOff] & 0xff;
			for (int bi = 0; bi < 8; bi++) {
				Bf192.Add(xtKey, bi * Bf192.LIMBS, xKey, (j * 8 + bi) * Bf192.LIMBS, keyKey, (iwd + (j % 4) * 8 + bi) * Bf192.LIMBS);
				if (rmvRcon && (j % 4 == 0)) {
					int c = (rc >>> bi) & 1;
					Bf192.MulBit(rcKey, 0, delta, 0, c);
					Bf192.AddInPlace(xtKey, bi * Bf192.LIMBS, rcKey, 0);
				}
			}
			FaestProofPrimitives.InverseAffineByteVerifier192(yKey, 8 * j * Bf192.LIMBS, xtKey, 0, delta);
			if (j % 4 == 3) {
				if (lambda == 192) {
					iwd += 192;
				}
				else {
					iwd += 128;
					if (lambda == 256) {
						rmvRcon = !rmvRcon;
					}
				}
			}
		}
	}

	internal static void KeyexpBackwardVerifier256(long[] yKey, long[] xKey, long[] keyKey, long[] delta, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		long[] xtKey = new long[8 * Bf256.LIMBS];
		long[] rcKey = new long[Bf256.LIMBS];
		int iwd = 0;
		bool rmvRcon = true;
		for (int j = 0; j < Ske; j++) {
			int rcOff = (lambda == 256) ? j / 8 : j / 4;
			int rc = RCON[rcOff] & 0xff;
			for (int bi = 0; bi < 8; bi++) {
				Bf256.Add(xtKey, bi * Bf256.LIMBS, xKey, (j * 8 + bi) * Bf256.LIMBS, keyKey, (iwd + (j % 4) * 8 + bi) * Bf256.LIMBS);
				if (rmvRcon && (j % 4 == 0)) {
					int c = (rc >>> bi) & 1;
					Bf256.MulBit(rcKey, 0, delta, 0, c);
					Bf256.AddInPlace(xtKey, bi * Bf256.LIMBS, rcKey, 0);
				}
			}
			FaestProofPrimitives.InverseAffineByteVerifier256(yKey, 8 * j * Bf256.LIMBS, xtKey, 0, delta);
			if (j % 4 == 3) {
				if (lambda == 192) {
					iwd += 192;
				}
				else {
					iwd += 128;
					if (lambda == 256) {
						rmvRcon = !rmvRcon;
					}
				}
			}
		}
	}

	// ====== expkey_constraints ======
	// faest_aes.c:2702 (prover) / faest_aes.c:2978 (verifier).
	//
	// For each of Ske/4 column groups in the key schedule, build the lifted
	// key/witness conjugates (k_hat, w_hat, and their squares) and emit a pair
	// of degree-2 polynomial constraint coefficients per byte:
	//   z[2r]   = k_hat_sq * w_hat + k_hat_tag_sq * w_hat * delta + k_hat_tag^2 (cross)
	//   z[2r+1] = symmetric variant with k_hat/w_hat roles swapped
	// After Schoenemann's product expansion these split into (z_deg0, z_deg1).
	internal static void ExpkeyConstraintsProver128(long[] zDeg0, long[] zDeg1, byte[] k, long[] kTag, byte[] w, long[] wTag, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		KeyexpForwardProver128(k, kTag, w, wTag, @params);
		byte[] wFlat = new byte[8 * Ske];
		long[] wFlatTag = new long[8 * Ske * Bf128.LIMBS];
		// Slice w/wTag from offset lambda.
		byte[] wSlice = new byte[w.Length - lambda];
		JavaSystem.Arraycopy(w, lambda, wSlice, 0, wSlice.Length);
		long[] wTagSlice = new long[wTag.Length - lambda * Bf128.LIMBS];
		JavaSystem.Arraycopy(wTag, lambda * Bf128.LIMBS, wTagSlice, 0, wTagSlice.Length);
		KeyexpBackwardProver128(wFlat, wFlatTag, wSlice, wTagSlice, k, kTag, @params);
		int iwd = 32 * (Nk - 1);
		bool doRotWord = true;
		long[] kHat = new long[4 * Bf128.LIMBS];
		long[] wHat = new long[4 * Bf128.LIMBS];
		long[] kHatSq = new long[4 * Bf128.LIMBS];
		long[] wHatSq = new long[4 * Bf128.LIMBS];
		long[] kHatTag = new long[4 * Bf128.LIMBS];
		long[] wHatTag = new long[4 * Bf128.LIMBS];
		long[] kHatTagSq = new long[4 * Bf128.LIMBS];
		long[] wHatTagSq = new long[4 * Bf128.LIMBS];
		long[] t1 = new long[Bf128.LIMBS];
		long[] t2 = new long[Bf128.LIMBS];
		for (int j = 0; j < Ske / 4; j++) {
			for (int r = 0; r < 4; r++) {
				int rPrime = doRotWord ? ((r + 3) % 4) : r;
				Bf128.ByteCombineBits(kHat, rPrime * Bf128.LIMBS, k, iwd + 8 * r);
				Bf128.ByteCombineBitsSq(kHatSq, rPrime * Bf128.LIMBS, k, iwd + 8 * r);
				Bf128.ByteCombineBits(wHat, r * Bf128.LIMBS, wFlat, 32 * j + 8 * r);
				Bf128.ByteCombineBitsSq(wHatSq, r * Bf128.LIMBS, wFlat, 32 * j + 8 * r);
				Bf128.ByteCombine(kHatTag, rPrime * Bf128.LIMBS, kTag, (iwd + 8 * r) * Bf128.LIMBS);
				Bf128.ByteCombineSq(kHatTagSq, rPrime * Bf128.LIMBS, kTag, (iwd + 8 * r) * Bf128.LIMBS);
				Bf128.ByteCombine(wHatTag, r * Bf128.LIMBS, wFlatTag, (32 * j + 8 * r) * Bf128.LIMBS);
				Bf128.ByteCombineSq(wHatTagSq, r * Bf128.LIMBS, wFlatTag, (32 * j + 8 * r) * Bf128.LIMBS);
			}
			if (lambda == 256) {
				doRotWord = !doRotWord;
			}
			for (int r = 0; r < 4; r++) {
				// z_deg1[2r] = k_hat_sq * w_hat_tag + k_hat_tag_sq * w_hat + k_hat_tag
				Bf128.Mul(t1, 0, kHatSq, r * Bf128.LIMBS, wHatTag, r * Bf128.LIMBS);
				Bf128.Mul(t2, 0, kHatTagSq, r * Bf128.LIMBS, wHat, r * Bf128.LIMBS);
				Bf128.Add(zDeg1, (8 * j + 2 * r) * Bf128.LIMBS, t1, 0, t2, 0);
				Bf128.AddInPlace(zDeg1, (8 * j + 2 * r) * Bf128.LIMBS, kHatTag, r * Bf128.LIMBS);
				// z_deg1[2r+1] = k_hat * w_hat_tag_sq + k_hat_tag * w_hat_sq + w_hat_tag
				Bf128.Mul(t1, 0, kHat, r * Bf128.LIMBS, wHatTagSq, r * Bf128.LIMBS);
				Bf128.Mul(t2, 0, kHatTag, r * Bf128.LIMBS, wHatSq, r * Bf128.LIMBS);
				Bf128.Add(zDeg1, (8 * j + 2 * r + 1) * Bf128.LIMBS, t1, 0, t2, 0);
				Bf128.AddInPlace(zDeg1, (8 * j + 2 * r + 1) * Bf128.LIMBS, wHatTag, r * Bf128.LIMBS);
				// z_deg0[2r]   = k_hat_tag_sq * w_hat_tag
				Bf128.Mul(zDeg0, (8 * j + 2 * r) * Bf128.LIMBS, kHatTagSq, r * Bf128.LIMBS, wHatTag, r * Bf128.LIMBS);
				// z_deg0[2r+1] = k_hat_tag * w_hat_tag_sq
				Bf128.Mul(zDeg0, (8 * j + 2 * r + 1) * Bf128.LIMBS, kHatTag, r * Bf128.LIMBS, wHatTagSq, r * Bf128.LIMBS);
			}
			iwd += (lambda == 192) ? 192 : 128;
		}
	}

	internal static void ExpkeyConstraintsProver192(long[] zDeg0, long[] zDeg1, byte[] k, long[] kTag, byte[] w, long[] wTag, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		KeyexpForwardProver192(k, kTag, w, wTag, @params);
		byte[] wFlat = new byte[8 * Ske];
		long[] wFlatTag = new long[8 * Ske * Bf192.LIMBS];
		byte[] wSlice = new byte[w.Length - lambda];
		JavaSystem.Arraycopy(w, lambda, wSlice, 0, wSlice.Length);
		long[] wTagSlice = new long[wTag.Length - lambda * Bf192.LIMBS];
		JavaSystem.Arraycopy(wTag, lambda * Bf192.LIMBS, wTagSlice, 0, wTagSlice.Length);
		KeyexpBackwardProver192(wFlat, wFlatTag, wSlice, wTagSlice, k, kTag, @params);
		int iwd = 32 * (Nk - 1);
		bool doRotWord = true;
		long[] kHat = new long[4 * Bf192.LIMBS];
		long[] wHat = new long[4 * Bf192.LIMBS];
		long[] kHatSq = new long[4 * Bf192.LIMBS];
		long[] wHatSq = new long[4 * Bf192.LIMBS];
		long[] kHatTag = new long[4 * Bf192.LIMBS];
		long[] wHatTag = new long[4 * Bf192.LIMBS];
		long[] kHatTagSq = new long[4 * Bf192.LIMBS];
		long[] wHatTagSq = new long[4 * Bf192.LIMBS];
		long[] t1 = new long[Bf192.LIMBS];
		long[] t2 = new long[Bf192.LIMBS];
		for (int j = 0; j < Ske / 4; j++) {
			for (int r = 0; r < 4; r++) {
				int rPrime = doRotWord ? ((r + 3) % 4) : r;
				Bf192.ByteCombineBits(kHat, rPrime * Bf192.LIMBS, k, iwd + 8 * r);
				Bf192.ByteCombineBitsSq(kHatSq, rPrime * Bf192.LIMBS, k, iwd + 8 * r);
				Bf192.ByteCombineBits(wHat, r * Bf192.LIMBS, wFlat, 32 * j + 8 * r);
				Bf192.ByteCombineBitsSq(wHatSq, r * Bf192.LIMBS, wFlat, 32 * j + 8 * r);
				Bf192.ByteCombine(kHatTag, rPrime * Bf192.LIMBS, kTag, (iwd + 8 * r) * Bf192.LIMBS);
				Bf192.ByteCombineSq(kHatTagSq, rPrime * Bf192.LIMBS, kTag, (iwd + 8 * r) * Bf192.LIMBS);
				Bf192.ByteCombine(wHatTag, r * Bf192.LIMBS, wFlatTag, (32 * j + 8 * r) * Bf192.LIMBS);
				Bf192.ByteCombineSq(wHatTagSq, r * Bf192.LIMBS, wFlatTag, (32 * j + 8 * r) * Bf192.LIMBS);
			}
			if (lambda == 256) {
				doRotWord = !doRotWord;
			}
			for (int r = 0; r < 4; r++) {
				Bf192.Mul(t1, 0, kHatSq, r * Bf192.LIMBS, wHatTag, r * Bf192.LIMBS);
				Bf192.Mul(t2, 0, kHatTagSq, r * Bf192.LIMBS, wHat, r * Bf192.LIMBS);
				Bf192.Add(zDeg1, (8 * j + 2 * r) * Bf192.LIMBS, t1, 0, t2, 0);
				Bf192.AddInPlace(zDeg1, (8 * j + 2 * r) * Bf192.LIMBS, kHatTag, r * Bf192.LIMBS);
				Bf192.Mul(t1, 0, kHat, r * Bf192.LIMBS, wHatTagSq, r * Bf192.LIMBS);
				Bf192.Mul(t2, 0, kHatTag, r * Bf192.LIMBS, wHatSq, r * Bf192.LIMBS);
				Bf192.Add(zDeg1, (8 * j + 2 * r + 1) * Bf192.LIMBS, t1, 0, t2, 0);
				Bf192.AddInPlace(zDeg1, (8 * j + 2 * r + 1) * Bf192.LIMBS, wHatTag, r * Bf192.LIMBS);
				Bf192.Mul(zDeg0, (8 * j + 2 * r) * Bf192.LIMBS, kHatTagSq, r * Bf192.LIMBS, wHatTag, r * Bf192.LIMBS);
				Bf192.Mul(zDeg0, (8 * j + 2 * r + 1) * Bf192.LIMBS, kHatTag, r * Bf192.LIMBS, wHatTagSq, r * Bf192.LIMBS);
			}
			iwd += (lambda == 192) ? 192 : 128;
		}
	}

	internal static void ExpkeyConstraintsProver256(long[] zDeg0, long[] zDeg1, byte[] k, long[] kTag, byte[] w, long[] wTag, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		KeyexpForwardProver256(k, kTag, w, wTag, @params);
		byte[] wFlat = new byte[8 * Ske];
		long[] wFlatTag = new long[8 * Ske * Bf256.LIMBS];
		byte[] wSlice = new byte[w.Length - lambda];
		JavaSystem.Arraycopy(w, lambda, wSlice, 0, wSlice.Length);
		long[] wTagSlice = new long[wTag.Length - lambda * Bf256.LIMBS];
		JavaSystem.Arraycopy(wTag, lambda * Bf256.LIMBS, wTagSlice, 0, wTagSlice.Length);
		KeyexpBackwardProver256(wFlat, wFlatTag, wSlice, wTagSlice, k, kTag, @params);
		int iwd = 32 * (Nk - 1);
		bool doRotWord = true;
		long[] kHat = new long[4 * Bf256.LIMBS];
		long[] wHat = new long[4 * Bf256.LIMBS];
		long[] kHatSq = new long[4 * Bf256.LIMBS];
		long[] wHatSq = new long[4 * Bf256.LIMBS];
		long[] kHatTag = new long[4 * Bf256.LIMBS];
		long[] wHatTag = new long[4 * Bf256.LIMBS];
		long[] kHatTagSq = new long[4 * Bf256.LIMBS];
		long[] wHatTagSq = new long[4 * Bf256.LIMBS];
		long[] t1 = new long[Bf256.LIMBS];
		long[] t2 = new long[Bf256.LIMBS];
		for (int j = 0; j < Ske / 4; j++) {
			for (int r = 0; r < 4; r++) {
				int rPrime = doRotWord ? ((r + 3) % 4) : r;
				Bf256.ByteCombineBits(kHat, rPrime * Bf256.LIMBS, k, iwd + 8 * r);
				Bf256.ByteCombineBitsSq(kHatSq, rPrime * Bf256.LIMBS, k, iwd + 8 * r);
				Bf256.ByteCombineBits(wHat, r * Bf256.LIMBS, wFlat, 32 * j + 8 * r);
				Bf256.ByteCombineBitsSq(wHatSq, r * Bf256.LIMBS, wFlat, 32 * j + 8 * r);
				Bf256.ByteCombine(kHatTag, rPrime * Bf256.LIMBS, kTag, (iwd + 8 * r) * Bf256.LIMBS);
				Bf256.ByteCombineSq(kHatTagSq, rPrime * Bf256.LIMBS, kTag, (iwd + 8 * r) * Bf256.LIMBS);
				Bf256.ByteCombine(wHatTag, r * Bf256.LIMBS, wFlatTag, (32 * j + 8 * r) * Bf256.LIMBS);
				Bf256.ByteCombineSq(wHatTagSq, r * Bf256.LIMBS, wFlatTag, (32 * j + 8 * r) * Bf256.LIMBS);
			}
			if (lambda == 256) {
				doRotWord = !doRotWord;
			}
			for (int r = 0; r < 4; r++) {
				Bf256.Mul(t1, 0, kHatSq, r * Bf256.LIMBS, wHatTag, r * Bf256.LIMBS);
				Bf256.Mul(t2, 0, kHatTagSq, r * Bf256.LIMBS, wHat, r * Bf256.LIMBS);
				Bf256.Add(zDeg1, (8 * j + 2 * r) * Bf256.LIMBS, t1, 0, t2, 0);
				Bf256.AddInPlace(zDeg1, (8 * j + 2 * r) * Bf256.LIMBS, kHatTag, r * Bf256.LIMBS);
				Bf256.Mul(t1, 0, kHat, r * Bf256.LIMBS, wHatTagSq, r * Bf256.LIMBS);
				Bf256.Mul(t2, 0, kHatTag, r * Bf256.LIMBS, wHatSq, r * Bf256.LIMBS);
				Bf256.Add(zDeg1, (8 * j + 2 * r + 1) * Bf256.LIMBS, t1, 0, t2, 0);
				Bf256.AddInPlace(zDeg1, (8 * j + 2 * r + 1) * Bf256.LIMBS, wHatTag, r * Bf256.LIMBS);
				Bf256.Mul(zDeg0, (8 * j + 2 * r) * Bf256.LIMBS, kHatTagSq, r * Bf256.LIMBS, wHatTag, r * Bf256.LIMBS);
				Bf256.Mul(zDeg0, (8 * j + 2 * r + 1) * Bf256.LIMBS, kHatTag, r * Bf256.LIMBS, wHatTagSq, r * Bf256.LIMBS);
			}
			iwd += (lambda == 192) ? 192 : 128;
		}
	}

	internal static void ExpkeyConstraintsVerifier128(long[] zDeg1, long[] kKey, long[] wKey, long[] delta, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		KeyexpForwardVerifier128(kKey, wKey, @params);
		long[] wFlatKey = new long[8 * Ske * Bf128.LIMBS];
		long[] wKeySlice = new long[wKey.Length - lambda * Bf128.LIMBS];
		JavaSystem.Arraycopy(wKey, lambda * Bf128.LIMBS, wKeySlice, 0, wKeySlice.Length);
		KeyexpBackwardVerifier128(wFlatKey, wKeySlice, kKey, delta, @params);
		int iwd = 32 * (Nk - 1);
		bool doRotWord = true;
		long[] kHatKey = new long[4 * Bf128.LIMBS];
		long[] wHatKey = new long[4 * Bf128.LIMBS];
		long[] kHatKeySq = new long[4 * Bf128.LIMBS];
		long[] wHatKeySq = new long[4 * Bf128.LIMBS];
		long[] t1 = new long[Bf128.LIMBS];
		long[] t2 = new long[Bf128.LIMBS];
		for (int j = 0; j < Ske / 4; j++) {
			for (int r = 0; r < 4; r++) {
				int rPrime = doRotWord ? ((r + 3) % 4) : r;
				Bf128.ByteCombine(kHatKey, rPrime * Bf128.LIMBS, kKey, (iwd + 8 * r) * Bf128.LIMBS);
				Bf128.ByteCombineSq(kHatKeySq, rPrime * Bf128.LIMBS, kKey, (iwd + 8 * r) * Bf128.LIMBS);
				Bf128.ByteCombine(wHatKey, r * Bf128.LIMBS, wFlatKey, (32 * j + 8 * r) * Bf128.LIMBS);
				Bf128.ByteCombineSq(wHatKeySq, r * Bf128.LIMBS, wFlatKey, (32 * j + 8 * r) * Bf128.LIMBS);
			}
			if (lambda == 256) {
				doRotWord = !doRotWord;
			}
			for (int r = 0; r < 4; r++) {
				// z_deg1[2r] = k_hat_key_sq * w_hat_key + delta * k_hat_key
				Bf128.Mul(t1, 0, kHatKeySq, r * Bf128.LIMBS, wHatKey, r * Bf128.LIMBS);
				Bf128.Mul(t2, 0, delta, 0, kHatKey, r * Bf128.LIMBS);
				Bf128.Add(zDeg1, (8 * j + 2 * r) * Bf128.LIMBS, t1, 0, t2, 0);
				// z_deg1[2r+1] = k_hat_key * w_hat_key_sq + delta * w_hat_key
				Bf128.Mul(t1, 0, kHatKey, r * Bf128.LIMBS, wHatKeySq, r * Bf128.LIMBS);
				Bf128.Mul(t2, 0, delta, 0, wHatKey, r * Bf128.LIMBS);
				Bf128.Add(zDeg1, (8 * j + 2 * r + 1) * Bf128.LIMBS, t1, 0, t2, 0);
			}
			iwd += (lambda == 192) ? 192 : 128;
		}
	}

	internal static void ExpkeyConstraintsVerifier192(long[] zDeg1, long[] kKey, long[] wKey, long[] delta, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		KeyexpForwardVerifier192(kKey, wKey, @params);
		long[] wFlatKey = new long[8 * Ske * Bf192.LIMBS];
		long[] wKeySlice = new long[wKey.Length - lambda * Bf192.LIMBS];
		JavaSystem.Arraycopy(wKey, lambda * Bf192.LIMBS, wKeySlice, 0, wKeySlice.Length);
		KeyexpBackwardVerifier192(wFlatKey, wKeySlice, kKey, delta, @params);
		int iwd = 32 * (Nk - 1);
		bool doRotWord = true;
		long[] kHatKey = new long[4 * Bf192.LIMBS];
		long[] wHatKey = new long[4 * Bf192.LIMBS];
		long[] kHatKeySq = new long[4 * Bf192.LIMBS];
		long[] wHatKeySq = new long[4 * Bf192.LIMBS];
		long[] t1 = new long[Bf192.LIMBS];
		long[] t2 = new long[Bf192.LIMBS];
		for (int j = 0; j < Ske / 4; j++) {
			for (int r = 0; r < 4; r++) {
				int rPrime = doRotWord ? ((r + 3) % 4) : r;
				Bf192.ByteCombine(kHatKey, rPrime * Bf192.LIMBS, kKey, (iwd + 8 * r) * Bf192.LIMBS);
				Bf192.ByteCombineSq(kHatKeySq, rPrime * Bf192.LIMBS, kKey, (iwd + 8 * r) * Bf192.LIMBS);
				Bf192.ByteCombine(wHatKey, r * Bf192.LIMBS, wFlatKey, (32 * j + 8 * r) * Bf192.LIMBS);
				Bf192.ByteCombineSq(wHatKeySq, r * Bf192.LIMBS, wFlatKey, (32 * j + 8 * r) * Bf192.LIMBS);
			}
			if (lambda == 256) {
				doRotWord = !doRotWord;
			}
			for (int r = 0; r < 4; r++) {
				Bf192.Mul(t1, 0, kHatKeySq, r * Bf192.LIMBS, wHatKey, r * Bf192.LIMBS);
				Bf192.Mul(t2, 0, delta, 0, kHatKey, r * Bf192.LIMBS);
				Bf192.Add(zDeg1, (8 * j + 2 * r) * Bf192.LIMBS, t1, 0, t2, 0);
				Bf192.Mul(t1, 0, kHatKey, r * Bf192.LIMBS, wHatKeySq, r * Bf192.LIMBS);
				Bf192.Mul(t2, 0, delta, 0, wHatKey, r * Bf192.LIMBS);
				Bf192.Add(zDeg1, (8 * j + 2 * r + 1) * Bf192.LIMBS, t1, 0, t2, 0);
			}
			iwd += (lambda == 192) ? 192 : 128;
		}
	}

	internal static void ExpkeyConstraintsVerifier256(long[] zDeg1, long[] kKey, long[] wKey, long[] delta, FaestParameters @params) {
		int Ske = @params.GetSke();
		int lambda = @params.GetLambda();
		int Nk = lambda / 32;
		KeyexpForwardVerifier256(kKey, wKey, @params);
		long[] wFlatKey = new long[8 * Ske * Bf256.LIMBS];
		long[] wKeySlice = new long[wKey.Length - lambda * Bf256.LIMBS];
		JavaSystem.Arraycopy(wKey, lambda * Bf256.LIMBS, wKeySlice, 0, wKeySlice.Length);
		KeyexpBackwardVerifier256(wFlatKey, wKeySlice, kKey, delta, @params);
		int iwd = 32 * (Nk - 1);
		bool doRotWord = true;
		long[] kHatKey = new long[4 * Bf256.LIMBS];
		long[] wHatKey = new long[4 * Bf256.LIMBS];
		long[] kHatKeySq = new long[4 * Bf256.LIMBS];
		long[] wHatKeySq = new long[4 * Bf256.LIMBS];
		long[] t1 = new long[Bf256.LIMBS];
		long[] t2 = new long[Bf256.LIMBS];
		for (int j = 0; j < Ske / 4; j++) {
			for (int r = 0; r < 4; r++) {
				int rPrime = doRotWord ? ((r + 3) % 4) : r;
				Bf256.ByteCombine(kHatKey, rPrime * Bf256.LIMBS, kKey, (iwd + 8 * r) * Bf256.LIMBS);
				Bf256.ByteCombineSq(kHatKeySq, rPrime * Bf256.LIMBS, kKey, (iwd + 8 * r) * Bf256.LIMBS);
				Bf256.ByteCombine(wHatKey, r * Bf256.LIMBS, wFlatKey, (32 * j + 8 * r) * Bf256.LIMBS);
				Bf256.ByteCombineSq(wHatKeySq, r * Bf256.LIMBS, wFlatKey, (32 * j + 8 * r) * Bf256.LIMBS);
			}
			if (lambda == 256) {
				doRotWord = !doRotWord;
			}
			for (int r = 0; r < 4; r++) {
				Bf256.Mul(t1, 0, kHatKeySq, r * Bf256.LIMBS, wHatKey, r * Bf256.LIMBS);
				Bf256.Mul(t2, 0, delta, 0, kHatKey, r * Bf256.LIMBS);
				Bf256.Add(zDeg1, (8 * j + 2 * r) * Bf256.LIMBS, t1, 0, t2, 0);
				Bf256.Mul(t1, 0, kHatKey, r * Bf256.LIMBS, wHatKeySq, r * Bf256.LIMBS);
				Bf256.Mul(t2, 0, delta, 0, wHatKey, r * Bf256.LIMBS);
				Bf256.Add(zDeg1, (8 * j + 2 * r + 1) * Bf256.LIMBS, t1, 0, t2, 0);
			}
			iwd += (lambda == 192) ? 192 : 128;
		}
	}
}
