namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

/// <summary>Haraka-512 v2, https://eprint.iacr.org/2016/098.pdf</summary>
/// <remarks>
/// Haraka512-256 with reference to Python Reference Impl from: https://github.com/sphincs/sphincsplus
/// </remarks>
internal partial class HarakaSBase {
	protected internal long[][] haraka512_rc = new long[][] { new long[] { 0x24cf0ab9086f628bL, unchecked((long)0xbdd6eeecc83b8382UL), unchecked((long)0xd96fb0306cdad0a7UL), unchecked((long)0xaace082ac8f95f89UL), 0x449d8e8870d7041fL, 0x49bb2f80b2b3e2f8L, 0x0569ae98d93bb258L, 0x23dc9691e7d6a4b1L }, new long[] { unchecked((long)0xd8ba10ede0fe5b6eUL), 0x7ecf7dbe424c7b8eL, 0x6ea9949c6df62a31L, unchecked((long)0xbf3f3c97ec9c313eUL), 0x241d03a196a1861eL, unchecked((long)0xead3a51116e5a2eaUL), 0x77d479fcad9574e3L, 0x18657a1af894b7a0L }, new long[] { 0x10671e1a7f595522L, unchecked((long)0xd9a00ff675d28c7bUL), 0x2f1edf0d2b9ba661L, unchecked((long)0xb8ff58b8e3de45f9UL), unchecked((long)0xee29261da9865c02UL), unchecked((long)0xd1532aa4b50bdf43UL), unchecked((long)0x8bf858159b231bb1UL), unchecked((long)0xdf17439d22d4f599UL) }, new long[] { unchecked((long)0xdd4b2f0870b918c0UL), 0x757a81f3b39b1bb6L, 0x7a5c556898952e3fL, 0x7dd70a16d915d87aL, 0x3ae61971982b8301L, unchecked((long)0xc3ab319e030412beUL), 0x17c0033ac094a8cbL, 0x5a0630fc1a8dc4efL }, new long[] { 0x17708988c1632f73L, unchecked((long)0xf92ddae090b44f4fUL), 0x11ac0285c43aa314L, 0x509059941936b8baL, unchecked((long)0xd03e152fa2ce9b69UL), 0x3fbcbcb63a32998bL, 0x6204696d692254f7L, unchecked((long)0x915542ed93ec59b4UL) }, new long[] { unchecked((long)0xf4ed94aa8879236eUL), unchecked((long)0xff6cb41cd38e03c0UL), 0x069b38602368aeabL, 0x669495b820f0ddbaL, unchecked((long)0xf42013b1b8bf9e3dUL), unchecked((long)0xcf935efe6439734dUL), unchecked((long)0xbc1dcf42ca29e3f8UL), 0x7e6d3ed29f78ad67L }, new long[] { unchecked((long)0xf3b0f6837ffcddaaUL), 0x3a76faef934ddf41L, unchecked((long)0xcec7ae583a9c8e35UL), unchecked((long)0xe4dd18c68f0260afUL), 0x2c0e5df1ad398eaaL, 0x478df5236ae22e8cL, unchecked((long)0xfb944c46fe865f39UL), unchecked((long)0xaa48f82f028132baUL) }, new long[] { 0x231b9ae2b76aca77L, 0x292a76a712db0b40L, 0x5850625dc8134491L, 0x73137dd469810fb5L, unchecked((long)0x8a12a6a202a474fdUL), unchecked((long)0xd36fd9daa78bdb80UL), unchecked((long)0xb34c5e733505706fUL), unchecked((long)0xbaf1cdca818d9d96UL) }, new long[] { 0x2e99781335e8c641L, unchecked((long)0xbddfe5cce47d560eUL), unchecked((long)0xf74e9bf32e5e040cUL), 0x1d7a709d65996be9L, 0x670df36a9cf66cddL, unchecked((long)0xd05ef84a176a2875UL), 0x0f888e828cb1c44eL, 0x1a79e9c9727b052cL }, new long[] { unchecked((long)0x83497348628d84deUL), 0x2e9387d51f22a754L, unchecked((long)0xb000068da2f852d6UL), 0x378c9e1190fd6fe5L, unchecked((long)0x870027c316de7293UL), unchecked((long)0xe51a9d4462e047bbUL), unchecked((long)0x90ecf7f8c6251195UL), 0x655953bfbed90a9cL } };

	protected internal int[][] haraka256_rc = Arrays.New<int>(10, 8);

	protected readonly byte[] buffer;

	protected int off;

	protected HarakaSBase() {
		this.buffer = new byte[64];
		off = 0;
	}

	public virtual void Reset() {
		off = 0;
		global::Org.BouncyCastle.Utilities.Arrays.Clear(buffer);
	}

	private void BrRangeDec32Le(byte[] input, int[] output, int inputPos) {
		int tmp;
		for (int i = 0; i < output.Length; ++i) {
			tmp = inputPos + (i << 2);
			output[i] = (input[tmp] & 0xFF) | (((sbyte)input[tmp + 1] << 8) & 0xFF00) | (((int)(sbyte)input[tmp + 2] << 16) & 0xFF0000) | ((int)(sbyte)input[tmp + 3] << 24);
		}
	}

	protected virtual void InterleaveConstant(ulong[] output, byte[] input, int startPos) {
		long[] output_ = ((long[])(object)output);
		int[] tmp_32_constant = new int[16];
		int i;
		BrRangeDec32Le(input, tmp_32_constant, startPos);
		for (i = 0; i < 4; ++i) {
			BrAesCt64InterleaveIn((ulong[])(object)(output_), i, (uint[])(object)(tmp_32_constant), i << 2);
		}
		BrAesCt64Ortho((ulong[])(object)(output_));
	}

	protected virtual void InterleaveConstant32(uint[] output, byte[] input, int startPos) {
		int[] output_ = ((int[])(object)output);
		for (int i = 0; i < 4; ++i) {
			output_[i << 1] = BrDec32Le(input, startPos + (i << 2));
			output_[(i << 1) + 1] = BrDec32Le(input, startPos + (i << 2) + 16);
		}
		BrAesCtOrtho((uint[])(object)(output_));
	}

	private int BrDec32Le(byte[] input, int startPos) {
		return (input[startPos] & 0xFF) | (((sbyte)input[startPos + 1] << 8) & 0xFF00) | (((int)(sbyte)input[startPos + 2] << 16) & 0xFF0000) | ((int)(sbyte)input[startPos + 3] << 24);
	}

	protected virtual void Haraka512Perm(byte[] output) {
		int[] w = new int[16];
		long[] q = new long[8];
		long tmp_q;
		int i;
		int j;
		BrRangeDec32Le(buffer, w, 0);
		for (i = 0; i < 4; ++i) {
			BrAesCt64InterleaveIn((ulong[])(object)(q), i, (uint[])(object)(w), i << 2);
		}
		BrAesCt64Ortho((ulong[])(object)(q));
		for (i = 0; i < 5; ++i) {
			for (j = 0; j < 2; ++j) {
				BrAesCt64BitsliceSbox((ulong[])(object)(q));
				ShiftRows((ulong[])(object)(q));
				MixColumns((ulong[])(object)(q));
				AddRoundKey((ulong[])(object)(q), (ulong[])(object)(haraka512_rc[(i << 1) + j]));
			}
			for (j = 0; j < 8; j++) {
				tmp_q = q[j];
				q[j] = (tmp_q & 0x0001000100010001L) << 5 | (tmp_q & 0x0002000200020002L) << 12 | (tmp_q & 0x0004000400040004L) >>> 1 | (tmp_q & 0x0008000800080008L) << 6 | (tmp_q & 0x0020002000200020L) << 9 | (tmp_q & 0x0040004000400040L) >>> 4 | (tmp_q & 0x0080008000800080L) << 3 | (tmp_q & 0x2100210021002100L) >>> 5 | (tmp_q & 0x0210021002100210L) << 2 | (tmp_q & 0x0800080008000800L) << 4 | (tmp_q & 0x1000100010001000L) >>> 12 | (tmp_q & 0x4000400040004000L) >>> 10 | (tmp_q & unchecked((long)0x8400840084008400UL)) >>> 3;
			}
		}
		BrAesCt64Ortho((ulong[])(object)(q));
		for (i = 0; i < 4; i++) {
			BrAesCt64InterleaveOut((uint[])(object)(w), (ulong[])(object)(q), i);
		}
		for (i = 0; i < 16; ++i) {
			for (j = 0; j < 4; ++j) {
				output[(i << 2) + j] = (byte)((w[i] >>> (j << 3)) & 0xFF);
			}
		}
	}

	protected virtual void Haraka256Perm(byte[] output) {
		int[] q = new int[8];
		int tmp_q;
		int i;
		int j;
		InterleaveConstant32((uint[])(object)(q), buffer, 0);
		for (i = 0; i < 5; ++i) {
			for (j = 0; j < 2; ++j) {
				BrAesCtBitsliceSbox((uint[])(object)(q));
				ShiftRows32((uint[])(object)(q));
				MixColumns32((uint[])(object)(q));
				AddRoundKey32((uint[])(object)(q), (uint[])(object)(haraka256_rc[(i << 1) + j]));
			}
			for (j = 0; j < 8; j++) {
				tmp_q = q[j];
				q[j] = (tmp_q & unchecked((int)0x81818181)) | (tmp_q & 0x02020202) << 1 | (tmp_q & 0x04040404) << 2 | (tmp_q & 0x08080808) << 3 | (tmp_q & 0x10101010) >>> 3 | (tmp_q & 0x20202020) >>> 2 | (tmp_q & 0x40404040) >>> 1;
			}
		}
		BrAesCtOrtho((uint[])(object)(q));
		for (i = 0; i < 4; i++) {
			BrEnc32Le(output, q[i << 1], i << 2);
			BrEnc32Le(output, q[(i << 1) + 1], (i << 2) + 16);
		}
	}

	private void BrEnc32Le(byte[] dst, int x, int startPos) {
		for (int i = 0; i < 4; ++i) {
			dst[startPos + i] = (byte)(x >> (i << 3));
		}
	}

	private void BrAesCt64InterleaveIn(ulong[] q, int qPos, uint[] w, int startPos) {
		long[] q_ = ((long[])(object)q);
		int[] w_ = ((int[])(object)w);
		long x0;
		long x1;
		long x2;
		long x3;
		x0 = w_[startPos] & 0x00000000FFFFFFFFL;
		x1 = w_[startPos + 1] & 0x00000000FFFFFFFFL;
		x2 = w_[startPos + 2] & 0x00000000FFFFFFFFL;
		x3 = w_[startPos + 3] & 0x00000000FFFFFFFFL;
		x0 |= x0 << 16;
		x1 |= x1 << 16;
		x2 |= x2 << 16;
		x3 |= x3 << 16;
		x0 &= 0x0000FFFF0000FFFFL;
		x1 &= 0x0000FFFF0000FFFFL;
		x2 &= 0x0000FFFF0000FFFFL;
		x3 &= 0x0000FFFF0000FFFFL;
		x0 |= x0 << 8;
		x1 |= x1 << 8;
		x2 |= x2 << 8;
		x3 |= x3 << 8;
		x0 &= 0x00FF00FF00FF00FFL;
		x1 &= 0x00FF00FF00FF00FFL;
		x2 &= 0x00FF00FF00FF00FFL;
		x3 &= 0x00FF00FF00FF00FFL;
		q_[qPos] = x0 | (x2 << 8);
		q_[qPos + 4] = x1 | (x3 << 8);
	}

	private static void BrAesCtBitsliceSbox(uint[] q) {
		int[] q_ = ((int[])(object)q);
		/*
		 * This S-box implementation is a straightforward translation of
		 * the circuit described by Boyar and Peralta in "A new
		 * combinational logic minimization technique with applications
		 * to cryptology" (https://eprint.iacr.org/2009/191.pdf).
		 *
		 * Note that variables x* (input) and s* (output) are numbered
		 * in "reverse" order (x0 is the high bit, x7 is the low bit).
		 */
		int x0;
		int x1;
		int x2;
		int x3;
		int x4;
		int x5;
		int x6;
		int x7;
		int y1;
		int y2;
		int y3;
		int y4;
		int y5;
		int y6;
		int y7;
		int y8;
		int y9;
		int y10;
		int y11;
		int y12;
		int y13;
		int y14;
		int y15;
		int y16;
		int y17;
		int y18;
		int y19;
		int y20;
		int y21;
		int z0;
		int z1;
		int z2;
		int z3;
		int z4;
		int z5;
		int z6;
		int z7;
		int z8;
		int z9;
		int z10;
		int z11;
		int z12;
		int z13;
		int z14;
		int z15;
		int z16;
		int z17;
		int t0;
		int t1;
		int t2;
		int t3;
		int t4;
		int t5;
		int t6;
		int t7;
		int t8;
		int t9;
		int t10;
		int t11;
		int t12;
		int t13;
		int t14;
		int t15;
		int t16;
		int t17;
		int t18;
		int t19;
		int t20;
		int t21;
		int t22;
		int t23;
		int t24;
		int t25;
		int t26;
		int t27;
		int t28;
		int t29;
		int t30;
		int t31;
		int t32;
		int t33;
		int t34;
		int t35;
		int t36;
		int t37;
		int t38;
		int t39;
		int t40;
		int t41;
		int t42;
		int t43;
		int t44;
		int t45;
		int t46;
		int t47;
		int t48;
		int t49;
		int t50;
		int t51;
		int t52;
		int t53;
		int t54;
		int t55;
		int t56;
		int t57;
		int t58;
		int t59;
		int t60;
		int t61;
		int t62;
		int t63;
		int t64;
		int t65;
		int t66;
		int t67;
		int s0;
		int s1;
		int s2;
		int s3;
		int s4;
		int s5;
		int s6;
		int s7;
		x0 = q_[7];
		x1 = q_[6];
		x2 = q_[5];
		x3 = q_[4];
		x4 = q_[3];
		x5 = q_[2];
		x6 = q_[1];
		x7 = q_[0];
		/*
		 * Top linear transformation.
		 */
		y14 = x3 ^ x5;
		y13 = x0 ^ x6;
		y9 = x0 ^ x3;
		y8 = x0 ^ x5;
		t0 = x1 ^ x2;
		y1 = t0 ^ x7;
		y4 = y1 ^ x3;
		y12 = y13 ^ y14;
		y2 = y1 ^ x0;
		y5 = y1 ^ x6;
		y3 = y5 ^ y8;
		t1 = x4 ^ y12;
		y15 = t1 ^ x5;
		y20 = t1 ^ x1;
		y6 = y15 ^ x7;
		y10 = y15 ^ t0;
		y11 = y20 ^ y9;
		y7 = x7 ^ y11;
		y17 = y10 ^ y11;
		y19 = y10 ^ y8;
		y16 = t0 ^ y11;
		y21 = y13 ^ y16;
		y18 = x0 ^ y16;
		/*
		 * Non-linear section.
		 */
		t2 = y12 & y15;
		t3 = y3 & y6;
		t4 = t3 ^ t2;
		t5 = y4 & x7;
		t6 = t5 ^ t2;
		t7 = y13 & y16;
		t8 = y5 & y1;
		t9 = t8 ^ t7;
		t10 = y2 & y7;
		t11 = t10 ^ t7;
		t12 = y9 & y11;
		t13 = y14 & y17;
		t14 = t13 ^ t12;
		t15 = y8 & y10;
		t16 = t15 ^ t12;
		t17 = t4 ^ t14;
		t18 = t6 ^ t16;
		t19 = t9 ^ t14;
		t20 = t11 ^ t16;
		t21 = t17 ^ y20;
		t22 = t18 ^ y19;
		t23 = t19 ^ y21;
		t24 = t20 ^ y18;
		t25 = t21 ^ t22;
		t26 = t21 & t23;
		t27 = t24 ^ t26;
		t28 = t25 & t27;
		t29 = t28 ^ t22;
		t30 = t23 ^ t24;
		t31 = t22 ^ t26;
		t32 = t31 & t30;
		t33 = t32 ^ t24;
		t34 = t23 ^ t33;
		t35 = t27 ^ t33;
		t36 = t24 & t35;
		t37 = t36 ^ t34;
		t38 = t27 ^ t36;
		t39 = t29 & t38;
		t40 = t25 ^ t39;
		t41 = t40 ^ t37;
		t42 = t29 ^ t33;
		t43 = t29 ^ t40;
		t44 = t33 ^ t37;
		t45 = t42 ^ t41;
		z0 = t44 & y15;
		z1 = t37 & y6;
		z2 = t33 & x7;
		z3 = t43 & y16;
		z4 = t40 & y1;
		z5 = t29 & y7;
		z6 = t42 & y11;
		z7 = t45 & y17;
		z8 = t41 & y10;
		z9 = t44 & y12;
		z10 = t37 & y3;
		z11 = t33 & y4;
		z12 = t43 & y13;
		z13 = t40 & y5;
		z14 = t29 & y2;
		z15 = t42 & y9;
		z16 = t45 & y14;
		z17 = t41 & y8;
		/*
		 * Bottom linear transformation.
		 */
		t46 = z15 ^ z16;
		t47 = z10 ^ z11;
		t48 = z5 ^ z13;
		t49 = z9 ^ z10;
		t50 = z2 ^ z12;
		t51 = z2 ^ z5;
		t52 = z7 ^ z8;
		t53 = z0 ^ z3;
		t54 = z6 ^ z7;
		t55 = z16 ^ z17;
		t56 = z12 ^ t48;
		t57 = t50 ^ t53;
		t58 = z4 ^ t46;
		t59 = z3 ^ t54;
		t60 = t46 ^ t57;
		t61 = z14 ^ t57;
		t62 = t52 ^ t58;
		t63 = t49 ^ t58;
		t64 = z4 ^ t59;
		t65 = t61 ^ t62;
		t66 = z1 ^ t63;
		s0 = t59 ^ t63;
		s6 = t56 ^ ~t62;
		s7 = t48 ^ ~t60;
		t67 = t64 ^ t65;
		s3 = t53 ^ t66;
		s4 = t51 ^ t66;
		s5 = t47 ^ t65;
		s1 = t64 ^ ~s3;
		s2 = t55 ^ ~t67;
		q_[7] = s0;
		q_[6] = s1;
		q_[5] = s2;
		q_[4] = s3;
		q_[3] = s4;
		q_[2] = s5;
		q_[1] = s6;
		q_[0] = s7;
	}

	private void ShiftRows32(uint[] q) {
		int[] q_ = ((int[])(object)q);
		int x;
		for (int i = 0; i < 8; i++) {
			x = q_[i];
			q_[i] = (x & 0x000000FF) | ((x & 0x0000FC00) >>> 2) | ((x & 0x00000300) << 6) | ((x & 0x00F00000) >>> 4) | ((x & 0x000F0000) << 4) | ((x & unchecked((int)0xC0000000)) >>> 6) | ((x & 0x3F000000) << 2);
		}
	}

	private void MixColumns32(uint[] q) {
		int[] q_ = ((int[])(object)q);
		int q0;
		int q1;
		int q2;
		int q3;
		int q4;
		int q5;
		int q6;
		int q7;
		int r0;
		int r1;
		int r2;
		int r3;
		int r4;
		int r5;
		int r6;
		int r7;
		q0 = q_[0];
		q1 = q_[1];
		q2 = q_[2];
		q3 = q_[3];
		q4 = q_[4];
		q5 = q_[5];
		q6 = q_[6];
		q7 = q_[7];
		r0 = (q0 >>> 8) | (q0 << 24);
		r1 = (q1 >>> 8) | (q1 << 24);
		r2 = (q2 >>> 8) | (q2 << 24);
		r3 = (q3 >>> 8) | (q3 << 24);
		r4 = (q4 >>> 8) | (q4 << 24);
		r5 = (q5 >>> 8) | (q5 << 24);
		r6 = (q6 >>> 8) | (q6 << 24);
		r7 = (q7 >>> 8) | (q7 << 24);
		q_[0] = q7 ^ r7 ^ r0 ^ Rotr16(q0 ^ r0);
		q_[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ Rotr16(q1 ^ r1);
		q_[2] = q1 ^ r1 ^ r2 ^ Rotr16(q2 ^ r2);
		q_[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ Rotr16(q3 ^ r3);
		q_[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ Rotr16(q4 ^ r4);
		q_[5] = q4 ^ r4 ^ r5 ^ Rotr16(q5 ^ r5);
		q_[6] = q5 ^ r5 ^ r6 ^ Rotr16(q6 ^ r6);
		q_[7] = q6 ^ r6 ^ r7 ^ Rotr16(q7 ^ r7);
	}

	private void AddRoundKey32(uint[] q, uint[] sk) {
		int[] q_ = ((int[])(object)q);
		int[] sk_ = ((int[])(object)sk);
		q_[0] ^= sk_[0];
		q_[1] ^= sk_[1];
		q_[2] ^= sk_[2];
		q_[3] ^= sk_[3];
		q_[4] ^= sk_[4];
		q_[5] ^= sk_[5];
		q_[6] ^= sk_[6];
		q_[7] ^= sk_[7];
	}

	private int Rotr16(int x) {
		return (x << 16) | (x >>> 16);
	}

	private void BrAesCt64Ortho(ulong[] q) {
		long[] q_ = ((long[])(object)q);
		Swapn(q_, 1, 0, 1);
		Swapn(q_, 1, 2, 3);
		Swapn(q_, 1, 4, 5);
		Swapn(q_, 1, 6, 7);
		Swapn(q_, 2, 0, 2);
		Swapn(q_, 2, 1, 3);
		Swapn(q_, 2, 4, 6);
		Swapn(q_, 2, 5, 7);
		Swapn(q_, 4, 0, 4);
		Swapn(q_, 4, 1, 5);
		Swapn(q_, 4, 2, 6);
		Swapn(q_, 4, 3, 7);
	}

	private void BrAesCtOrtho(uint[] q) {
		int[] q_ = ((int[])(object)q);
		Swapn32(q_, 1, 0, 1);
		Swapn32(q_, 1, 2, 3);
		Swapn32(q_, 1, 4, 5);
		Swapn32(q_, 1, 6, 7);
		Swapn32(q_, 2, 0, 2);
		Swapn32(q_, 2, 1, 3);
		Swapn32(q_, 2, 4, 6);
		Swapn32(q_, 2, 5, 7);
		Swapn32(q_, 4, 0, 4);
		Swapn32(q_, 4, 1, 5);
		Swapn32(q_, 4, 2, 6);
		Swapn32(q_, 4, 3, 7);
	}

	private void Swapn32(int[] q, int s, int pos1, int pos2) {
		int cl = 0;
		int ch = 0;
		switch (s) {
		case 1:
			cl = 0x55555555;
			ch = unchecked((int)0xAAAAAAAA);
			break;
		case 2:
			cl = 0x33333333;
			ch = unchecked((int)0xCCCCCCCC);
			break;
		case 4:
			cl = 0x0F0F0F0F;
			ch = unchecked((int)0xF0F0F0F0);
			break;
		}
		int a = q[pos1];
		int b = q[pos2];
		q[pos1] = (a & cl) | ((b & cl) << s);
		q[pos2] = ((a & ch) >>> s) | (b & ch);
	}

	private void Swapn(long[] q, int s, int pos1, int pos2) {
		long cl = 0;
		long ch = 0;
		switch (s) {
		case 1:
			cl = 0x5555555555555555L;
			ch = unchecked((long)0xAAAAAAAAAAAAAAAAUL);
			break;
		case 2:
			cl = 0x3333333333333333L;
			ch = unchecked((long)0xCCCCCCCCCCCCCCCCUL);
			break;
		case 4:
			cl = 0x0F0F0F0F0F0F0F0FL;
			ch = unchecked((long)0xF0F0F0F0F0F0F0F0UL);
			break;
		default:
			return;
		}
		long a = q[pos1];
		long b = q[pos2];
		q[pos1] = (a & cl) | ((b & cl) << s);
		q[pos2] = ((a & ch) >>> s) | (b & ch);
	}

	private void BrAesCt64BitsliceSbox(ulong[] q) {
		long[] q_ = ((long[])(object)q);
		/*
		 * This S-box implementation is a straightforward translation of
		 * the circuit described by Boyar and Peralta in "A new
		 * combinational logic minimization technique with applications
		 * to cryptology" (https://eprint.iacr.org/2009/191.pdf).
		 *
		 * Note that variables x* (input) and s* (output) are numbered
		 * in "reverse" order (x0 is the high bit, x7 is the low bit).
		 */
		long x0;
		long x1;
		long x2;
		long x3;
		long x4;
		long x5;
		long x6;
		long x7;
		long y1;
		long y2;
		long y3;
		long y4;
		long y5;
		long y6;
		long y7;
		long y8;
		long y9;
		long y10;
		long y11;
		long y12;
		long y13;
		long y14;
		long y15;
		long y16;
		long y17;
		long y18;
		long y19;
		long y20;
		long y21;
		long z0;
		long z1;
		long z2;
		long z3;
		long z4;
		long z5;
		long z6;
		long z7;
		long z8;
		long z9;
		long z10;
		long z11;
		long z12;
		long z13;
		long z14;
		long z15;
		long z16;
		long z17;
		long t0;
		long t1;
		long t2;
		long t3;
		long t4;
		long t5;
		long t6;
		long t7;
		long t8;
		long t9;
		long t10;
		long t11;
		long t12;
		long t13;
		long t14;
		long t15;
		long t16;
		long t17;
		long t18;
		long t19;
		long t20;
		long t21;
		long t22;
		long t23;
		long t24;
		long t25;
		long t26;
		long t27;
		long t28;
		long t29;
		long t30;
		long t31;
		long t32;
		long t33;
		long t34;
		long t35;
		long t36;
		long t37;
		long t38;
		long t39;
		long t40;
		long t41;
		long t42;
		long t43;
		long t44;
		long t45;
		long t46;
		long t47;
		long t48;
		long t49;
		long t50;
		long t51;
		long t52;
		long t53;
		long t54;
		long t55;
		long t56;
		long t57;
		long t58;
		long t59;
		long t60;
		long t61;
		long t62;
		long t63;
		long t64;
		long t65;
		long t66;
		long t67;
		long s0;
		long s1;
		long s2;
		long s3;
		long s4;
		long s5;
		long s6;
		long s7;
		x0 = q_[7];
		x1 = q_[6];
		x2 = q_[5];
		x3 = q_[4];
		x4 = q_[3];
		x5 = q_[2];
		x6 = q_[1];
		x7 = q_[0];
		/*
		 * Top linear transformation.
		 */
		y14 = x3 ^ x5;
		y13 = x0 ^ x6;
		y9 = x0 ^ x3;
		y8 = x0 ^ x5;
		t0 = x1 ^ x2;
		y1 = t0 ^ x7;
		y4 = y1 ^ x3;
		y12 = y13 ^ y14;
		y2 = y1 ^ x0;
		y5 = y1 ^ x6;
		y3 = y5 ^ y8;
		t1 = x4 ^ y12;
		y15 = t1 ^ x5;
		y20 = t1 ^ x1;
		y6 = y15 ^ x7;
		y10 = y15 ^ t0;
		y11 = y20 ^ y9;
		y7 = x7 ^ y11;
		y17 = y10 ^ y11;
		y19 = y10 ^ y8;
		y16 = t0 ^ y11;
		y21 = y13 ^ y16;
		y18 = x0 ^ y16;
		/*
		 * Non-linear section.
		 */
		t2 = y12 & y15;
		t3 = y3 & y6;
		t4 = t3 ^ t2;
		t5 = y4 & x7;
		t6 = t5 ^ t2;
		t7 = y13 & y16;
		t8 = y5 & y1;
		t9 = t8 ^ t7;
		t10 = y2 & y7;
		t11 = t10 ^ t7;
		t12 = y9 & y11;
		t13 = y14 & y17;
		t14 = t13 ^ t12;
		t15 = y8 & y10;
		t16 = t15 ^ t12;
		t17 = t4 ^ t14;
		t18 = t6 ^ t16;
		t19 = t9 ^ t14;
		t20 = t11 ^ t16;
		t21 = t17 ^ y20;
		t22 = t18 ^ y19;
		t23 = t19 ^ y21;
		t24 = t20 ^ y18;
		t25 = t21 ^ t22;
		t26 = t21 & t23;
		t27 = t24 ^ t26;
		t28 = t25 & t27;
		t29 = t28 ^ t22;
		t30 = t23 ^ t24;
		t31 = t22 ^ t26;
		t32 = t31 & t30;
		t33 = t32 ^ t24;
		t34 = t23 ^ t33;
		t35 = t27 ^ t33;
		t36 = t24 & t35;
		t37 = t36 ^ t34;
		t38 = t27 ^ t36;
		t39 = t29 & t38;
		t40 = t25 ^ t39;
		t41 = t40 ^ t37;
		t42 = t29 ^ t33;
		t43 = t29 ^ t40;
		t44 = t33 ^ t37;
		t45 = t42 ^ t41;
		z0 = t44 & y15;
		z1 = t37 & y6;
		z2 = t33 & x7;
		z3 = t43 & y16;
		z4 = t40 & y1;
		z5 = t29 & y7;
		z6 = t42 & y11;
		z7 = t45 & y17;
		z8 = t41 & y10;
		z9 = t44 & y12;
		z10 = t37 & y3;
		z11 = t33 & y4;
		z12 = t43 & y13;
		z13 = t40 & y5;
		z14 = t29 & y2;
		z15 = t42 & y9;
		z16 = t45 & y14;
		z17 = t41 & y8;
		/*
		 * Bottom linear transformation.
		 */
		t46 = z15 ^ z16;
		t47 = z10 ^ z11;
		t48 = z5 ^ z13;
		t49 = z9 ^ z10;
		t50 = z2 ^ z12;
		t51 = z2 ^ z5;
		t52 = z7 ^ z8;
		t53 = z0 ^ z3;
		t54 = z6 ^ z7;
		t55 = z16 ^ z17;
		t56 = z12 ^ t48;
		t57 = t50 ^ t53;
		t58 = z4 ^ t46;
		t59 = z3 ^ t54;
		t60 = t46 ^ t57;
		t61 = z14 ^ t57;
		t62 = t52 ^ t58;
		t63 = t49 ^ t58;
		t64 = z4 ^ t59;
		t65 = t61 ^ t62;
		t66 = z1 ^ t63;
		s0 = t59 ^ t63;
		s6 = t56 ^ ~t62;
		s7 = t48 ^ ~t60;
		t67 = t64 ^ t65;
		s3 = t53 ^ t66;
		s4 = t51 ^ t66;
		s5 = t47 ^ t65;
		s1 = t64 ^ ~s3;
		s2 = t55 ^ ~t67;
		q_[7] = s0;
		q_[6] = s1;
		q_[5] = s2;
		q_[4] = s3;
		q_[3] = s4;
		q_[2] = s5;
		q_[1] = s6;
		q_[0] = s7;
	}

	private void ShiftRows(ulong[] q) {
		long[] q_ = ((long[])(object)q);
		long x;
		for (int i = 0; i < q_.Length; i++) {
			x = q_[i];
			q_[i] = (x & 0x000000000000FFFFL) | ((x & 0x00000000FFF00000L) >>> 4) | ((x & 0x00000000000F0000L) << 12) | ((x & 0x0000FF0000000000L) >>> 8) | ((x & 0x000000FF00000000L) << 8) | ((x & unchecked((long)0xF000000000000000UL)) >>> 12) | ((x & 0x0FFF000000000000L) << 4);
		}
	}

	private void MixColumns(ulong[] q) {
		long[] q_ = ((long[])(object)q);
		long q0;
		long q1;
		long q2;
		long q3;
		long q4;
		long q5;
		long q6;
		long q7;
		long r0;
		long r1;
		long r2;
		long r3;
		long r4;
		long r5;
		long r6;
		long r7;
		q0 = q_[0];
		q1 = q_[1];
		q2 = q_[2];
		q3 = q_[3];
		q4 = q_[4];
		q5 = q_[5];
		q6 = q_[6];
		q7 = q_[7];
		r0 = (q0 >>> 16) | (q0 << 48);
		r1 = (q1 >>> 16) | (q1 << 48);
		r2 = (q2 >>> 16) | (q2 << 48);
		r3 = (q3 >>> 16) | (q3 << 48);
		r4 = (q4 >>> 16) | (q4 << 48);
		r5 = (q5 >>> 16) | (q5 << 48);
		r6 = (q6 >>> 16) | (q6 << 48);
		r7 = (q7 >>> 16) | (q7 << 48);
		q_[0] = q7 ^ r7 ^ r0 ^ Rotr32(q0 ^ r0);
		q_[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ Rotr32(q1 ^ r1);
		q_[2] = q1 ^ r1 ^ r2 ^ Rotr32(q2 ^ r2);
		q_[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ Rotr32(q3 ^ r3);
		q_[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ Rotr32(q4 ^ r4);
		q_[5] = q4 ^ r4 ^ r5 ^ Rotr32(q5 ^ r5);
		q_[6] = q5 ^ r5 ^ r6 ^ Rotr32(q6 ^ r6);
		q_[7] = q6 ^ r6 ^ r7 ^ Rotr32(q7 ^ r7);
	}

	private long Rotr32(long x) {
		return (x << 32) | (x >>> 32);
	}

	private void AddRoundKey(ulong[] q, ulong[] sk) {
		long[] q_ = ((long[])(object)q);
		long[] sk_ = ((long[])(object)sk);
		q_[0] ^= sk_[0];
		q_[1] ^= sk_[1];
		q_[2] ^= sk_[2];
		q_[3] ^= sk_[3];
		q_[4] ^= sk_[4];
		q_[5] ^= sk_[5];
		q_[6] ^= sk_[6];
		q_[7] ^= sk_[7];
	}

	private void BrAesCt64InterleaveOut(uint[] w, ulong[] q, int pos) {
		int[] w_ = ((int[])(object)w);
		long[] q_ = ((long[])(object)q);
		long x0;
		long x1;
		long x2;
		long x3;
		x0 = q_[pos] & 0x00FF00FF00FF00FFL;
		x1 = q_[pos + 4] & 0x00FF00FF00FF00FFL;
		x2 = (q_[pos] >>> 8) & 0x00FF00FF00FF00FFL;
		x3 = (q_[pos + 4] >>> 8) & 0x00FF00FF00FF00FFL;
		x0 |= (x0 >>> 8);
		x1 |= (x1 >>> 8);
		x2 |= (x2 >>> 8);
		x3 |= (x3 >>> 8);
		x0 &= 0x0000FFFF0000FFFFL;
		x1 &= 0x0000FFFF0000FFFFL;
		x2 &= 0x0000FFFF0000FFFFL;
		x3 &= 0x0000FFFF0000FFFFL;
		pos <<= 2;
		w_[pos] = (int)(x0 | (x0 >>> 16));
		w_[pos + 1] = (int)(x1 | (x1 >>> 16));
		w_[pos + 2] = (int)(x2 | (x2 >>> 16));
		w_[pos + 3] = (int)(x3 | (x3 >>> 16));
	}

	protected static void Xor(byte[] x, int xOff, byte[] y, int yOff, byte[] z, int zOff, int zLen) {
		for (int i = 0; i < zLen; i++) {
			z[zOff + i] = (byte)((sbyte)x[xOff + i] ^ (sbyte)y[yOff + i]);
		}
	}
}
