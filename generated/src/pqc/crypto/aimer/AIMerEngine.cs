namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class AIMerEngine {
	private const byte HASH_PREFIX_0 = 0;

	private const byte HASH_PREFIX_1 = 1;

	private const byte HASH_PREFIX_2 = 2;

	private const byte HASH_PREFIX_3 = 3;

	private const byte HASH_PREFIX_4 = 4;

	private const byte HASH_PREFIX_5 = 5;

	private readonly int AIM2_NUM_WORDS_FIELD;

	private readonly int AIM2_NUM_BYTES_FIELD;

	private readonly int AIM2_NUM_INPUT_SBOX;

	private readonly int AIM2_NUM_BITS_FIELD;

	private readonly int AIM2_IV_SIZE;

	private readonly int AIMER_COMMIT_SIZE;

	private readonly int shakeBitStrength;

	private readonly int L;

	private readonly int T;

	private readonly int N;

	private readonly int logN;

	private readonly int seedSize;

	private readonly int saltSize;

	private readonly int logNMask;

	// AIM2 constants (GF elements)
	private readonly long[][] aim2_constants;

	private readonly long[][] aim2_e1_power_matrix;

	private readonly long[][] aim2_e2_power_matrix;

	private readonly Field @field;

	public AIMerEngine(AIMerParameters @params) {
		AIM2_NUM_WORDS_FIELD = @params.Aim2NumWordsField;
		AIM2_NUM_BYTES_FIELD = @params.Aim2NumBytesField;
		AIM2_NUM_INPUT_SBOX = @params.Aim2NumInputSbox;
		AIM2_NUM_BITS_FIELD = @params.Aim2NumBitsField;
		AIM2_IV_SIZE = @params.Aim2IVSize;
		AIMER_COMMIT_SIZE = @params.AimerCommitSize;
		aim2_constants = @params.aim2_constants;
		aim2_e1_power_matrix = @params.aim2_e1_power_matrix;
		aim2_e2_power_matrix = @params.aim2_e2_power_matrix;
		L = @params.AimerL;
		T = @params.AimerT;
		N = @params.AimerN;
		logN = @params.AimerLogN;
		logNMask = (1 << logN) - 1;
		seedSize = @params.AimerSeedSize;
		saltSize = @params.AimerSaltSize;
		switch (AIM2_NUM_WORDS_FIELD) {
		case 2:
			@field = new Field128();
			shakeBitStrength = 128;
			break;
		case 3:
			@field = new Field192();
			shakeBitStrength = 256;
			break;
		case 4:
			@field = new Field256();
			shakeBitStrength = 256;
			break;
		default:
			throw new System.ArgumentException("invalid AIM2_NUM_WORDS_FIELD");
		}
	}

	public virtual void Generate_matrices_L_and_U(long[][][] matrix_L, long[][][] matrix_U, long[] vector_b, byte[] iv) {
		byte[] buf = new byte[AIM2_NUM_BYTES_FIELD];
		ShakeDigest shake = new ShakeDigest(shakeBitStrength);
		long[] temp = new long[AIM2_NUM_WORDS_FIELD];
		shake.BlockUpdate(iv, 0, AIM2_IV_SIZE);
		for (int num = 0; num < AIM2_NUM_INPUT_SBOX; num++) {
			for (int row = 0; row < AIM2_NUM_BITS_FIELD; row++) {
				shake.Output(buf, 0, AIM2_NUM_BYTES_FIELD);
				Pack.LittleEndianToLong(buf, 0, temp);
				int wordIndex = row >>> 6;
				int bitInWord = row & 63;
				long ormask = 1L << bitInWord;
				long lmask = -1L << bitInWord;
				long umask = ~lmask;
				for (int col_word = 0; col_word < wordIndex; col_word++) {
					// L is zero, U is full
					matrix_L[num][row][col_word] = 0;
					matrix_U[num][row][col_word] = temp[col_word];
				}
				matrix_L[num][row][wordIndex] = (temp[wordIndex] & lmask) | ormask;
				matrix_U[num][row][wordIndex] = (temp[wordIndex] & umask) | ormask;
				for (int col_word = wordIndex + 1; col_word < AIM2_NUM_WORDS_FIELD; col_word++) {
					// L is full, U is zero
					matrix_L[num][row][col_word] = temp[col_word];
					matrix_U[num][row][col_word] = 0;
				}
			}
		}
		// Generate vector_b
		shake.Output(buf, 0, AIM2_NUM_BYTES_FIELD);
		Pack.LittleEndianToLong(buf, 0, vector_b);
		shake.Reset();
	}

	/// <summary>
	/// inverse Mersenne S-box with e3 = 7
	/// (2 ^ 7 - 1) ^ (-1) mod (2 ^ 256 - 1)
	/// = 0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76ed
	/// ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e d
	/// </summary>
	public virtual void GF_exp_invmer_e_3(long[] @out, long[] @in) {
		long[] t1 = new long[AIM2_NUM_WORDS_FIELD];
		long[] table_6 = new long[AIM2_NUM_WORDS_FIELD];
		long[] table_7 = new long[AIM2_NUM_WORDS_FIELD];
		long[] table_b = new long[AIM2_NUM_WORDS_FIELD];
		long[] table_d = new long[AIM2_NUM_WORDS_FIELD];
		// t1 = in ^ 3
		@field.GF_sqr_s(table_d, @in);
		@field.GF_mul_s(t1, table_d, @in);
		// table_6 = in ^ 6
		@field.GF_sqr_s(table_6, t1);
		// table_7 = in ^ 7
		@field.GF_mul_s(table_7, table_6, @in);
		// table_b = in ^ 11
		@field.GF_sqr_s(table_b, table_d);
		@field.GF_mul_s(table_b, table_7, table_b);
		// table_d = in ^ 13
		@field.GF_mul_s(table_d, table_b, table_d);
		// t1 = in ^ 0xdd
		@field.GF_sqr_s(t1, table_d);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_mul_s(t1, t1, table_d);
		// t1 = in ^ 0xdd b
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_mul_s(t1, t1, table_b);
		// t1 = in ^ 0xddb b
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_mul_s(t1, t1, table_b);
		// t1 = in ^ 0xddbb 7
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_mul_s(t1, t1, table_7);
		// t1 = in ^ 0xddbb7 6
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_mul_s(t1, t1, table_6);
		// table_7 = in ^ 0xddbb76 e
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_mul_s(t1, t1, table_7);
		@field.GF_sqr_s(table_7, t1);
		// t1 = in ^ 0xddbb76e ddbb76e
		@field.GF_sqr_s(t1, table_7);
		for (int i = 1; i < 28; i++) {
			@field.GF_sqr_s(t1, t1);
		}
		@field.GF_mul_s(t1, t1, table_7);
		//block 0: t1 = in ^ 0xddbb76eddbb76e ddbb76e
		//block 1: t1 = in ^ 0xddbb76eddbb76eddbb76e ddbb76e
		//block 2: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76e ddbb76e
		//block 3: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
		//block 4: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
		//block 5: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
		//block 6: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
		for (int block = 0; block < 7; block++) {
			for (int i = 0; i < 28; i++) {
				@field.GF_sqr_s(t1, t1);
			}
			@field.GF_mul_s(t1, t1, table_7);
		}
		// out = in ^ (0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e d)
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_sqr_s(t1, t1);
		@field.GF_mul_s(@out, t1, table_d);
	}

	public virtual void GF_transposed_matmul(long[] c, long[] a, long[][] b) {
		Transposed_matmul(c, a, b, false);
	}

	/// <summary>
	/// Transposed GF(2)-linear matrix-vector product: c = sum over set bits i of a, of row b[i].
	/// Constant-time in the bits of <c>a</c> (mask-select, no data-dependent branch) because <c>a</c>
	/// carries secret MPC shares. The per-word accumulators stay in registers across the whole bit scan
	/// and the result is stored once at the end; specialised per field width to keep them scalar.
	/// </summary>
	private void Transposed_matmul(long[] c, long[] a, long[][] b, bool add) {
		switch (AIM2_NUM_WORDS_FIELD) {
		case 2:
			Matmul2(c, a, b, add);
			break;
		case 3:
			Matmul3(c, a, b, add);
			break;
		default:
			Matmul4(c, a, b, add);
			break;
		}
	}

	private static void Matmul2(long[] c, long[] a, long[][] b, bool add) {
		long t0 = 0L;
		long t1 = 0L;
		int bIndex = 0;
		for (int i = 0; i < 2; i++) {
			long index = a[i];
			for (int bit = 0; bit < 64; bit++) {
				long mask = -(index & 1L);
				long[] row = b[bIndex++];
				t0 ^= row[0] & mask;
				t1 ^= row[1] & mask;
				index >>>= 1;
			}
		}
		if (add) {
			c[0] ^= t0;
			c[1] ^= t1;
		}
		else {
			c[0] = t0;
			c[1] = t1;
		}
	}

	private static void Matmul3(long[] c, long[] a, long[][] b, bool add) {
		long t0 = 0L;
		long t1 = 0L;
		long t2 = 0L;
		int bIndex = 0;
		for (int i = 0; i < 3; i++) {
			long index = a[i];
			for (int bit = 0; bit < 64; bit++) {
				long mask = -(index & 1L);
				long[] row = b[bIndex++];
				t0 ^= row[0] & mask;
				t1 ^= row[1] & mask;
				t2 ^= row[2] & mask;
				index >>>= 1;
			}
		}
		if (add) {
			c[0] ^= t0;
			c[1] ^= t1;
			c[2] ^= t2;
		}
		else {
			c[0] = t0;
			c[1] = t1;
			c[2] = t2;
		}
	}

	private static void Matmul4(long[] c, long[] a, long[][] b, bool add) {
		long t0 = 0L;
		long t1 = 0L;
		long t2 = 0L;
		long t3 = 0L;
		int bIndex = 0;
		for (int i = 0; i < 4; i++) {
			long index = a[i];
			for (int bit = 0; bit < 64; bit++) {
				long mask = -(index & 1L);
				long[] row = b[bIndex++];
				t0 ^= row[0] & mask;
				t1 ^= row[1] & mask;
				t2 ^= row[2] & mask;
				t3 ^= row[3] & mask;
				index >>>= 1;
			}
		}
		if (add) {
			c[0] ^= t0;
			c[1] ^= t1;
			c[2] ^= t2;
			c[3] ^= t3;
		}
		else {
			c[0] = t0;
			c[1] = t1;
			c[2] = t2;
			c[3] = t3;
		}
	}

	public virtual void Aim2(byte[] ct, byte[] pt, byte[] iv) {
		long[][][] matrix_L = Arrays.New<long>(AIM2_NUM_INPUT_SBOX, AIM2_NUM_BITS_FIELD, AIM2_NUM_WORDS_FIELD);
		long[][][] matrix_U = Arrays.New<long>(AIM2_NUM_INPUT_SBOX, AIM2_NUM_BITS_FIELD, AIM2_NUM_WORDS_FIELD);
		long[] vector_b = new long[AIM2_NUM_WORDS_FIELD];
		long[][] state = Arrays.New<long>(AIM2_NUM_INPUT_SBOX, AIM2_NUM_WORDS_FIELD);
		long[] pt_GF = new long[AIM2_NUM_WORDS_FIELD];
		long[] ct_GF = new long[AIM2_NUM_WORDS_FIELD];
		Pack.LittleEndianToLong(pt, 0, pt_GF);
		// Generate random matrices L, U and vector b
		Generate_matrices_L_and_U(matrix_L, matrix_U, vector_b, iv);
		// Linear component: constant addition
		for (int i = 0; i < AIM2_NUM_INPUT_SBOX; i++) {
			Nat.Xor64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(pt_GF), (ulong[])(object)(aim2_constants[i]), (ulong[])(object)(state[i]));
		}
		// Non-linear component: inverse Mersenne S-box
		@field.GF_exp_invmer_e_1(state[0], state[0]);
		@field.GF_exp_invmer_e_2(state[1], state[1]);
		if (AIM2_NUM_WORDS_FIELD == 4) {
			GF_exp_invmer_e_3(state[2], state[2]);
		}
		// Linear component: affine layer
		for (int i = 0; i < AIM2_NUM_INPUT_SBOX; i++) {
			GF_transposed_matmul(state[i], state[i], matrix_U[i]);
			GF_transposed_matmul(state[i], state[i], matrix_L[i]);
		}
		for (int i = 1; i < AIM2_NUM_INPUT_SBOX; i++) {
			Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(state[i]), (ulong[])(object)(state[0]));
		}
		Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(vector_b), (ulong[])(object)(state[0]));
		// Non-linear component: Mersenne S-box
		@field.GF_exp_mer_e_star(state[0], state[0]);
		// Linear component: feed-forward
		Nat.Xor64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(state[0]), (ulong[])(object)(pt_GF), (ulong[])(object)(ct_GF));
		Pack.LongToLittleEndian(ct_GF, ct, 0);
	}

	/// <summary>Expand trees for parallel repetitions</summary>
	/// <param name="salt">The salt used for hashing</param>
	/// <remarks>
	/// Example of tree for [N = 8]
	/// x
	/// d = 0: 1
	/// d = 1: 2         3
	/// d = 2: 4   5     6     7
	/// d = 3: 8 9 10 11 12 13 14 15
	/// </remarks>
	public virtual void ExpandTrees(byte[][][] nodes, byte[] salt, ShakeDigest ctx, ShakeDigest ctxPre) {
		ctxPre.Update(HASH_PREFIX_4);
		ctxPre.BlockUpdate(salt, 0, salt.Length);
		for (int rep = 0; rep < T; rep++) {
			for (int index = 1; index < N; index++) {
				// Clone base context and update with buffer
				ctx.Reset(ctxPre);
				ctx.Update((byte)rep);
				ctx.Update((byte)index);
				ctx.BlockUpdate(nodes[rep][index - 1], 0, seedSize);
				ctx.Output(nodes[rep][2 * index - 1], 0, seedSize);
				ctx.Output(nodes[rep][2 * index], 0, seedSize);
			}
		}
	}

	public virtual void Aim2_sbox_outputs(long[][] sboxOutputs, long[] pt) {
		// Linear component: constant addition
		for (int i = 0; i < AIM2_NUM_INPUT_SBOX; i++) {
			Nat.Xor64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(pt), (ulong[])(object)(aim2_constants[i]), (ulong[])(object)(sboxOutputs[i]));
		}
		// Non-linear component: inverse Mersenne S-box
		@field.GF_exp_invmer_e_1(sboxOutputs[0], sboxOutputs[0]);
		@field.GF_exp_invmer_e_2(sboxOutputs[1], sboxOutputs[1]);
		// For L=3 (aimer256f and aimer256s)
		if (AIM2_NUM_INPUT_SBOX == 3) {
			GF_exp_invmer_e_3(sboxOutputs[2], sboxOutputs[2]);
		}
	}

	/// <summary>
	/// c += sum_i a[i] * b[i]
	/// Transposed matrix multiplication with accumulation
	/// </summary>
	public virtual void GF_transposed_matmul_add(long[] c, long[] a, long[][] b) {
		Transposed_matmul(c, a, b, true);
	}

	/// <summary>
	/// AIM2 MPC computation for a single party
	/// Computes: z = x * pt for the MPC check equation
	/// </summary>
	/// <remarks>
	/// Equation: pt + c = t^{2^e - 1}
	/// Which becomes: t^{2^e} + t * c = t * pt
	/// So: z = x * pt (where x = t)
	/// </remarks>
	internal virtual void Aim2_mpc(MultChk mult_chk, long[][][] matrix_A, long[] ct_GF) {
		if (AIM2_NUM_WORDS_FIELD != 4) {
			// First S-box (e1 = 49)
			// z0 = x0 * pt = x0 * constant0 + x0 * (precomputed power matrix)
			@field.GF_mul_s(mult_chk.zShares[0], mult_chk.xShares[0], aim2_constants[0]);
			GF_transposed_matmul_add(mult_chk.zShares[0], mult_chk.xShares[0], aim2_e1_power_matrix);
		}
		else {
			// pt + c = t ^ {2 ^ e - 1}
			// --> t ^ {2 ^ e} + t * c = t * pt
			// --> z = x * pt
			@field.GF_sqr_s(mult_chk.zShares[0], mult_chk.xShares[0]);
			for (int i = 1; i < 11; i++) {
				@field.GF_sqr_s(mult_chk.zShares[0], mult_chk.zShares[0]);
			}
			@field.GF_mul_add_s(mult_chk.zShares[0], mult_chk.xShares[0], aim2_constants[0]);
		}
		GF_transposed_matmul_add(mult_chk.xShares[L], mult_chk.xShares[0], matrix_A[0]);
		// Second S‑box (e2 = 141)
		@field.GF_mul_s(mult_chk.zShares[1], mult_chk.xShares[1], aim2_constants[1]);
		GF_transposed_matmul_add(mult_chk.zShares[1], mult_chk.xShares[1], aim2_e2_power_matrix);
		GF_transposed_matmul_add(mult_chk.xShares[L], mult_chk.xShares[1], matrix_A[1]);
		// Third S‑box (e3 = 7)
		@field.GF_sqr_s(mult_chk.zShares[2], mult_chk.xShares[2]);
		if (AIM2_NUM_WORDS_FIELD == 3) {
			@field.GF_sqr_s(mult_chk.zShares[L], mult_chk.zShares[L]);
			@field.GF_sqr_s(mult_chk.zShares[L], mult_chk.zShares[L]);
		}
		else if (AIM2_NUM_WORDS_FIELD == 4) {
			@field.GF_sqr_s(mult_chk.zShares[2], mult_chk.zShares[2]);
			@field.GF_sqr_s(mult_chk.zShares[2], mult_chk.zShares[2]);
			@field.GF_sqr_s(mult_chk.zShares[2], mult_chk.zShares[2]);
			@field.GF_sqr_s(mult_chk.zShares[2], mult_chk.zShares[2]);
			@field.GF_sqr_s(mult_chk.zShares[2], mult_chk.zShares[2]);
			@field.GF_sqr_s(mult_chk.zShares[2], mult_chk.zShares[2]);
			@field.GF_mul_add_s(mult_chk.zShares[2], mult_chk.xShares[2], aim2_constants[2]);
			GF_transposed_matmul_add(mult_chk.xShares[L], mult_chk.xShares[2], matrix_A[2]);
			// x ^ {2 ^ e - 1} = pt + ct
			// --> x ^ {2 ^ e} + x * ct = x * pt
			// --> z = x * pt
			@field.GF_sqr_s(mult_chk.zShares[L], mult_chk.xShares[L]);
		}
		@field.GF_sqr_s(mult_chk.zShares[L], mult_chk.zShares[L]);
		@field.GF_sqr_s(mult_chk.zShares[L], mult_chk.zShares[L]);
		// Add xL * ct
		@field.GF_mul_add_s(mult_chk.zShares[L], mult_chk.xShares[L], ct_GF);
	}

	/// <summary>committing to the seeds and the execution views of the parties</summary>
	internal virtual void Run_phase_1(AIMerSignature signature, byte[][][] commits, byte[][][] nodes, MultChk[][] mult_chk, long[][][][] alpha_v_shares, byte[] sk, byte[] m, int mlen, AIMerParameters @params, SecureRandom random) {
		long[] pt_GF = new long[AIM2_NUM_WORDS_FIELD];
		long[] ct_GF = new long[AIM2_NUM_WORDS_FIELD];
		long[][] sbox_outputs = Arrays.New<long>(L, AIM2_NUM_WORDS_FIELD);
		byte[] mu = new byte[AIMER_COMMIT_SIZE];
		byte[] iv = new byte[AIM2_IV_SIZE];
		byte[] randomBytes = new byte[@params.SecurityBytes];
		long[][][] matrix_A = Arrays.New<long>(L, AIM2_NUM_BITS_FIELD, AIM2_NUM_WORDS_FIELD);
		long[] vector_b = new long[AIM2_NUM_WORDS_FIELD];
		Tape tape = new Tape(@params);
		long[] delta_pt_share = new long[AIM2_NUM_WORDS_FIELD];
		long[][] delta_t_shares = Arrays.New<long>(L, AIM2_NUM_WORDS_FIELD);
		long[] delta_a_share = new long[AIM2_NUM_WORDS_FIELD];
		long[] delta_c_share = new long[AIM2_NUM_WORDS_FIELD];
		ShakeDigest hashCtx = new ShakeDigest(shakeBitStrength);
		ShakeDigest ctx_precom = new ShakeDigest(shakeBitStrength);
		Pack.LittleEndianToLong(sk, 0, pt_GF);
		Pack.LittleEndianToLong(sk, AIM2_NUM_BYTES_FIELD + AIM2_IV_SIZE, ct_GF);
		JavaSystem.Arraycopy(sk, AIM2_IV_SIZE, iv, 0, iv.Length);
		// Message pre-hashing
		hashCtx.Update(HASH_PREFIX_0);
		hashCtx.BlockUpdate(sk, AIM2_NUM_BYTES_FIELD, AIM2_IV_SIZE + AIM2_NUM_BYTES_FIELD);
		hashCtx.BlockUpdate(m, 0, mlen);
		hashCtx.Output(mu, 0, mu.Length);
		// compute first L sboxes' outputs
		Aim2_sbox_outputs(sbox_outputs, pt_GF);
		// derive the binary matrix and the vector from the initial vector
		Generate_matrix_LU(matrix_A, vector_b, iv);
		// Generate per-signature randomness
		random.NextBytes(randomBytes);
		// Generate salt
		hashCtx.Reset();
		hashCtx.Update(HASH_PREFIX_3);
		hashCtx.BlockUpdate(sk, 0, AIM2_NUM_BYTES_FIELD);
		// First 16 bytes (pt)
		hashCtx.BlockUpdate(mu, 0, mu.Length);
		hashCtx.BlockUpdate(randomBytes, 0, randomBytes.Length);
		hashCtx.Output(signature.salt, 0, signature.salt.Length);
		// Generate root seeds and expand seed trees
		for (int rep = 0; rep < T; rep++) {
			hashCtx.Output(nodes[rep][0], 0, seedSize);
		}
		ExpandTrees(nodes, signature.salt, hashCtx, ctx_precom);
		// Hash instance for h_1
		hashCtx.Reset();
		hashCtx.Update(HASH_PREFIX_1);
		hashCtx.BlockUpdate(mu, 0, mu.Length);
		hashCtx.BlockUpdate(signature.salt, 0, signature.salt.Length);
		ctx_precom.Reset();
		ctx_precom.Update(HASH_PREFIX_5);
		ctx_precom.BlockUpdate(signature.salt, 0, signature.salt.Length);
		// Process each repetition
		for (int rep = 0; rep < T; rep++) {
			global::Org.BouncyCastle.Utilities.Arrays.Fill((ulong[])(object)(delta_pt_share), unchecked((ulong)(0L)));
			global::Org.BouncyCastle.Utilities.Arrays.Fill((ulong[])(object)(delta_a_share), unchecked((ulong)(0L)));
			global::Org.BouncyCastle.Utilities.Arrays.Fill((ulong[])(object)(delta_c_share), unchecked((ulong)(0L)));
			for (int i = 0; i < L; i++) {
				global::Org.BouncyCastle.Utilities.Arrays.Fill((ulong[])(object)(delta_t_shares[i]), unchecked((ulong)(0L)));
			}
			for (int party = 0; party < N; party++) {
				byte[] seed = nodes[rep][party + N - 1];
				// generate execution views and commitments
				Commit_and_expand_tape(tape, commits[rep][party], ctx_precom, seed, rep, party);
				hashCtx.BlockUpdate(commits[rep][party], 0, commits[rep][party].Length);
				// compute offsets
				Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(tape.ptShare), (ulong[])(object)(delta_pt_share));
				for (int i = 0; i < L; i++) {
					Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(tape.tShares[i]), (ulong[])(object)(delta_t_shares[i]));
				}
				Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(tape.aShare), (ulong[])(object)(delta_a_share));
				Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(tape.cShare), (ulong[])(object)(delta_c_share));
				// adjust the last share and prepare the proof and h_1
				if (party == N - 1) {
					Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(pt_GF), (ulong[])(object)(delta_pt_share));
					Pack.LongToLittleEndian(delta_pt_share, signature.proofs[rep].deltaPtBytes, 0);
					Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(delta_pt_share), (ulong[])(object)(tape.ptShare));
					for (int i = 0; i < L; i++) {
						Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(sbox_outputs[i]), (ulong[])(object)(delta_t_shares[i]));
						Pack.LongToLittleEndian(delta_t_shares[i], signature.proofs[rep].deltaTsBytes[i], 0);
						Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(delta_t_shares[i]), (ulong[])(object)(tape.tShares[i]));
					}
					@field.GF_mul_add_s(delta_c_share, pt_GF, delta_a_share);
					Pack.LongToLittleEndian(delta_c_share, signature.proofs[rep].deltaCBytes, 0);
					Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(delta_c_share), (ulong[])(object)(tape.cShare));
					JavaSystem.Arraycopy(vector_b, 0, mult_chk[rep][party].xShares[L], 0, AIM2_NUM_WORDS_FIELD);
				}
				JavaSystem.Arraycopy(tape.ptShare, 0, mult_chk[rep][party].ptShare, 0, AIM2_NUM_WORDS_FIELD);
				for (int i = 0; i < L; i++) {
					JavaSystem.Arraycopy(tape.tShares[i], 0, mult_chk[rep][party].xShares[i], 0, AIM2_NUM_WORDS_FIELD);
				}
				JavaSystem.Arraycopy(tape.aShare, 0, alpha_v_shares[rep][0][party], 0, AIM2_NUM_WORDS_FIELD);
				JavaSystem.Arraycopy(tape.cShare, 0, alpha_v_shares[rep][1][party], 0, AIM2_NUM_WORDS_FIELD);
				Aim2_mpc(mult_chk[rep][party], matrix_A, ct_GF);
			}
			// NOTE: depend on the order of values in proof_t
			UpdateH1(hashCtx, signature.proofs[rep]);
		}
		hashCtx.Output(signature.h_1, 0, AIMER_COMMIT_SIZE);
	}

	public virtual void Commit_and_expand_tape(Tape tape, byte[] commit, ShakeDigest ctx, byte[] seed, int rep, int party) {
		ShakeDigest ctx_precom = new ShakeDigest(ctx);
		ctx_precom.Update((byte)rep);
		ctx_precom.Update((byte)party);
		ctx_precom.BlockUpdate(seed, 0, seed.Length);
		ctx_precom.Output(commit, 0, commit.Length);
		tape.FromBytes(ctx_precom);
	}

	internal virtual void Generate_matrix_LU(long[][][] matrix_A, long[] vector_b, byte[] iv) {
		long[][][] matrix_L = Arrays.New<long>(AIM2_NUM_INPUT_SBOX, AIM2_NUM_BITS_FIELD, AIM2_NUM_WORDS_FIELD);
		long[][][] matrix_U = Arrays.New<long>(AIM2_NUM_INPUT_SBOX, AIM2_NUM_BITS_FIELD, AIM2_NUM_WORDS_FIELD);
		Generate_matrices_L_and_U(matrix_L, matrix_U, vector_b, iv);
		for (int num = 0; num < AIM2_NUM_INPUT_SBOX; num++) {
			for (int i = 0; i < AIM2_NUM_BITS_FIELD; i++) {
				GF_transposed_matmul(matrix_A[num][i], matrix_U[num][i], matrix_L[num]);
			}
		}
	}

	internal virtual void Run_phase_2_and_3(AIMerSignature sign, long[][][][] alpha_v_shares, MultChk[][] mult_chk) {
		long[][] epsilons = Arrays.New<long>(L + 1, AIM2_NUM_WORDS_FIELD);
		long[] alpha = new long[AIM2_NUM_WORDS_FIELD];
		byte[] buf = new byte[AIM2_NUM_BYTES_FIELD];
		ShakeDigest ctx_e = new ShakeDigest(shakeBitStrength);
		ctx_e.BlockUpdate(sign.h_1, 0, AIMER_COMMIT_SIZE);
		ShakeDigest ctx = new ShakeDigest(shakeBitStrength);
		ctx.Update(HASH_PREFIX_2);
		ctx.BlockUpdate(sign.h_1, 0, AIMER_COMMIT_SIZE);
		ctx.BlockUpdate(sign.salt, 0, saltSize);
		for (int rep = 0; rep < T; rep++) {
			global::Org.BouncyCastle.Utilities.Arrays.Fill((ulong[])(object)(alpha), unchecked((ulong)(0L)));
			for (int i = 0; i <= L; i++) {
				ctx_e.Output(buf, 0, AIM2_NUM_BYTES_FIELD);
				Pack.LittleEndianToLong(buf, 0, epsilons[i]);
			}
			// alpha_share = a_share + sum x_share[i] * eps[i]
			for (int party = 0; party < N; party++) {
				// alpha_share = a_share + sum x_share[i] * eps[i]
				// v_share = c_share - pt_share * alpha + sum z_share[i] * eps[i]
				for (int i = 0; i <= L; i++) {
					@field.GF_mul_add_s(alpha_v_shares[rep][0][party], mult_chk[rep][party].xShares[i], epsilons[i]);
					@field.GF_mul_add_s(alpha_v_shares[rep][1][party], mult_chk[rep][party].zShares[i], epsilons[i]);
				}
				Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(alpha_v_shares[rep][0][party]), (ulong[])(object)(alpha));
			}
			// alpha is opened, so we can finish calculating v_share
			for (int party = 0; party < N; party++) {
				@field.GF_mul_add_s(alpha_v_shares[rep][1][party], mult_chk[rep][party].ptShare, alpha);
			}
			UpdateH2(N, buf, ctx, alpha_v_shares[rep]);
		}
		ctx.Output(sign.h_2, 0, AIMER_COMMIT_SIZE);
	}

	/// <summary>Generate an AIMER signature</summary>
	/// <param name="sig">Output signature (will be filled), exactly getSignatureBytes() long</param>
	/// <param name="m">Message to sign</param>
	/// <param name="mlen">Message length</param>
	/// <param name="sk">Secret key</param>
	/// <param name="params">AIMER parameters</param>
	/// <returns>0 on success, -1 on error</returns>
	public virtual int Crypto_sign_signature(byte[] sig, byte[] m, int mlen, byte[] sk, AIMerParameters @params, SecureRandom random) {
		if (sig == null || m == null || sk == null) {
			return -1;
		}
		AIMerSignature sign = new AIMerSignature(@params);
		//////////////////////////////////////////////////////////////////////////
		// Phase 1: Committing to the seeds and the execution views of parties. //
		//////////////////////////////////////////////////////////////////////////
		// Nodes for seed trees
		byte[][][] nodes = Arrays.New<byte>(T, 2 * N - 1, seedSize);
		// Commitments for seeds
		byte[][][] commits = Arrays.New<byte>(T, N, AIMER_COMMIT_SIZE);
		// Multiplication check outputs
		long[][][][] alpha_v_shares = Arrays.New<long>(T, AIM2_NUM_WORDS_FIELD, N, AIM2_NUM_WORDS_FIELD);
		byte[] indicesBytes = new byte[T];
		int[] indices = new int[T];
		int pos;
		ShakeDigest ctx = new ShakeDigest(shakeBitStrength);
		// Multiplication check inputs
		MultChk[][] mult_chk = Arrays.New<MultChk>(T, N);
		for (int rep = 0; rep < T; rep++) {
			for (int party = 0; party < N; party++) {
				mult_chk[rep][party] = new MultChk(@params);
			}
		}
		// commitments for phase 1
		Run_phase_1(sign, commits, nodes, mult_chk, alpha_v_shares, sk, m, mlen, @params, random);
		///////////////////////////////////////////////////////////////////
		// Phase 2, 3: Challenging and committing to the simulation of //
		//             the multiplication checking protocol.           //
		///////////////////////////////////////////////////////////////////
		Run_phase_2_and_3(sign, alpha_v_shares, mult_chk);
		//////////////////////////////////////////////////////
		// Phase 4: Challenging views of the MPC protocols. //
		//////////////////////////////////////////////////////
		ctx.BlockUpdate(sign.h_2, 0, AIMER_COMMIT_SIZE);
		ctx.Output(indicesBytes, 0, T);
		for (int rep = 0; rep < T; rep++) {
			indices[rep] = (indicesBytes[rep] & 0xFF) & logNMask;
		}
		//////////////////////////////////////////////////////
		// Phase 5: Opening the views of the MPC protocols. //
		//////////////////////////////////////////////////////
		pos = 0;
		JavaSystem.Arraycopy(sign.salt, 0, sig, pos, sign.salt.Length);
		pos += sign.salt.Length;
		// Write h_1 and h_2
		JavaSystem.Arraycopy(sign.h_1, 0, sig, pos, sign.h_1.Length);
		pos += sign.h_1.Length;
		JavaSystem.Arraycopy(sign.h_2, 0, sig, pos, sign.h_2.Length);
		pos += sign.h_2.Length;
		for (int rep = 0; rep < T; rep++) {
			int i_bar = indices[rep];
			Proof proof = sign.proofs[rep];
			//reveal_all_but(proof.revealPath, nodes[rep], i_bar, params);
			int index = i_bar + N;
			for (int depth = 0; depth < logN; depth++) {
				// index ^ 1 is sibling index
				int siblingIndex = (index ^ 1) - 1;
				JavaSystem.Arraycopy(nodes[rep][siblingIndex], 0, sig, pos, seedSize);
				pos += seedSize;
				index >>= 1;
			}
			JavaSystem.Arraycopy(commits[rep][i_bar], 0, sig, pos, AIMER_COMMIT_SIZE);
			pos += AIMER_COMMIT_SIZE;
			JavaSystem.Arraycopy(proof.deltaPtBytes, 0, sig, pos, proof.deltaPtBytes.Length);
			pos += proof.deltaPtBytes.Length;
			for (int i = 0; i < proof.deltaTsBytes.Length; i++) {
				JavaSystem.Arraycopy(proof.deltaTsBytes[i], 0, sig, pos, proof.deltaTsBytes[i].Length);
				pos += proof.deltaTsBytes[i].Length;
			}
			JavaSystem.Arraycopy(proof.deltaCBytes, 0, sig, pos, proof.deltaCBytes.Length);
			pos += proof.deltaCBytes.Length;
			// Serialize missingAlphaShareBytes
			Pack.LongToLittleEndian(alpha_v_shares[rep][0][i_bar], sig, pos);
			pos += AIM2_NUM_BYTES_FIELD;
		}
		return 0;
	}

	/// <summary>Reconstruct the Merkle tree nodes from the reveal path.</summary>
	/// <param name="salt">the salt (AIMER_SALT_SIZE)</param>
	/// <param name="revealPath">the reveal path (AIMER_LOGN x AIMER_SEED_SIZE)</param>
	/// <param name="repIndex">repetition index (used in hash)</param>
	/// <param name="coverIndex">the leaf index that is not revealed</param>
	public virtual void ReconstructTree(byte[][] nodes, byte[] salt, byte[][] revealPath, int repIndex, int coverIndex) {
		ShakeDigest ctxPre = new ShakeDigest(shakeBitStrength);
		ctxPre.Update(HASH_PREFIX_4);
		ctxPre.BlockUpdate(salt, 0, salt.Length);
		ShakeDigest ctx = new ShakeDigest(ctxPre);
		int depth;
		for (depth = 1; depth < logN; depth++) {
			int path = ((coverIndex + N) >> (logN - depth)) ^ 1;
			JavaSystem.Arraycopy(revealPath[logN - depth], 0, nodes[path - 2], 0, seedSize);
			for (int index = 1 << depth; index < 2 << depth; index++) {
				ctx.Reset(ctxPre);
				ctx.Update((byte)repIndex);
				ctx.Update((byte)index);
				ctx.BlockUpdate(nodes[index - 2], 0, seedSize);
				ctx.Output(nodes[2 * index - 2], 0, seedSize);
				ctx.Output(nodes[2 * index - 1], 0, seedSize);
			}
		}
		int path_1 = ((coverIndex + N) >> (logN - depth)) ^ 1;
		JavaSystem.Arraycopy(revealPath[logN - depth], 0, nodes[path_1 - 2], 0, seedSize);
	}

	/// <summary>Verify an AIMER signature.</summary>
	/// <param name="sig">the signature bytes</param>
	/// <param name="siglen">length of the signature (must equal CRYPTO_BYTES)</param>
	/// <param name="m">the message</param>
	/// <param name="mlen">message length</param>
	/// <param name="pk">the public key (IV || ciphertext)</param>
	/// <param name="params">AIMER parameters</param>
	/// <returns>0 on success, -1 on failure</returns>
	public virtual int Crypto_sign_verify(byte[] sig, int siglen, byte[] m, int mlen, byte[] pk, AIMerParameters @params) {
		int expectedSigLen = @params.SignatureBytes;
		if (siglen != expectedSigLen) {
			return -1;
		}
		long[] temp = new long[AIM2_NUM_WORDS_FIELD];
		byte[] buf = new byte[AIM2_NUM_BYTES_FIELD];
		long[][] epsilons = Arrays.New<long>(L + 1, AIM2_NUM_WORDS_FIELD);
		long[] ct_GF = new long[AIM2_NUM_WORDS_FIELD];
		long[][][] matrix_A = Arrays.New<long>(L, AIM2_NUM_BITS_FIELD, AIM2_NUM_WORDS_FIELD);
		long[] vector_b = new long[AIM2_NUM_WORDS_FIELD];
		long[][] pt_shares = Arrays.New<long>(N, AIM2_NUM_WORDS_FIELD);
		long[] alpha = new long[AIM2_NUM_WORDS_FIELD];
		// message pre-hashing
		byte[] mu = new byte[AIMER_COMMIT_SIZE];
		byte[] indicesBytes = new byte[T];
		int[] indices = new int[T];
		byte[] commit = new byte[AIMER_COMMIT_SIZE];
		byte[][] nodes = Arrays.New<byte>(2 * N - 2, seedSize);
		// Parse the signature
		AIMerSignature sign = new AIMerSignature(sig, @params);
		ShakeDigest ctx = new ShakeDigest(shakeBitStrength);
		ShakeDigest ctx_h1 = new ShakeDigest(shakeBitStrength);
		Pack.LittleEndianToLong(pk, AIM2_IV_SIZE, ct_GF);
		// Generate matrix A and vector b from the public key (IV)
		Generate_matrix_LU(matrix_A, vector_b, pk);
		ctx.BlockUpdate(sign.h_2, 0, AIMER_COMMIT_SIZE);
		ctx.Output(indicesBytes, 0, indicesBytes.Length);
		for (int rep = 0; rep < T; rep++) {
			indices[rep] = (indicesBytes[rep] & 0xFF) & logNMask;
		}
		// Compute mu = H(prefix0, pk, m)
		ctx.Reset();
		ctx.Update(HASH_PREFIX_0);
		ctx.BlockUpdate(pk, 0, AIM2_IV_SIZE + AIM2_NUM_BYTES_FIELD);
		ctx.BlockUpdate(m, 0, mlen);
		ctx.Output(mu, 0, mu.Length);
		// Prepare epsilon stream from h1
		ctx.Reset();
		ctx.BlockUpdate(sign.h_1, 0, AIMER_COMMIT_SIZE);
		// Initialise contexts for recomputing h1' and h2'
		ctx_h1.Update(HASH_PREFIX_1);
		ctx_h1.BlockUpdate(mu, 0, mu.Length);
		ctx_h1.BlockUpdate(sign.salt, 0, saltSize);
		ShakeDigest ctx_h2 = new ShakeDigest(shakeBitStrength);
		ctx_h2.Update(HASH_PREFIX_2);
		ctx_h2.BlockUpdate(sign.h_1, 0, AIMER_COMMIT_SIZE);
		ctx_h2.BlockUpdate(sign.salt, 0, saltSize);
		// Precomputed context for tape expansion (prefix5 + salt)
		ShakeDigest ctx_precom = new ShakeDigest(shakeBitStrength);
		ctx_precom.Update(HASH_PREFIX_5);
		ctx_precom.BlockUpdate(sign.salt, 0, saltSize);
		// Process each repetition
		for (int rep = 0; rep < T; rep++) {
			long[][][] alpha_v_shares = Arrays.New<long>(2, N, AIM2_NUM_WORDS_FIELD);
			int i_bar = indices[rep];
			global::Org.BouncyCastle.Utilities.Arrays.Fill((ulong[])(object)(alpha), unchecked((ulong)(0L)));
			ReconstructTree(nodes, sign.salt, sign.proofs[rep].revealPath, rep, i_bar);
			for (int i = 0; i <= L; i++) {
				ctx.Output(buf, 0, AIM2_NUM_BYTES_FIELD);
				Pack.LittleEndianToLong(buf, 0, epsilons[i]);
			}
			for (int party = 0; party < N; party++) {
				if (party == i_bar) {
					ctx_h1.BlockUpdate(sign.proofs[rep].missingCommitment, 0, AIMER_COMMIT_SIZE);
					Pack.LittleEndianToLong(sign.proofs[rep].missingAlphaShareBytes, 0, alpha_v_shares[0][i_bar]);
					Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(alpha_v_shares[0][i_bar]), (ulong[])(object)(alpha));
					continue;
				}
				byte[] seed = nodes[N + party - 2];
				Tape tape = new Tape(@params);
				Commit_and_expand_tape(tape, commit, ctx_precom, seed, rep, party);
				ctx_h1.BlockUpdate(commit, 0, commit.Length);
				// Adjust the last share (party == N-1) using delta values from proof
				MultChk mult_chk = new MultChk(@params);
				if (party == N - 1) {
					Pack.LittleEndianToLong(sign.proofs[rep].deltaPtBytes, 0, temp);
					Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(temp), (ulong[])(object)(tape.ptShare));
					for (int i = 0; i < L; i++) {
						Pack.LittleEndianToLong(sign.proofs[rep].deltaTsBytes[i], 0, temp);
						Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(temp), (ulong[])(object)(tape.tShares[i]));
					}
					Pack.LittleEndianToLong(sign.proofs[rep].deltaCBytes, 0, temp);
					Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(temp), (ulong[])(object)(tape.cShare));
					JavaSystem.Arraycopy(vector_b, 0, mult_chk.xShares[L], 0, AIM2_NUM_WORDS_FIELD);
				}
				// run the MPC simulation and prepare the mult check inputs
				for (int i = 0; i < L; ++i) {
					JavaSystem.Arraycopy(tape.tShares[i], 0, mult_chk.xShares[i], 0, mult_chk.xShares[i].Length);
				}
				pt_shares[party] = tape.ptShare;
				alpha_v_shares[0][party] = tape.aShare;
				alpha_v_shares[1][party] = tape.cShare;
				Aim2_mpc(mult_chk, matrix_A, ct_GF);
				for (int i = 0; i <= L; i++) {
					@field.GF_mul_add_s(alpha_v_shares[0][party], mult_chk.xShares[i], epsilons[i]);
					@field.GF_mul_add_s(alpha_v_shares[1][party], mult_chk.zShares[i], epsilons[i]);
				}
				Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(alpha_v_shares[0][party]), (ulong[])(object)(alpha));
			}
			// alpha is opened, so we can finish calculating v_share
			for (int party = 0; party < N; party++) {
				if (party == i_bar) {
					continue;
				}
				@field.GF_mul_add_s(alpha_v_shares[1][party], pt_shares[party], alpha);
				Nat.XorTo64(AIM2_NUM_WORDS_FIELD, (ulong[])(object)(alpha_v_shares[1][party]), (ulong[])(object)(alpha_v_shares[1][i_bar]));
			}
			// v is opened
			UpdateH2(N, buf, ctx_h2, alpha_v_shares);
			// NOTE: depend on the order of values in proof_t
			UpdateH1(ctx_h1, sign.proofs[rep]);
		}
		// Compute h1' and h2'
		byte[] h1_prime = new byte[AIMER_COMMIT_SIZE];
		ctx_h1.Output(h1_prime, 0, h1_prime.Length);
		byte[] h2_prime = new byte[AIMER_COMMIT_SIZE];
		ctx_h2.Output(h2_prime, 0, h2_prime.Length);
		// Compare with signature's h1 and h2
		if (!global::Org.BouncyCastle.Utilities.Arrays.ConstantTimeAreEqual(h1_prime, sign.h_1) || !global::Org.BouncyCastle.Utilities.Arrays.ConstantTimeAreEqual(h2_prime, sign.h_2)) {
			return -1;
		}
		return 0;
	}

	private void UpdateH1(ShakeDigest ctx_h1, Proof proof) {
		ctx_h1.BlockUpdate(proof.deltaPtBytes, 0, AIM2_NUM_BYTES_FIELD);
		for (int i = 0; i < L; i++) {
			ctx_h1.BlockUpdate(proof.deltaTsBytes[i], 0, AIM2_NUM_BYTES_FIELD);
		}
		ctx_h1.BlockUpdate(proof.deltaCBytes, 0, AIM2_NUM_BYTES_FIELD);
	}

	private void UpdateH2(int N, byte[] buf, ShakeDigest ctx, long[][][] alpha_v_shares) {
		for (int party = 0; party < N; party++) {
			// alpha share
			Pack.LongToLittleEndian(alpha_v_shares[0][party], buf, 0);
			ctx.BlockUpdate(buf, 0, AIM2_NUM_BYTES_FIELD);
		}
		for (int party = 0; party < N; party++) {
			// v share
			Pack.LongToLittleEndian(alpha_v_shares[1][party], buf, 0);
			ctx.BlockUpdate(buf, 0, AIM2_NUM_BYTES_FIELD);
		}
	}
}
