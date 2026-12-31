namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>Atomic prover/verifier primitives shared by the FAEST AES constraint system.</summary>
/// <remarks>
/// <para>
/// Each primitive comes in three width variants (128 / 192 / 256). The naming
/// tracks faest-ref <c>faest_aes.c</c> (<c>aes_&lt;lambda&gt;_&lt;name&gt;_{prover,verifier}</c>)
/// so individual functions can be diffed against the reference.
/// </para><para>
/// Conventions:
/// </para><list type="bullet">
///   <item><description>Bit-level state arrays are passed as <c>byte[]</c>, one bit per entry,
///       low byte first. Length: <c>Nst * 32</c>.</description></item>
///   <item><description>Tag / key arrays of <c>n</c> field elements occupy <c>n *
///       BF{128,192,256}.LIMBS</c> consecutive longs in a flat <c>long[]</c>. The
///       i-th element lives at offset <c>i * LIMBS</c>.</description></item>
///   <item><description><c>Nst</c> is the number of AES state columns (4, 6, or 8) — i.e.
///       <c>faest_param.Nst</c> in upstream.</description></item>
/// </list>
/// <para>
/// faest-ref source of truth: <c>faest_aes.c</c>.</para>
/// </remarks>
internal sealed partial class FaestProofPrimitives {
	private FaestProofPrimitives() {
	}

	// ====== add_round_key ======
	// faest_aes.c:92 (prover) / faest_aes.c:117 (verifier).
	//
	// Bit-level state of size Nst*32: out[i] = in[i] ^ k[i]; out_tag[i] = in_tag[i] + k_tag[i].
	// Verifier has only the tag/key arithmetic.
	internal static void AddRoundKeyProver128(byte[] outBits, long[] outTag, byte[] inBits, long[] inTag, byte[] kBits, long[] kTag, int Nst) {
		int n = Nst * 32;
		for (int i = 0; i < n; i++) {
			outBits[i] = (byte)(((sbyte)inBits[i] ^ (sbyte)kBits[i]) & 1);
			Bf128.Add(outTag, i * Bf128.LIMBS, inTag, i * Bf128.LIMBS, kTag, i * Bf128.LIMBS);
		}
	}

	internal static void AddRoundKeyProver192(byte[] outBits, long[] outTag, byte[] inBits, long[] inTag, byte[] kBits, long[] kTag, int Nst) {
		int n = Nst * 32;
		for (int i = 0; i < n; i++) {
			outBits[i] = (byte)(((sbyte)inBits[i] ^ (sbyte)kBits[i]) & 1);
			Bf192.Add(outTag, i * Bf192.LIMBS, inTag, i * Bf192.LIMBS, kTag, i * Bf192.LIMBS);
		}
	}

	internal static void AddRoundKeyProver256(byte[] outBits, long[] outTag, byte[] inBits, long[] inTag, byte[] kBits, long[] kTag, int Nst) {
		int n = Nst * 32;
		for (int i = 0; i < n; i++) {
			outBits[i] = (byte)(((sbyte)inBits[i] ^ (sbyte)kBits[i]) & 1);
			Bf256.Add(outTag, i * Bf256.LIMBS, inTag, i * Bf256.LIMBS, kTag, i * Bf256.LIMBS);
		}
	}

	internal static void AddRoundKeyVerifier128(long[] outKey, long[] inKey, long[] kKey, int Nst) {
		int n = Nst * 32;
		for (int i = 0; i < n; i++) {
			Bf128.Add(outKey, i * Bf128.LIMBS, inKey, i * Bf128.LIMBS, kKey, i * Bf128.LIMBS);
		}
	}

	internal static void AddRoundKeyVerifier192(long[] outKey, long[] inKey, long[] kKey, int Nst) {
		int n = Nst * 32;
		for (int i = 0; i < n; i++) {
			Bf192.Add(outKey, i * Bf192.LIMBS, inKey, i * Bf192.LIMBS, kKey, i * Bf192.LIMBS);
		}
	}

	internal static void AddRoundKeyVerifier256(long[] outKey, long[] inKey, long[] kKey, int Nst) {
		int n = Nst * 32;
		for (int i = 0; i < n; i++) {
			Bf256.Add(outKey, i * Bf256.LIMBS, inKey, i * Bf256.LIMBS, kKey, i * Bf256.LIMBS);
		}
	}

	// ====== F256/F2 conjugates ======
	// faest_aes.c:146 (bit input) / faest_aes.c:200 (lambda input).
	//
	// For each of Nst*4 bytes in the state, emit 8 GF(2^lambda) elements
	// y[i*8 + 0..7] = byte_combine_bits(x), byte_combine_bits(bits_sq(x)),
	//                 byte_combine_bits(bits_sq^2(x)), ..., byte_combine_bits(bits_sq^7(x)).
	// The seven successive applications of bits_sq generate the Frobenius
	// conjugates {x, x^2, x^4, ..., x^128} in the GF(2^8) subfield.
	internal static void F256F2Conjugates1_128(long[] y, byte[] stateBits, int Nst) {
		int Nstb = Nst * 4;
		byte[] x = new byte[8];
		for (int i = 0; i < Nstb; i++) {
			JavaSystem.Arraycopy(stateBits, i * 8, x, 0, 8);
			for (int j = 0; j < 7; j++) {
				Bf128.ByteCombineBits(y, (i * 8 + j) * Bf128.LIMBS, x, 0);
				Bf8.Bits_sq(x);
			}
			Bf128.ByteCombineBits(y, (i * 8 + 7) * Bf128.LIMBS, x, 0);
		}
	}

	internal static void F256F2Conjugates1_192(long[] y, byte[] stateBits, int Nst) {
		int Nstb = Nst * 4;
		byte[] x = new byte[8];
		for (int i = 0; i < Nstb; i++) {
			JavaSystem.Arraycopy(stateBits, i * 8, x, 0, 8);
			for (int j = 0; j < 7; j++) {
				Bf192.ByteCombineBits(y, (i * 8 + j) * Bf192.LIMBS, x, 0);
				Bf8.Bits_sq(x);
			}
			Bf192.ByteCombineBits(y, (i * 8 + 7) * Bf192.LIMBS, x, 0);
		}
	}

	internal static void F256F2Conjugates1_256(long[] y, byte[] stateBits, int Nst) {
		int Nstb = Nst * 4;
		byte[] x = new byte[8];
		for (int i = 0; i < Nstb; i++) {
			JavaSystem.Arraycopy(stateBits, i * 8, x, 0, 8);
			for (int j = 0; j < 7; j++) {
				Bf256.ByteCombineBits(y, (i * 8 + j) * Bf256.LIMBS, x, 0);
				Bf8.Bits_sq(x);
			}
			Bf256.ByteCombineBits(y, (i * 8 + 7) * Bf256.LIMBS, x, 0);
		}
	}

	internal static void F256F2ConjugatesLambda_128(long[] y, long[] state, int Nst) {
		int Nstb = Nst * 4;
		long[] x = new long[8 * Bf128.LIMBS];
		long[] tmp = new long[8 * Bf128.LIMBS];
		for (int i = 0; i < Nstb; i++) {
			JavaSystem.Arraycopy(state, i * 8 * Bf128.LIMBS, x, 0, 8 * Bf128.LIMBS);
			for (int j = 0; j < 7; j++) {
				Bf128.ByteCombine(y, (i * 8 + j) * Bf128.LIMBS, x, 0);
				JavaSystem.Arraycopy(x, 0, tmp, 0, 8 * Bf128.LIMBS);
				Bf128.SqBit(x, 0, tmp, 0);
			}
			Bf128.ByteCombine(y, (i * 8 + 7) * Bf128.LIMBS, x, 0);
		}
	}

	internal static void F256F2ConjugatesLambda_192(long[] y, long[] state, int Nst) {
		int Nstb = Nst * 4;
		long[] x = new long[8 * Bf192.LIMBS];
		long[] tmp = new long[8 * Bf192.LIMBS];
		for (int i = 0; i < Nstb; i++) {
			JavaSystem.Arraycopy(state, i * 8 * Bf192.LIMBS, x, 0, 8 * Bf192.LIMBS);
			for (int j = 0; j < 7; j++) {
				Bf192.ByteCombine(y, (i * 8 + j) * Bf192.LIMBS, x, 0);
				JavaSystem.Arraycopy(x, 0, tmp, 0, 8 * Bf192.LIMBS);
				Bf192.SqBit(x, 0, tmp, 0);
			}
			Bf192.ByteCombine(y, (i * 8 + 7) * Bf192.LIMBS, x, 0);
		}
	}

	internal static void F256F2ConjugatesLambda_256(long[] y, long[] state, int Nst) {
		int Nstb = Nst * 4;
		long[] x = new long[8 * Bf256.LIMBS];
		long[] tmp = new long[8 * Bf256.LIMBS];
		for (int i = 0; i < Nstb; i++) {
			JavaSystem.Arraycopy(state, i * 8 * Bf256.LIMBS, x, 0, 8 * Bf256.LIMBS);
			for (int j = 0; j < 7; j++) {
				Bf256.ByteCombine(y, (i * 8 + j) * Bf256.LIMBS, x, 0);
				JavaSystem.Arraycopy(x, 0, tmp, 0, 8 * Bf256.LIMBS);
				Bf256.SqBit(x, 0, tmp, 0);
			}
			Bf256.ByteCombine(y, (i * 8 + 7) * Bf256.LIMBS, x, 0);
		}
	}

	// ====== shiftrows ======
	// faest_aes.c:796 (prover) / faest_aes.c:860 (verifier).
	//
	// Permutes Nst*4 elements per "row" by AES-style cyclic shift. For Nst=8 (256-bit
	// Rijndael block) the rows 2 and 3 shift one extra position, per the Rijndael spec.
	private static int ShiftRowsSrc(int Nst, int c, int r) {
		int s = ((Nst != 8) || (r <= 1)) ? r : (r + 1);
		return 4 * ((c + s) % Nst) + r;
	}

	internal static void ShiftRowsProver128(long[] outDeg0, long[] outDeg1, long[] outDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int dst = (4 * c + r) * Bf128.LIMBS;
				int src = ShiftRowsSrc(Nst, c, r) * Bf128.LIMBS;
				JavaSystem.Arraycopy(inDeg0, src, outDeg0, dst, Bf128.LIMBS);
				JavaSystem.Arraycopy(inDeg1, src, outDeg1, dst, Bf128.LIMBS);
				JavaSystem.Arraycopy(inDeg2, src, outDeg2, dst, Bf128.LIMBS);
			}
		}
	}

	internal static void ShiftRowsProver192(long[] outDeg0, long[] outDeg1, long[] outDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int dst = (4 * c + r) * Bf192.LIMBS;
				int src = ShiftRowsSrc(Nst, c, r) * Bf192.LIMBS;
				JavaSystem.Arraycopy(inDeg0, src, outDeg0, dst, Bf192.LIMBS);
				JavaSystem.Arraycopy(inDeg1, src, outDeg1, dst, Bf192.LIMBS);
				JavaSystem.Arraycopy(inDeg2, src, outDeg2, dst, Bf192.LIMBS);
			}
		}
	}

	internal static void ShiftRowsProver256(long[] outDeg0, long[] outDeg1, long[] outDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int dst = (4 * c + r) * Bf256.LIMBS;
				int src = ShiftRowsSrc(Nst, c, r) * Bf256.LIMBS;
				JavaSystem.Arraycopy(inDeg0, src, outDeg0, dst, Bf256.LIMBS);
				JavaSystem.Arraycopy(inDeg1, src, outDeg1, dst, Bf256.LIMBS);
				JavaSystem.Arraycopy(inDeg2, src, outDeg2, dst, Bf256.LIMBS);
			}
		}
	}

	internal static void ShiftRowsVerifier128(long[] outDeg1, long[] inDeg1, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int dst = (4 * c + r) * Bf128.LIMBS;
				int src = ShiftRowsSrc(Nst, c, r) * Bf128.LIMBS;
				JavaSystem.Arraycopy(inDeg1, src, outDeg1, dst, Bf128.LIMBS);
			}
		}
	}

	internal static void ShiftRowsVerifier192(long[] outDeg1, long[] inDeg1, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int dst = (4 * c + r) * Bf192.LIMBS;
				int src = ShiftRowsSrc(Nst, c, r) * Bf192.LIMBS;
				JavaSystem.Arraycopy(inDeg1, src, outDeg1, dst, Bf192.LIMBS);
			}
		}
	}

	internal static void ShiftRowsVerifier256(long[] outDeg1, long[] inDeg1, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int dst = (4 * c + r) * Bf256.LIMBS;
				int src = ShiftRowsSrc(Nst, c, r) * Bf256.LIMBS;
				JavaSystem.Arraycopy(inDeg1, src, outDeg1, dst, Bf256.LIMBS);
			}
		}
	}

	// ====== inverse_shiftrows ======
	// faest_aes.c:1463 (prover) / faest_aes.c:1524 (verifier).
	//
	// Bit-level (not byte-level) inverse permutation. Each (c,r) byte position
	// moves to (c, r) from src = 4*((c + Nst - r [- 1 if Nst==8 and r>=2]) % Nst) + r;
	// then all 8 bits of that byte are copied across in lockstep.
	private static int InverseShiftRowsSrc(int Nst, int c, int r) {
		int s = ((Nst != 8) || (r <= 1)) ? r : (r + 1);
		return 4 * ((c + Nst - s) % Nst) + r;
	}

	internal static void InverseShiftRowsProver128(byte[] outBits, long[] outTag, byte[] inBits, long[] inTag, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int i = InverseShiftRowsSrc(Nst, c, r);
				int dstByte = (4 * c + r) * 8;
				int srcByte = i * 8;
				JavaSystem.Arraycopy(inBits, srcByte, outBits, dstByte, 8);
				JavaSystem.Arraycopy(inTag, srcByte * Bf128.LIMBS, outTag, dstByte * Bf128.LIMBS, 8 * Bf128.LIMBS);
			}
		}
	}

	internal static void InverseShiftRowsProver192(byte[] outBits, long[] outTag, byte[] inBits, long[] inTag, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int i = InverseShiftRowsSrc(Nst, c, r);
				int dstByte = (4 * c + r) * 8;
				int srcByte = i * 8;
				JavaSystem.Arraycopy(inBits, srcByte, outBits, dstByte, 8);
				JavaSystem.Arraycopy(inTag, srcByte * Bf192.LIMBS, outTag, dstByte * Bf192.LIMBS, 8 * Bf192.LIMBS);
			}
		}
	}

	internal static void InverseShiftRowsProver256(byte[] outBits, long[] outTag, byte[] inBits, long[] inTag, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int i = InverseShiftRowsSrc(Nst, c, r);
				int dstByte = (4 * c + r) * 8;
				int srcByte = i * 8;
				JavaSystem.Arraycopy(inBits, srcByte, outBits, dstByte, 8);
				JavaSystem.Arraycopy(inTag, srcByte * Bf256.LIMBS, outTag, dstByte * Bf256.LIMBS, 8 * Bf256.LIMBS);
			}
		}
	}

	internal static void InverseShiftRowsVerifier128(long[] outTag, long[] inTag, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int i = InverseShiftRowsSrc(Nst, c, r);
				int dstByte = (4 * c + r) * 8;
				int srcByte = i * 8;
				JavaSystem.Arraycopy(inTag, srcByte * Bf128.LIMBS, outTag, dstByte * Bf128.LIMBS, 8 * Bf128.LIMBS);
			}
		}
	}

	internal static void InverseShiftRowsVerifier192(long[] outTag, long[] inTag, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int i = InverseShiftRowsSrc(Nst, c, r);
				int dstByte = (4 * c + r) * 8;
				int srcByte = i * 8;
				JavaSystem.Arraycopy(inTag, srcByte * Bf192.LIMBS, outTag, dstByte * Bf192.LIMBS, 8 * Bf192.LIMBS);
			}
		}
	}

	internal static void InverseShiftRowsVerifier256(long[] outTag, long[] inTag, int Nst) {
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < Nst; c++) {
				int i = InverseShiftRowsSrc(Nst, c, r);
				int dstByte = (4 * c + r) * 8;
				int srcByte = i * 8;
				JavaSystem.Arraycopy(inTag, srcByte * Bf256.LIMBS, outTag, dstByte * Bf256.LIMBS, 8 * Bf256.LIMBS);
			}
		}
	}

	// ====== constant_to_vole ======
	// faest_aes.c:1994 (prover) / faest_aes.c:2013 (verifier).
	//
	// Prover: tags for a public constant are all zero (since the constant's value is
	// public, no commitment is needed).
	// Verifier: key[i] = bit_i(val) * delta — encodes the public bits as VOLE keys
	// so the verifier can subtract them out of the tag/key polynomial.
	internal static void ConstantToVoleProver128(long[] tag, int n) {
		Arrays.Fill(tag, 0, n * Bf128.LIMBS, 0L);
	}

	internal static void ConstantToVoleProver192(long[] tag, int n) {
		Arrays.Fill(tag, 0, n * Bf192.LIMBS, 0L);
	}

	internal static void ConstantToVoleProver256(long[] tag, int n) {
		Arrays.Fill(tag, 0, n * Bf256.LIMBS, 0L);
	}

	internal static void ConstantToVoleVerifier128(long[] key, byte[] val, long[] delta, int n) {
		for (int i = 0; i < n; i++) {
			int bit = ((sbyte)val[i >> 3] >>> (i & 7)) & 1;
			Bf128.MulBit(key, i * Bf128.LIMBS, delta, 0, bit);
		}
	}

	internal static void ConstantToVoleVerifier192(long[] key, byte[] val, long[] delta, int n) {
		for (int i = 0; i < n; i++) {
			int bit = ((sbyte)val[i >> 3] >>> (i & 7)) & 1;
			Bf192.MulBit(key, i * Bf192.LIMBS, delta, 0, bit);
		}
	}

	internal static void ConstantToVoleVerifier256(long[] key, byte[] val, long[] delta, int n) {
		for (int i = 0; i < n; i++) {
			int bit = ((sbyte)val[i >> 3] >>> (i & 7)) & 1;
			Bf256.MulBit(key, i * Bf256.LIMBS, delta, 0, bit);
		}
	}

	// ====== deg2to3 ======
	// faest_aes.c:2030 (prover) / faest_aes.c:2043 (verifier).
	//
	// Prover: store (tag, val) into adjacent (deg1, deg2) slots — used when a
	// degree-2 polynomial constraint needs a deg-3 slot for an unchanged term.
	// Verifier: deg1 = key * delta.
	internal static void Deg2to3Prover128(long[] deg1, int deg1Off, long[] deg2, int deg2Off, long[] tag, int tagOff, long[] val, int valOff) {
		JavaSystem.Arraycopy(tag, tagOff, deg1, deg1Off, Bf128.LIMBS);
		JavaSystem.Arraycopy(val, valOff, deg2, deg2Off, Bf128.LIMBS);
	}

	internal static void Deg2to3Prover192(long[] deg1, int deg1Off, long[] deg2, int deg2Off, long[] tag, int tagOff, long[] val, int valOff) {
		JavaSystem.Arraycopy(tag, tagOff, deg1, deg1Off, Bf192.LIMBS);
		JavaSystem.Arraycopy(val, valOff, deg2, deg2Off, Bf192.LIMBS);
	}

	internal static void Deg2to3Prover256(long[] deg1, int deg1Off, long[] deg2, int deg2Off, long[] tag, int tagOff, long[] val, int valOff) {
		JavaSystem.Arraycopy(tag, tagOff, deg1, deg1Off, Bf256.LIMBS);
		JavaSystem.Arraycopy(val, valOff, deg2, deg2Off, Bf256.LIMBS);
	}

	internal static void Deg2to3Verifier128(long[] deg1, int deg1Off, long[] key, int keyOff, long[] delta, int deltaOff) {
		Bf128.Mul(deg1, deg1Off, key, keyOff, delta, deltaOff);
	}

	internal static void Deg2to3Verifier192(long[] deg1, int deg1Off, long[] key, int keyOff, long[] delta, int deltaOff) {
		Bf192.Mul(deg1, deg1Off, key, keyOff, delta, deltaOff);
	}

	internal static void Deg2to3Verifier256(long[] deg1, int deg1Off, long[] key, int keyOff, long[] delta, int deltaOff) {
		Bf256.Mul(deg1, deg1Off, key, keyOff, delta, deltaOff);
	}

	// ====== state_to_bytes ======
	// faest_aes.c:511 (prover) / faest_aes.c:536 (verifier).
	//
	// Reduces an Nst_bytes*8 bit-level witness/tag pair into Nst_bytes byte-level
	// field elements via byte_combine_bits / byte_combine.
	internal static void StateToBytesProver128(long[] @out, long[] outTag, byte[] k, long[] kTag, int Nst) {
		int NstBytes = Nst * 4;
		for (int i = 0; i < NstBytes; i++) {
			Bf128.ByteCombineBits(@out, i * Bf128.LIMBS, k, i * 8);
			Bf128.ByteCombine(outTag, i * Bf128.LIMBS, kTag, i * 8 * Bf128.LIMBS);
		}
	}

	internal static void StateToBytesProver192(long[] @out, long[] outTag, byte[] k, long[] kTag, int Nst) {
		int NstBytes = Nst * 4;
		for (int i = 0; i < NstBytes; i++) {
			Bf192.ByteCombineBits(@out, i * Bf192.LIMBS, k, i * 8);
			Bf192.ByteCombine(outTag, i * Bf192.LIMBS, kTag, i * 8 * Bf192.LIMBS);
		}
	}

	internal static void StateToBytesProver256(long[] @out, long[] outTag, byte[] k, long[] kTag, int Nst) {
		int NstBytes = Nst * 4;
		for (int i = 0; i < NstBytes; i++) {
			Bf256.ByteCombineBits(@out, i * Bf256.LIMBS, k, i * 8);
			Bf256.ByteCombine(outTag, i * Bf256.LIMBS, kTag, i * 8 * Bf256.LIMBS);
		}
	}

	internal static void StateToBytesVerifier128(long[] outKey, long[] kKey, int Nst) {
		int NstBytes = Nst * 4;
		for (int i = 0; i < NstBytes; i++) {
			Bf128.ByteCombine(outKey, i * Bf128.LIMBS, kKey, i * 8 * Bf128.LIMBS);
		}
	}

	internal static void StateToBytesVerifier192(long[] outKey, long[] kKey, int Nst) {
		int NstBytes = Nst * 4;
		for (int i = 0; i < NstBytes; i++) {
			Bf192.ByteCombine(outKey, i * Bf192.LIMBS, kKey, i * 8 * Bf192.LIMBS);
		}
	}

	internal static void StateToBytesVerifier256(long[] outKey, long[] kKey, int Nst) {
		int NstBytes = Nst * 4;
		for (int i = 0; i < NstBytes; i++) {
			Bf256.ByteCombine(outKey, i * Bf256.LIMBS, kKey, i * 8 * Bf256.LIMBS);
		}
	}

	// ====== add_round_key_bytes ======
	// faest_aes.c:1378 (prover) / faest_aes.c:1416 (verifier).
	//
	// Byte-level analogue of add_round_key: element-wise add over Nst*4 GF(2^lambda)
	// entries. Verifier supports a "shift_tag" mode where k_tag is degree-1 (so it
	// must be multiplied by delta to align with the degree-2 in_tag).
	internal static void AddRoundKeyBytesProver128(long[] yDeg0, long[] yDeg1, long[] yDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, long[] kDeg0, long[] kDeg1, long[] kDeg2, int Nst) {
		int n = Nst * 4;
		for (int i = 0; i < n; i++) {
			int off = i * Bf128.LIMBS;
			Bf128.Add(yDeg0, off, inDeg0, off, kDeg0, off);
			Bf128.Add(yDeg1, off, inDeg1, off, kDeg1, off);
			Bf128.Add(yDeg2, off, inDeg2, off, kDeg2, off);
		}
	}

	internal static void AddRoundKeyBytesProver192(long[] yDeg0, long[] yDeg1, long[] yDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, long[] kDeg0, long[] kDeg1, long[] kDeg2, int Nst) {
		int n = Nst * 4;
		for (int i = 0; i < n; i++) {
			int off = i * Bf192.LIMBS;
			Bf192.Add(yDeg0, off, inDeg0, off, kDeg0, off);
			Bf192.Add(yDeg1, off, inDeg1, off, kDeg1, off);
			Bf192.Add(yDeg2, off, inDeg2, off, kDeg2, off);
		}
	}

	internal static void AddRoundKeyBytesProver256(long[] yDeg0, long[] yDeg1, long[] yDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, long[] kDeg0, long[] kDeg1, long[] kDeg2, int Nst) {
		int n = Nst * 4;
		for (int i = 0; i < n; i++) {
			int off = i * Bf256.LIMBS;
			Bf256.Add(yDeg0, off, inDeg0, off, kDeg0, off);
			Bf256.Add(yDeg1, off, inDeg1, off, kDeg1, off);
			Bf256.Add(yDeg2, off, inDeg2, off, kDeg2, off);
		}
	}

	internal static void AddRoundKeyBytesVerifier128(long[] yDeg1, long[] inTag, long[] kTag, long[] delta, bool shiftTag, int Nst) {
		int n = Nst * 4;
		long[] tmp = shiftTag ? new long[Bf128.LIMBS] : null;
		for (int i = 0; i < n; i++) {
			int off = i * Bf128.LIMBS;
			if (shiftTag) {
				Bf128.Mul(tmp, 0, kTag, off, delta, 0);
				Bf128.Add(yDeg1, off, inTag, off, tmp, 0);
			}
			else {
				Bf128.Add(yDeg1, off, inTag, off, kTag, off);
			}
		}
	}

	internal static void AddRoundKeyBytesVerifier192(long[] yDeg1, long[] inTag, long[] kTag, long[] delta, bool shiftTag, int Nst) {
		int n = Nst * 4;
		long[] tmp = shiftTag ? new long[Bf192.LIMBS] : null;
		for (int i = 0; i < n; i++) {
			int off = i * Bf192.LIMBS;
			if (shiftTag) {
				Bf192.Mul(tmp, 0, kTag, off, delta, 0);
				Bf192.Add(yDeg1, off, inTag, off, tmp, 0);
			}
			else {
				Bf192.Add(yDeg1, off, inTag, off, kTag, off);
			}
		}
	}

	internal static void AddRoundKeyBytesVerifier256(long[] yDeg1, long[] inTag, long[] kTag, long[] delta, bool shiftTag, int Nst) {
		int n = Nst * 4;
		long[] tmp = shiftTag ? new long[Bf256.LIMBS] : null;
		for (int i = 0; i < n; i++) {
			int off = i * Bf256.LIMBS;
			if (shiftTag) {
				Bf256.Mul(tmp, 0, kTag, off, delta, 0);
				Bf256.Add(yDeg1, off, inTag, off, tmp, 0);
			}
			else {
				Bf256.Add(yDeg1, off, inTag, off, kTag, off);
			}
		}
	}

	// ====== inv_norm_to_conjugates ======
	// faest_aes.c:249 (prover) / faest_aes.c:349 (verifier).
	//
	// Expands a 4-bit nibble into 4 GF(2^lambda) Frobenius conjugates of beta = a^4
	// (which equals alpha^6 + alpha^4 in the upstream embedding). Prover computes
	// values from bits (mulBit) and tags from field elements (mul); verifier
	// only has the eval form.
	internal static void InvNormToConjugatesProver128(long[] yVal, long[] yTag, byte[] xVal, long[] xTag) {
		long[] beta4 = new long[Bf128.LIMBS];
		Bf128.Add(beta4, 0, Bf128.ALPHA[5], 0, Bf128.ALPHA[3], 0);
		long[] betaSq = (long[])((long[])beta4.Clone());
		long[] betaSq1 = new long[Bf128.LIMBS];
		Bf128.Mul(betaSq1, 0, beta4, 0, beta4, 0);
		long[] betaCube = new long[Bf128.LIMBS];
		Bf128.Mul(betaCube, 0, betaSq1, 0, beta4, 0);
		long[] tmp = new long[Bf128.LIMBS];
		long[] one = new long[Bf128.LIMBS];
		Bf128.One(one, 0);
		for (int i = 0; i < 4; i++) {
			// yVal[i] = mulBit(1, x[0]) + mulBit(betaSq, x[1]) + mulBit(betaSq1, x[2]) + mulBit(betaCube, x[3])
			int dst = i * Bf128.LIMBS;
			Bf128.MulBit(yVal, dst, one, 0, (sbyte)xVal[0]);
			Bf128.MulBit(tmp, 0, betaSq, 0, (sbyte)xVal[1]);
			Bf128.AddInPlace(yVal, dst, tmp, 0);
			Bf128.MulBit(tmp, 0, betaSq1, 0, (sbyte)xVal[2]);
			Bf128.AddInPlace(yVal, dst, tmp, 0);
			Bf128.MulBit(tmp, 0, betaCube, 0, (sbyte)xVal[3]);
			Bf128.AddInPlace(yVal, dst, tmp, 0);
			// yTag[i] = mul(1, xTag[0]) + mul(betaSq, xTag[1]) + mul(betaSq1, xTag[2]) + mul(betaCube, xTag[3])
			//        = xTag[0] + ...   (since mul(one, x) == x)
			JavaSystem.Arraycopy(xTag, 0 * Bf128.LIMBS, yTag, dst, Bf128.LIMBS);
			Bf128.Mul(tmp, 0, betaSq, 0, xTag, 1 * Bf128.LIMBS);
			Bf128.AddInPlace(yTag, dst, tmp, 0);
			Bf128.Mul(tmp, 0, betaSq1, 0, xTag, 2 * Bf128.LIMBS);
			Bf128.AddInPlace(yTag, dst, tmp, 0);
			Bf128.Mul(tmp, 0, betaCube, 0, xTag, 3 * Bf128.LIMBS);
			Bf128.AddInPlace(yTag, dst, tmp, 0);
			Bf128.Mul(betaSq, 0, betaSq, 0, betaSq, 0);
			Bf128.Mul(betaSq1, 0, betaSq1, 0, betaSq1, 0);
			Bf128.Mul(betaCube, 0, betaCube, 0, betaCube, 0);
		}
	}

	internal static void InvNormToConjugatesProver192(long[] yVal, long[] yTag, byte[] xVal, long[] xTag) {
		long[] beta4 = new long[Bf192.LIMBS];
		Bf192.Add(beta4, 0, Bf192.ALPHA[5], 0, Bf192.ALPHA[3], 0);
		long[] betaSq = (long[])((long[])beta4.Clone());
		long[] betaSq1 = new long[Bf192.LIMBS];
		Bf192.Mul(betaSq1, 0, beta4, 0, beta4, 0);
		long[] betaCube = new long[Bf192.LIMBS];
		Bf192.Mul(betaCube, 0, betaSq1, 0, beta4, 0);
		long[] tmp = new long[Bf192.LIMBS];
		long[] one = new long[Bf192.LIMBS];
		Bf192.One(one, 0);
		for (int i = 0; i < 4; i++) {
			int dst = i * Bf192.LIMBS;
			Bf192.MulBit(yVal, dst, one, 0, (sbyte)xVal[0]);
			Bf192.MulBit(tmp, 0, betaSq, 0, (sbyte)xVal[1]);
			Bf192.AddInPlace(yVal, dst, tmp, 0);
			Bf192.MulBit(tmp, 0, betaSq1, 0, (sbyte)xVal[2]);
			Bf192.AddInPlace(yVal, dst, tmp, 0);
			Bf192.MulBit(tmp, 0, betaCube, 0, (sbyte)xVal[3]);
			Bf192.AddInPlace(yVal, dst, tmp, 0);
			JavaSystem.Arraycopy(xTag, 0 * Bf192.LIMBS, yTag, dst, Bf192.LIMBS);
			Bf192.Mul(tmp, 0, betaSq, 0, xTag, 1 * Bf192.LIMBS);
			Bf192.AddInPlace(yTag, dst, tmp, 0);
			Bf192.Mul(tmp, 0, betaSq1, 0, xTag, 2 * Bf192.LIMBS);
			Bf192.AddInPlace(yTag, dst, tmp, 0);
			Bf192.Mul(tmp, 0, betaCube, 0, xTag, 3 * Bf192.LIMBS);
			Bf192.AddInPlace(yTag, dst, tmp, 0);
			Bf192.Mul(betaSq, 0, betaSq, 0, betaSq, 0);
			Bf192.Mul(betaSq1, 0, betaSq1, 0, betaSq1, 0);
			Bf192.Mul(betaCube, 0, betaCube, 0, betaCube, 0);
		}
	}

	internal static void InvNormToConjugatesProver256(long[] yVal, long[] yTag, byte[] xVal, long[] xTag) {
		long[] beta4 = new long[Bf256.LIMBS];
		Bf256.Add(beta4, 0, Bf256.ALPHA[5], 0, Bf256.ALPHA[3], 0);
		long[] betaSq = (long[])((long[])beta4.Clone());
		long[] betaSq1 = new long[Bf256.LIMBS];
		Bf256.Mul(betaSq1, 0, beta4, 0, beta4, 0);
		long[] betaCube = new long[Bf256.LIMBS];
		Bf256.Mul(betaCube, 0, betaSq1, 0, beta4, 0);
		long[] tmp = new long[Bf256.LIMBS];
		long[] one = new long[Bf256.LIMBS];
		Bf256.One(one, 0);
		for (int i = 0; i < 4; i++) {
			int dst = i * Bf256.LIMBS;
			Bf256.MulBit(yVal, dst, one, 0, (sbyte)xVal[0]);
			Bf256.MulBit(tmp, 0, betaSq, 0, (sbyte)xVal[1]);
			Bf256.AddInPlace(yVal, dst, tmp, 0);
			Bf256.MulBit(tmp, 0, betaSq1, 0, (sbyte)xVal[2]);
			Bf256.AddInPlace(yVal, dst, tmp, 0);
			Bf256.MulBit(tmp, 0, betaCube, 0, (sbyte)xVal[3]);
			Bf256.AddInPlace(yVal, dst, tmp, 0);
			JavaSystem.Arraycopy(xTag, 0 * Bf256.LIMBS, yTag, dst, Bf256.LIMBS);
			Bf256.Mul(tmp, 0, betaSq, 0, xTag, 1 * Bf256.LIMBS);
			Bf256.AddInPlace(yTag, dst, tmp, 0);
			Bf256.Mul(tmp, 0, betaSq1, 0, xTag, 2 * Bf256.LIMBS);
			Bf256.AddInPlace(yTag, dst, tmp, 0);
			Bf256.Mul(tmp, 0, betaCube, 0, xTag, 3 * Bf256.LIMBS);
			Bf256.AddInPlace(yTag, dst, tmp, 0);
			Bf256.Mul(betaSq, 0, betaSq, 0, betaSq, 0);
			Bf256.Mul(betaSq1, 0, betaSq1, 0, betaSq1, 0);
			Bf256.Mul(betaCube, 0, betaCube, 0, betaCube, 0);
		}
	}

	internal static void InvNormToConjugatesVerifier128(long[] yEval, long[] xEval) {
		long[] beta4 = new long[Bf128.LIMBS];
		Bf128.Add(beta4, 0, Bf128.ALPHA[5], 0, Bf128.ALPHA[3], 0);
		long[] betaSq = (long[])((long[])beta4.Clone());
		long[] betaSq1 = new long[Bf128.LIMBS];
		Bf128.Mul(betaSq1, 0, beta4, 0, beta4, 0);
		long[] betaCube = new long[Bf128.LIMBS];
		Bf128.Mul(betaCube, 0, betaSq1, 0, beta4, 0);
		long[] tmp = new long[Bf128.LIMBS];
		for (int i = 0; i < 4; i++) {
			int dst = i * Bf128.LIMBS;
			JavaSystem.Arraycopy(xEval, 0 * Bf128.LIMBS, yEval, dst, Bf128.LIMBS);
			Bf128.Mul(tmp, 0, betaSq, 0, xEval, 1 * Bf128.LIMBS);
			Bf128.AddInPlace(yEval, dst, tmp, 0);
			Bf128.Mul(tmp, 0, betaSq1, 0, xEval, 2 * Bf128.LIMBS);
			Bf128.AddInPlace(yEval, dst, tmp, 0);
			Bf128.Mul(tmp, 0, betaCube, 0, xEval, 3 * Bf128.LIMBS);
			Bf128.AddInPlace(yEval, dst, tmp, 0);
			Bf128.Mul(betaSq, 0, betaSq, 0, betaSq, 0);
			Bf128.Mul(betaSq1, 0, betaSq1, 0, betaSq1, 0);
			Bf128.Mul(betaCube, 0, betaCube, 0, betaCube, 0);
		}
	}

	internal static void InvNormToConjugatesVerifier192(long[] yEval, long[] xEval) {
		long[] beta4 = new long[Bf192.LIMBS];
		Bf192.Add(beta4, 0, Bf192.ALPHA[5], 0, Bf192.ALPHA[3], 0);
		long[] betaSq = (long[])((long[])beta4.Clone());
		long[] betaSq1 = new long[Bf192.LIMBS];
		Bf192.Mul(betaSq1, 0, beta4, 0, beta4, 0);
		long[] betaCube = new long[Bf192.LIMBS];
		Bf192.Mul(betaCube, 0, betaSq1, 0, beta4, 0);
		long[] tmp = new long[Bf192.LIMBS];
		for (int i = 0; i < 4; i++) {
			int dst = i * Bf192.LIMBS;
			JavaSystem.Arraycopy(xEval, 0 * Bf192.LIMBS, yEval, dst, Bf192.LIMBS);
			Bf192.Mul(tmp, 0, betaSq, 0, xEval, 1 * Bf192.LIMBS);
			Bf192.AddInPlace(yEval, dst, tmp, 0);
			Bf192.Mul(tmp, 0, betaSq1, 0, xEval, 2 * Bf192.LIMBS);
			Bf192.AddInPlace(yEval, dst, tmp, 0);
			Bf192.Mul(tmp, 0, betaCube, 0, xEval, 3 * Bf192.LIMBS);
			Bf192.AddInPlace(yEval, dst, tmp, 0);
			Bf192.Mul(betaSq, 0, betaSq, 0, betaSq, 0);
			Bf192.Mul(betaSq1, 0, betaSq1, 0, betaSq1, 0);
			Bf192.Mul(betaCube, 0, betaCube, 0, betaCube, 0);
		}
	}

	internal static void InvNormToConjugatesVerifier256(long[] yEval, long[] xEval) {
		long[] beta4 = new long[Bf256.LIMBS];
		Bf256.Add(beta4, 0, Bf256.ALPHA[5], 0, Bf256.ALPHA[3], 0);
		long[] betaSq = (long[])((long[])beta4.Clone());
		long[] betaSq1 = new long[Bf256.LIMBS];
		Bf256.Mul(betaSq1, 0, beta4, 0, beta4, 0);
		long[] betaCube = new long[Bf256.LIMBS];
		Bf256.Mul(betaCube, 0, betaSq1, 0, beta4, 0);
		long[] tmp = new long[Bf256.LIMBS];
		for (int i = 0; i < 4; i++) {
			int dst = i * Bf256.LIMBS;
			JavaSystem.Arraycopy(xEval, 0 * Bf256.LIMBS, yEval, dst, Bf256.LIMBS);
			Bf256.Mul(tmp, 0, betaSq, 0, xEval, 1 * Bf256.LIMBS);
			Bf256.AddInPlace(yEval, dst, tmp, 0);
			Bf256.Mul(tmp, 0, betaSq1, 0, xEval, 2 * Bf256.LIMBS);
			Bf256.AddInPlace(yEval, dst, tmp, 0);
			Bf256.Mul(tmp, 0, betaCube, 0, xEval, 3 * Bf256.LIMBS);
			Bf256.AddInPlace(yEval, dst, tmp, 0);
			Bf256.Mul(betaSq, 0, betaSq, 0, betaSq, 0);
			Bf256.Mul(betaSq1, 0, betaSq1, 0, betaSq1, 0);
			Bf256.Mul(betaCube, 0, betaCube, 0, betaCube, 0);
		}
	}

	// ====== inv_norm_constraints ======
	// faest_aes.c:421 (prover) / faest_aes.c:482 (verifier).
	//
	// Single-element constraint that y * conjugates[1] * conjugates[4] == conjugates[0].
	// Prover splits this into degrees {0, 1, 2} by Schoenemann's product rule.
	internal static void InvNormConstraintsProver128(long[] zDeg0, int z0Off, long[] zDeg1, int z1Off, long[] zDeg2, int z2Off, long[] conj, long[] conjTag, long[] y, long[] yTag, long[] t1, long[] t2) {
		// zDeg0 = yTag * conjTag[1] * conjTag[4]
		Bf128.Mul(t1, 0, yTag, 0, conjTag, 1 * Bf128.LIMBS);
		Bf128.Mul(zDeg0, z0Off, t1, 0, conjTag, 4 * Bf128.LIMBS);
		// zDeg1 = y*ct[1]*ct[4] + yt*ct[1]*c[4] + yt*c[1]*ct[4]
		Bf128.Mul(t1, 0, y, 0, conjTag, 1 * Bf128.LIMBS);
		Bf128.Mul(zDeg1, z1Off, t1, 0, conjTag, 4 * Bf128.LIMBS);
		Bf128.Mul(t1, 0, yTag, 0, conjTag, 1 * Bf128.LIMBS);
		Bf128.Mul(t2, 0, t1, 0, conj, 4 * Bf128.LIMBS);
		Bf128.AddInPlace(zDeg1, z1Off, t2, 0);
		Bf128.Mul(t1, 0, yTag, 0, conj, 1 * Bf128.LIMBS);
		Bf128.Mul(t2, 0, t1, 0, conjTag, 4 * Bf128.LIMBS);
		Bf128.AddInPlace(zDeg1, z1Off, t2, 0);
		// zDeg2 = y*c[1]*ct[4] + y*ct[1]*c[4] + yt*c[1]*c[4] + ct[0]
		Bf128.Mul(t1, 0, y, 0, conj, 1 * Bf128.LIMBS);
		Bf128.Mul(zDeg2, z2Off, t1, 0, conjTag, 4 * Bf128.LIMBS);
		Bf128.Mul(t1, 0, y, 0, conjTag, 1 * Bf128.LIMBS);
		Bf128.Mul(t2, 0, t1, 0, conj, 4 * Bf128.LIMBS);
		Bf128.AddInPlace(zDeg2, z2Off, t2, 0);
		Bf128.Mul(t1, 0, yTag, 0, conj, 1 * Bf128.LIMBS);
		Bf128.Mul(t2, 0, t1, 0, conj, 4 * Bf128.LIMBS);
		Bf128.AddInPlace(zDeg2, z2Off, t2, 0);
		Bf128.AddInPlace(zDeg2, z2Off, conjTag, 0 * Bf128.LIMBS);
	}

	internal static void InvNormConstraintsProver192(long[] zDeg0, int z0Off, long[] zDeg1, int z1Off, long[] zDeg2, int z2Off, long[] conj, long[] conjTag, long[] y, long[] yTag, long[] t1, long[] t2) {
		Bf192.Mul(t1, 0, yTag, 0, conjTag, 1 * Bf192.LIMBS);
		Bf192.Mul(zDeg0, z0Off, t1, 0, conjTag, 4 * Bf192.LIMBS);
		Bf192.Mul(t1, 0, y, 0, conjTag, 1 * Bf192.LIMBS);
		Bf192.Mul(zDeg1, z1Off, t1, 0, conjTag, 4 * Bf192.LIMBS);
		Bf192.Mul(t1, 0, yTag, 0, conjTag, 1 * Bf192.LIMBS);
		Bf192.Mul(t2, 0, t1, 0, conj, 4 * Bf192.LIMBS);
		Bf192.AddInPlace(zDeg1, z1Off, t2, 0);
		Bf192.Mul(t1, 0, yTag, 0, conj, 1 * Bf192.LIMBS);
		Bf192.Mul(t2, 0, t1, 0, conjTag, 4 * Bf192.LIMBS);
		Bf192.AddInPlace(zDeg1, z1Off, t2, 0);
		Bf192.Mul(t1, 0, y, 0, conj, 1 * Bf192.LIMBS);
		Bf192.Mul(zDeg2, z2Off, t1, 0, conjTag, 4 * Bf192.LIMBS);
		Bf192.Mul(t1, 0, y, 0, conjTag, 1 * Bf192.LIMBS);
		Bf192.Mul(t2, 0, t1, 0, conj, 4 * Bf192.LIMBS);
		Bf192.AddInPlace(zDeg2, z2Off, t2, 0);
		Bf192.Mul(t1, 0, yTag, 0, conj, 1 * Bf192.LIMBS);
		Bf192.Mul(t2, 0, t1, 0, conj, 4 * Bf192.LIMBS);
		Bf192.AddInPlace(zDeg2, z2Off, t2, 0);
		Bf192.AddInPlace(zDeg2, z2Off, conjTag, 0 * Bf192.LIMBS);
	}

	internal static void InvNormConstraintsProver256(long[] zDeg0, int z0Off, long[] zDeg1, int z1Off, long[] zDeg2, int z2Off, long[] conj, long[] conjTag, long[] y, long[] yTag, long[] t1, long[] t2) {
		Bf256.Mul(t1, 0, yTag, 0, conjTag, 1 * Bf256.LIMBS);
		Bf256.Mul(zDeg0, z0Off, t1, 0, conjTag, 4 * Bf256.LIMBS);
		Bf256.Mul(t1, 0, y, 0, conjTag, 1 * Bf256.LIMBS);
		Bf256.Mul(zDeg1, z1Off, t1, 0, conjTag, 4 * Bf256.LIMBS);
		Bf256.Mul(t1, 0, yTag, 0, conjTag, 1 * Bf256.LIMBS);
		Bf256.Mul(t2, 0, t1, 0, conj, 4 * Bf256.LIMBS);
		Bf256.AddInPlace(zDeg1, z1Off, t2, 0);
		Bf256.Mul(t1, 0, yTag, 0, conj, 1 * Bf256.LIMBS);
		Bf256.Mul(t2, 0, t1, 0, conjTag, 4 * Bf256.LIMBS);
		Bf256.AddInPlace(zDeg1, z1Off, t2, 0);
		Bf256.Mul(t1, 0, y, 0, conj, 1 * Bf256.LIMBS);
		Bf256.Mul(zDeg2, z2Off, t1, 0, conjTag, 4 * Bf256.LIMBS);
		Bf256.Mul(t1, 0, y, 0, conjTag, 1 * Bf256.LIMBS);
		Bf256.Mul(t2, 0, t1, 0, conj, 4 * Bf256.LIMBS);
		Bf256.AddInPlace(zDeg2, z2Off, t2, 0);
		Bf256.Mul(t1, 0, yTag, 0, conj, 1 * Bf256.LIMBS);
		Bf256.Mul(t2, 0, t1, 0, conj, 4 * Bf256.LIMBS);
		Bf256.AddInPlace(zDeg2, z2Off, t2, 0);
		Bf256.AddInPlace(zDeg2, z2Off, conjTag, 0 * Bf256.LIMBS);
	}

	/// <summary>z = y * c[1] * c[4] + c[0] * delta^2.</summary>
	/// <remarks>
	/// <c>d2</c> is the caller's pre-computed <c>delta * delta</c> — passing it in
	/// avoids redundantly squaring delta on every inner-loop call. <c>t</c> is a
	/// caller-allocated scratch of length <c>BF128.LIMBS</c>.
	/// </remarks>
	internal static void InvNormConstraintsVerifier128(long[] zEval, int zEvalOff, long[] conjEval, long[] yEval, long[] d2, long[] t) {
		Bf128.Mul(t, 0, yEval, 0, conjEval, 1 * Bf128.LIMBS);
		Bf128.Mul(zEval, zEvalOff, t, 0, conjEval, 4 * Bf128.LIMBS);
		Bf128.Mul(t, 0, conjEval, 0 * Bf128.LIMBS, d2, 0);
		Bf128.AddInPlace(zEval, zEvalOff, t, 0);
	}

	internal static void InvNormConstraintsVerifier192(long[] zEval, int zEvalOff, long[] conjEval, long[] yEval, long[] d2, long[] t) {
		Bf192.Mul(t, 0, yEval, 0, conjEval, 1 * Bf192.LIMBS);
		Bf192.Mul(zEval, zEvalOff, t, 0, conjEval, 4 * Bf192.LIMBS);
		Bf192.Mul(t, 0, conjEval, 0 * Bf192.LIMBS, d2, 0);
		Bf192.AddInPlace(zEval, zEvalOff, t, 0);
	}

	internal static void InvNormConstraintsVerifier256(long[] zEval, int zEvalOff, long[] conjEval, long[] yEval, long[] d2, long[] t) {
		Bf256.Mul(t, 0, yEval, 0, conjEval, 1 * Bf256.LIMBS);
		Bf256.Mul(zEval, zEvalOff, t, 0, conjEval, 4 * Bf256.LIMBS);
		Bf256.Mul(t, 0, conjEval, 0 * Bf256.LIMBS, d2, 0);
		Bf256.AddInPlace(zEval, zEvalOff, t, 0);
	}

	// ====== sbox_affine ======
	// faest_aes.c:559 (prover) / faest_aes.c:680 (verifier).
	//
	// Applies the AES S-box affine map (post-inverse part) at the byte_combine
	// level. The 9 coefficients are derived from the standard S-box affine
	// polynomial; when {@code dosq} is true we use the squared (Frobenius-twisted)
	// version with t=1 cyclic shift.
	private static readonly int[] SBOX_AFFINE_X = new int[] { 0x05, 0x09, 0xf9, 0x25, 0xf4, 0x01, 0xb5, 0x8f, 0x63 };

	private static readonly int[] SBOX_AFFINE_X_SQ = new int[] { 0x11, 0x41, 0x07, 0x7d, 0x56, 0x01, 0xfc, 0xcf, 0xc2 };

	private static void SboxAffineConstants128(long[] C, bool dosq) {
		int[] src = dosq ? SBOX_AFFINE_X_SQ : SBOX_AFFINE_X;
		byte[] tmp = new byte[8];
		for (int i = 0; i < 9; i++) {
			for (int j = 0; j < 8; j++) {
				tmp[j] = (byte)((src[i] >>> j) & 1);
			}
			Bf128.ByteCombineBits(C, i * Bf128.LIMBS, tmp, 0);
		}
	}

	private static void SboxAffineConstants192(long[] C, bool dosq) {
		int[] src = dosq ? SBOX_AFFINE_X_SQ : SBOX_AFFINE_X;
		byte[] tmp = new byte[8];
		for (int i = 0; i < 9; i++) {
			for (int j = 0; j < 8; j++) {
				tmp[j] = (byte)((src[i] >>> j) & 1);
			}
			Bf192.ByteCombineBits(C, i * Bf192.LIMBS, tmp, 0);
		}
	}

	private static void SboxAffineConstants256(long[] C, bool dosq) {
		int[] src = dosq ? SBOX_AFFINE_X_SQ : SBOX_AFFINE_X;
		byte[] tmp = new byte[8];
		for (int i = 0; i < 9; i++) {
			for (int j = 0; j < 8; j++) {
				tmp[j] = (byte)((src[i] >>> j) & 1);
			}
			Bf256.ByteCombineBits(C, i * Bf256.LIMBS, tmp, 0);
		}
	}

	internal static void SboxAffineProver128(long[] outDeg0, long[] outDeg1, long[] outDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, bool dosq, int Nst) {
		long[] C = new long[9 * Bf128.LIMBS];
		SboxAffineConstants128(C, dosq);
		int t = dosq ? 1 : 0;
		int Nstb = Nst * 4;
		long[] tmp = new long[Bf128.LIMBS];
		// Zero the accumulators first (callers may pass any state).
		Arrays.Fill(outDeg0, 0, Nstb * Bf128.LIMBS, 0L);
		Arrays.Fill(outDeg1, 0, Nstb * Bf128.LIMBS, 0L);
		Arrays.Fill(outDeg2, 0, Nstb * Bf128.LIMBS, 0L);
		for (int i = 0; i < Nstb; i++) {
			int dst = i * Bf128.LIMBS;
			for (int Cidx = 0; Cidx < 8; Cidx++) {
				int srcIdx = (i * 8 + (Cidx + t) % 8) * Bf128.LIMBS;
				Bf128.Mul(tmp, 0, C, Cidx * Bf128.LIMBS, inDeg2, srcIdx);
				Bf128.AddInPlace(outDeg2, dst, tmp, 0);
				Bf128.Mul(tmp, 0, C, Cidx * Bf128.LIMBS, inDeg1, srcIdx);
				Bf128.AddInPlace(outDeg1, dst, tmp, 0);
				Bf128.Mul(tmp, 0, C, Cidx * Bf128.LIMBS, inDeg0, srcIdx);
				Bf128.AddInPlace(outDeg0, dst, tmp, 0);
			}
			// out_deg2 += C[8]
			Bf128.AddInPlace(outDeg2, dst, C, 8 * Bf128.LIMBS);
		}
	}

	internal static void SboxAffineProver192(long[] outDeg0, long[] outDeg1, long[] outDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, bool dosq, int Nst) {
		long[] C = new long[9 * Bf192.LIMBS];
		SboxAffineConstants192(C, dosq);
		int t = dosq ? 1 : 0;
		int Nstb = Nst * 4;
		long[] tmp = new long[Bf192.LIMBS];
		Arrays.Fill(outDeg0, 0, Nstb * Bf192.LIMBS, 0L);
		Arrays.Fill(outDeg1, 0, Nstb * Bf192.LIMBS, 0L);
		Arrays.Fill(outDeg2, 0, Nstb * Bf192.LIMBS, 0L);
		for (int i = 0; i < Nstb; i++) {
			int dst = i * Bf192.LIMBS;
			for (int Cidx = 0; Cidx < 8; Cidx++) {
				int srcIdx = (i * 8 + (Cidx + t) % 8) * Bf192.LIMBS;
				Bf192.Mul(tmp, 0, C, Cidx * Bf192.LIMBS, inDeg2, srcIdx);
				Bf192.AddInPlace(outDeg2, dst, tmp, 0);
				Bf192.Mul(tmp, 0, C, Cidx * Bf192.LIMBS, inDeg1, srcIdx);
				Bf192.AddInPlace(outDeg1, dst, tmp, 0);
				Bf192.Mul(tmp, 0, C, Cidx * Bf192.LIMBS, inDeg0, srcIdx);
				Bf192.AddInPlace(outDeg0, dst, tmp, 0);
			}
			Bf192.AddInPlace(outDeg2, dst, C, 8 * Bf192.LIMBS);
		}
	}

	internal static void SboxAffineProver256(long[] outDeg0, long[] outDeg1, long[] outDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, bool dosq, int Nst) {
		long[] C = new long[9 * Bf256.LIMBS];
		SboxAffineConstants256(C, dosq);
		int t = dosq ? 1 : 0;
		int Nstb = Nst * 4;
		long[] tmp = new long[Bf256.LIMBS];
		Arrays.Fill(outDeg0, 0, Nstb * Bf256.LIMBS, 0L);
		Arrays.Fill(outDeg1, 0, Nstb * Bf256.LIMBS, 0L);
		Arrays.Fill(outDeg2, 0, Nstb * Bf256.LIMBS, 0L);
		for (int i = 0; i < Nstb; i++) {
			int dst = i * Bf256.LIMBS;
			for (int Cidx = 0; Cidx < 8; Cidx++) {
				int srcIdx = (i * 8 + (Cidx + t) % 8) * Bf256.LIMBS;
				Bf256.Mul(tmp, 0, C, Cidx * Bf256.LIMBS, inDeg2, srcIdx);
				Bf256.AddInPlace(outDeg2, dst, tmp, 0);
				Bf256.Mul(tmp, 0, C, Cidx * Bf256.LIMBS, inDeg1, srcIdx);
				Bf256.AddInPlace(outDeg1, dst, tmp, 0);
				Bf256.Mul(tmp, 0, C, Cidx * Bf256.LIMBS, inDeg0, srcIdx);
				Bf256.AddInPlace(outDeg0, dst, tmp, 0);
			}
			Bf256.AddInPlace(outDeg2, dst, C, 8 * Bf256.LIMBS);
		}
	}

	internal static void SboxAffineVerifier128(long[] outDeg1, long[] inDeg1, long[] delta, bool dosq, int Nst) {
		long[] C = new long[9 * Bf128.LIMBS];
		SboxAffineConstants128(C, dosq);
		int t = dosq ? 1 : 0;
		int Nstb = Nst * 4;
		long[] tmp = new long[Bf128.LIMBS];
		long[] d2 = new long[Bf128.LIMBS];
		Bf128.Mul(d2, 0, delta, 0, delta, 0);
		long[] c8d2 = new long[Bf128.LIMBS];
		Bf128.Mul(c8d2, 0, C, 8 * Bf128.LIMBS, d2, 0);
		Arrays.Fill(outDeg1, 0, Nstb * Bf128.LIMBS, 0L);
		for (int i = 0; i < Nstb; i++) {
			int dst = i * Bf128.LIMBS;
			for (int Cidx = 0; Cidx < 8; Cidx++) {
				int srcIdx = (i * 8 + (Cidx + t) % 8) * Bf128.LIMBS;
				Bf128.Mul(tmp, 0, C, Cidx * Bf128.LIMBS, inDeg1, srcIdx);
				Bf128.AddInPlace(outDeg1, dst, tmp, 0);
			}
			Bf128.AddInPlace(outDeg1, dst, c8d2, 0);
		}
	}

	internal static void SboxAffineVerifier192(long[] outDeg1, long[] inDeg1, long[] delta, bool dosq, int Nst) {
		long[] C = new long[9 * Bf192.LIMBS];
		SboxAffineConstants192(C, dosq);
		int t = dosq ? 1 : 0;
		int Nstb = Nst * 4;
		long[] tmp = new long[Bf192.LIMBS];
		long[] d2 = new long[Bf192.LIMBS];
		Bf192.Mul(d2, 0, delta, 0, delta, 0);
		long[] c8d2 = new long[Bf192.LIMBS];
		Bf192.Mul(c8d2, 0, C, 8 * Bf192.LIMBS, d2, 0);
		Arrays.Fill(outDeg1, 0, Nstb * Bf192.LIMBS, 0L);
		for (int i = 0; i < Nstb; i++) {
			int dst = i * Bf192.LIMBS;
			for (int Cidx = 0; Cidx < 8; Cidx++) {
				int srcIdx = (i * 8 + (Cidx + t) % 8) * Bf192.LIMBS;
				Bf192.Mul(tmp, 0, C, Cidx * Bf192.LIMBS, inDeg1, srcIdx);
				Bf192.AddInPlace(outDeg1, dst, tmp, 0);
			}
			Bf192.AddInPlace(outDeg1, dst, c8d2, 0);
		}
	}

	internal static void SboxAffineVerifier256(long[] outDeg1, long[] inDeg1, long[] delta, bool dosq, int Nst) {
		long[] C = new long[9 * Bf256.LIMBS];
		SboxAffineConstants256(C, dosq);
		int t = dosq ? 1 : 0;
		int Nstb = Nst * 4;
		long[] tmp = new long[Bf256.LIMBS];
		long[] d2 = new long[Bf256.LIMBS];
		Bf256.Mul(d2, 0, delta, 0, delta, 0);
		long[] c8d2 = new long[Bf256.LIMBS];
		Bf256.Mul(c8d2, 0, C, 8 * Bf256.LIMBS, d2, 0);
		Arrays.Fill(outDeg1, 0, Nstb * Bf256.LIMBS, 0L);
		for (int i = 0; i < Nstb; i++) {
			int dst = i * Bf256.LIMBS;
			for (int Cidx = 0; Cidx < 8; Cidx++) {
				int srcIdx = (i * 8 + (Cidx + t) % 8) * Bf256.LIMBS;
				Bf256.Mul(tmp, 0, C, Cidx * Bf256.LIMBS, inDeg1, srcIdx);
				Bf256.AddInPlace(outDeg1, dst, tmp, 0);
			}
			Bf256.AddInPlace(outDeg1, dst, c8d2, 0);
		}
	}

	// ====== mix_columns ======
	// faest_aes.c:907 (prover) / faest_aes.c:1220 (verifier).
	//
	// AES MixColumns at the byte_combine field-element level. The standard {01,02,03}
	// matrix coefficients are encoded as v1 / v2 / v3 (= byteCombineBits of {1,2,3}),
	// optionally squared for the Frobenius-twisted variant.
	private static void MixColumnsCoeffs128(long[] v1, long[] v2, long[] v3, bool dosq) {
		byte[] one = new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 };
		byte[] two = new byte[] { 0, 1, 0, 0, 0, 0, 0, 0 };
		byte[] three = new byte[] { 1, 1, 0, 0, 0, 0, 0, 0 };
		Bf128.ByteCombineBits(v1, 0, one, 0);
		Bf128.ByteCombineBits(v2, 0, two, 0);
		Bf128.ByteCombineBits(v3, 0, three, 0);
		if (dosq) {
			Bf128.Mul(v1, 0, v1, 0, v1, 0);
			Bf128.Mul(v2, 0, v2, 0, v2, 0);
			Bf128.Mul(v3, 0, v3, 0, v3, 0);
		}
	}

	private static void MixColumnsCoeffs192(long[] v1, long[] v2, long[] v3, bool dosq) {
		byte[] one = new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 };
		byte[] two = new byte[] { 0, 1, 0, 0, 0, 0, 0, 0 };
		byte[] three = new byte[] { 1, 1, 0, 0, 0, 0, 0, 0 };
		Bf192.ByteCombineBits(v1, 0, one, 0);
		Bf192.ByteCombineBits(v2, 0, two, 0);
		Bf192.ByteCombineBits(v3, 0, three, 0);
		if (dosq) {
			Bf192.Mul(v1, 0, v1, 0, v1, 0);
			Bf192.Mul(v2, 0, v2, 0, v2, 0);
			Bf192.Mul(v3, 0, v3, 0, v3, 0);
		}
	}

	private static void MixColumnsCoeffs256(long[] v1, long[] v2, long[] v3, bool dosq) {
		byte[] one = new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 };
		byte[] two = new byte[] { 0, 1, 0, 0, 0, 0, 0, 0 };
		byte[] three = new byte[] { 1, 1, 0, 0, 0, 0, 0, 0 };
		Bf256.ByteCombineBits(v1, 0, one, 0);
		Bf256.ByteCombineBits(v2, 0, two, 0);
		Bf256.ByteCombineBits(v3, 0, three, 0);
		if (dosq) {
			Bf256.Mul(v1, 0, v1, 0, v1, 0);
			Bf256.Mul(v2, 0, v2, 0, v2, 0);
			Bf256.Mul(v3, 0, v3, 0, v3, 0);
		}
	}

	/// <summary>
	/// MixColumns row <c>rowK</c> produces output <c>y[i+rowK]</c> as a linear
	/// combination of inputs <c>in[i+0..3]</c> with the row's coefficient pattern
	/// (one of the four cyclic rotations of {v2, v3, v1, v1}).
	/// </summary>
	private static void MixRow128(long[] @out, int outOff, long[] @in, int inOff, long[] cA, long[] cB, long[] cC, long[] cD) {
		long[] t = new long[Bf128.LIMBS];
		Bf128.Mul(@out, outOff, @in, inOff, cA, 0);
		Bf128.Mul(t, 0, @in, inOff + 1 * Bf128.LIMBS, cB, 0);
		Bf128.AddInPlace(@out, outOff, t, 0);
		Bf128.Mul(t, 0, @in, inOff + 2 * Bf128.LIMBS, cC, 0);
		Bf128.AddInPlace(@out, outOff, t, 0);
		Bf128.Mul(t, 0, @in, inOff + 3 * Bf128.LIMBS, cD, 0);
		Bf128.AddInPlace(@out, outOff, t, 0);
	}

	private static void MixRow192(long[] @out, int outOff, long[] @in, int inOff, long[] cA, long[] cB, long[] cC, long[] cD) {
		long[] t = new long[Bf192.LIMBS];
		Bf192.Mul(@out, outOff, @in, inOff, cA, 0);
		Bf192.Mul(t, 0, @in, inOff + 1 * Bf192.LIMBS, cB, 0);
		Bf192.AddInPlace(@out, outOff, t, 0);
		Bf192.Mul(t, 0, @in, inOff + 2 * Bf192.LIMBS, cC, 0);
		Bf192.AddInPlace(@out, outOff, t, 0);
		Bf192.Mul(t, 0, @in, inOff + 3 * Bf192.LIMBS, cD, 0);
		Bf192.AddInPlace(@out, outOff, t, 0);
	}

	private static void MixRow256(long[] @out, int outOff, long[] @in, int inOff, long[] cA, long[] cB, long[] cC, long[] cD) {
		long[] t = new long[Bf256.LIMBS];
		Bf256.Mul(@out, outOff, @in, inOff, cA, 0);
		Bf256.Mul(t, 0, @in, inOff + 1 * Bf256.LIMBS, cB, 0);
		Bf256.AddInPlace(@out, outOff, t, 0);
		Bf256.Mul(t, 0, @in, inOff + 2 * Bf256.LIMBS, cC, 0);
		Bf256.AddInPlace(@out, outOff, t, 0);
		Bf256.Mul(t, 0, @in, inOff + 3 * Bf256.LIMBS, cD, 0);
		Bf256.AddInPlace(@out, outOff, t, 0);
	}

	internal static void MixColumnsProver128(long[] yDeg0, long[] yDeg1, long[] yDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, bool dosq, int Nst) {
		long[] v1 = new long[Bf128.LIMBS];
		long[] v2 = new long[Bf128.LIMBS];
		long[] v3 = new long[Bf128.LIMBS];
		MixColumnsCoeffs128(v1, v2, v3, dosq);
		for (int c = 0; c < Nst; c++) {
			int colOff = 4 * c * Bf128.LIMBS;
			// y[i0]: (v2,v3,v1,v1); y[i1]: (v1,v2,v3,v1); y[i2]: (v1,v1,v2,v3); y[i3]: (v3,v1,v1,v2)
			MixRow128(yDeg2, colOff + 0 * Bf128.LIMBS, inDeg2, colOff, v2, v3, v1, v1);
			MixRow128(yDeg2, colOff + 1 * Bf128.LIMBS, inDeg2, colOff, v1, v2, v3, v1);
			MixRow128(yDeg2, colOff + 2 * Bf128.LIMBS, inDeg2, colOff, v1, v1, v2, v3);
			MixRow128(yDeg2, colOff + 3 * Bf128.LIMBS, inDeg2, colOff, v3, v1, v1, v2);
			MixRow128(yDeg1, colOff + 0 * Bf128.LIMBS, inDeg1, colOff, v2, v3, v1, v1);
			MixRow128(yDeg1, colOff + 1 * Bf128.LIMBS, inDeg1, colOff, v1, v2, v3, v1);
			MixRow128(yDeg1, colOff + 2 * Bf128.LIMBS, inDeg1, colOff, v1, v1, v2, v3);
			MixRow128(yDeg1, colOff + 3 * Bf128.LIMBS, inDeg1, colOff, v3, v1, v1, v2);
			MixRow128(yDeg0, colOff + 0 * Bf128.LIMBS, inDeg0, colOff, v2, v3, v1, v1);
			MixRow128(yDeg0, colOff + 1 * Bf128.LIMBS, inDeg0, colOff, v1, v2, v3, v1);
			MixRow128(yDeg0, colOff + 2 * Bf128.LIMBS, inDeg0, colOff, v1, v1, v2, v3);
			MixRow128(yDeg0, colOff + 3 * Bf128.LIMBS, inDeg0, colOff, v3, v1, v1, v2);
		}
	}

	internal static void MixColumnsProver192(long[] yDeg0, long[] yDeg1, long[] yDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, bool dosq, int Nst) {
		long[] v1 = new long[Bf192.LIMBS];
		long[] v2 = new long[Bf192.LIMBS];
		long[] v3 = new long[Bf192.LIMBS];
		MixColumnsCoeffs192(v1, v2, v3, dosq);
		for (int c = 0; c < Nst; c++) {
			int colOff = 4 * c * Bf192.LIMBS;
			MixRow192(yDeg2, colOff + 0 * Bf192.LIMBS, inDeg2, colOff, v2, v3, v1, v1);
			MixRow192(yDeg2, colOff + 1 * Bf192.LIMBS, inDeg2, colOff, v1, v2, v3, v1);
			MixRow192(yDeg2, colOff + 2 * Bf192.LIMBS, inDeg2, colOff, v1, v1, v2, v3);
			MixRow192(yDeg2, colOff + 3 * Bf192.LIMBS, inDeg2, colOff, v3, v1, v1, v2);
			MixRow192(yDeg1, colOff + 0 * Bf192.LIMBS, inDeg1, colOff, v2, v3, v1, v1);
			MixRow192(yDeg1, colOff + 1 * Bf192.LIMBS, inDeg1, colOff, v1, v2, v3, v1);
			MixRow192(yDeg1, colOff + 2 * Bf192.LIMBS, inDeg1, colOff, v1, v1, v2, v3);
			MixRow192(yDeg1, colOff + 3 * Bf192.LIMBS, inDeg1, colOff, v3, v1, v1, v2);
			MixRow192(yDeg0, colOff + 0 * Bf192.LIMBS, inDeg0, colOff, v2, v3, v1, v1);
			MixRow192(yDeg0, colOff + 1 * Bf192.LIMBS, inDeg0, colOff, v1, v2, v3, v1);
			MixRow192(yDeg0, colOff + 2 * Bf192.LIMBS, inDeg0, colOff, v1, v1, v2, v3);
			MixRow192(yDeg0, colOff + 3 * Bf192.LIMBS, inDeg0, colOff, v3, v1, v1, v2);
		}
	}

	internal static void MixColumnsProver256(long[] yDeg0, long[] yDeg1, long[] yDeg2, long[] inDeg0, long[] inDeg1, long[] inDeg2, bool dosq, int Nst) {
		long[] v1 = new long[Bf256.LIMBS];
		long[] v2 = new long[Bf256.LIMBS];
		long[] v3 = new long[Bf256.LIMBS];
		MixColumnsCoeffs256(v1, v2, v3, dosq);
		for (int c = 0; c < Nst; c++) {
			int colOff = 4 * c * Bf256.LIMBS;
			MixRow256(yDeg2, colOff + 0 * Bf256.LIMBS, inDeg2, colOff, v2, v3, v1, v1);
			MixRow256(yDeg2, colOff + 1 * Bf256.LIMBS, inDeg2, colOff, v1, v2, v3, v1);
			MixRow256(yDeg2, colOff + 2 * Bf256.LIMBS, inDeg2, colOff, v1, v1, v2, v3);
			MixRow256(yDeg2, colOff + 3 * Bf256.LIMBS, inDeg2, colOff, v3, v1, v1, v2);
			MixRow256(yDeg1, colOff + 0 * Bf256.LIMBS, inDeg1, colOff, v2, v3, v1, v1);
			MixRow256(yDeg1, colOff + 1 * Bf256.LIMBS, inDeg1, colOff, v1, v2, v3, v1);
			MixRow256(yDeg1, colOff + 2 * Bf256.LIMBS, inDeg1, colOff, v1, v1, v2, v3);
			MixRow256(yDeg1, colOff + 3 * Bf256.LIMBS, inDeg1, colOff, v3, v1, v1, v2);
			MixRow256(yDeg0, colOff + 0 * Bf256.LIMBS, inDeg0, colOff, v2, v3, v1, v1);
			MixRow256(yDeg0, colOff + 1 * Bf256.LIMBS, inDeg0, colOff, v1, v2, v3, v1);
			MixRow256(yDeg0, colOff + 2 * Bf256.LIMBS, inDeg0, colOff, v1, v1, v2, v3);
			MixRow256(yDeg0, colOff + 3 * Bf256.LIMBS, inDeg0, colOff, v3, v1, v1, v2);
		}
	}

	internal static void MixColumnsVerifier128(long[] yDeg1, long[] inDeg1, bool dosq, int Nst) {
		long[] v1 = new long[Bf128.LIMBS];
		long[] v2 = new long[Bf128.LIMBS];
		long[] v3 = new long[Bf128.LIMBS];
		MixColumnsCoeffs128(v1, v2, v3, dosq);
		for (int c = 0; c < Nst; c++) {
			int colOff = 4 * c * Bf128.LIMBS;
			MixRow128(yDeg1, colOff + 0 * Bf128.LIMBS, inDeg1, colOff, v2, v3, v1, v1);
			MixRow128(yDeg1, colOff + 1 * Bf128.LIMBS, inDeg1, colOff, v1, v2, v3, v1);
			MixRow128(yDeg1, colOff + 2 * Bf128.LIMBS, inDeg1, colOff, v1, v1, v2, v3);
			MixRow128(yDeg1, colOff + 3 * Bf128.LIMBS, inDeg1, colOff, v3, v1, v1, v2);
		}
	}

	internal static void MixColumnsVerifier192(long[] yDeg1, long[] inDeg1, bool dosq, int Nst) {
		long[] v1 = new long[Bf192.LIMBS];
		long[] v2 = new long[Bf192.LIMBS];
		long[] v3 = new long[Bf192.LIMBS];
		MixColumnsCoeffs192(v1, v2, v3, dosq);
		for (int c = 0; c < Nst; c++) {
			int colOff = 4 * c * Bf192.LIMBS;
			MixRow192(yDeg1, colOff + 0 * Bf192.LIMBS, inDeg1, colOff, v2, v3, v1, v1);
			MixRow192(yDeg1, colOff + 1 * Bf192.LIMBS, inDeg1, colOff, v1, v2, v3, v1);
			MixRow192(yDeg1, colOff + 2 * Bf192.LIMBS, inDeg1, colOff, v1, v1, v2, v3);
			MixRow192(yDeg1, colOff + 3 * Bf192.LIMBS, inDeg1, colOff, v3, v1, v1, v2);
		}
	}

	internal static void MixColumnsVerifier256(long[] yDeg1, long[] inDeg1, bool dosq, int Nst) {
		long[] v1 = new long[Bf256.LIMBS];
		long[] v2 = new long[Bf256.LIMBS];
		long[] v3 = new long[Bf256.LIMBS];
		MixColumnsCoeffs256(v1, v2, v3, dosq);
		for (int c = 0; c < Nst; c++) {
			int colOff = 4 * c * Bf256.LIMBS;
			MixRow256(yDeg1, colOff + 0 * Bf256.LIMBS, inDeg1, colOff, v2, v3, v1, v1);
			MixRow256(yDeg1, colOff + 1 * Bf256.LIMBS, inDeg1, colOff, v1, v2, v3, v1);
			MixRow256(yDeg1, colOff + 2 * Bf256.LIMBS, inDeg1, colOff, v1, v1, v2, v3);
			MixRow256(yDeg1, colOff + 3 * Bf256.LIMBS, inDeg1, colOff, v3, v1, v1, v2);
		}
	}

	// ====== inverse_affine (byte + state) ======
	// faest_aes.c:2054 (byte prover) / faest_aes.c:2103 (state prover) /
	// faest_aes.c:2128 (byte verifier) / faest_aes.c:2174 (state verifier).
	//
	// Per-bit linear map: y_bits[i] = x[(i-1)&7] ^ x[(i-3)&7] ^ x[(i-6)&7] ^ c_i,
	// with c_i = 1 only for i in {0, 2}. This inverts the AES S-box affine.
	private static int InvAffineSrc(int bitI, int offset) {
		// offsets: -1, -3, -6 mod 8
		return ((bitI - offset) + 8) & 7;
	}

	internal static void InverseAffineByteProver128(byte[] y, int yOff, long[] yTag, int yTagOff, byte[] x, int xOff, long[] xTag, int xTagOff) {
		for (int i = 0; i < 8; i++) {
			int c = (i == 0 || i == 2) ? 1 : 0;
			y[yOff + i] = (byte)(((sbyte)x[xOff + InvAffineSrc(i, 1)] ^ (sbyte)x[xOff + InvAffineSrc(i, 3)] ^ (sbyte)x[xOff + InvAffineSrc(i, 6)] ^ c) & 1);
			long[] tmp = new long[Bf128.LIMBS];
			Bf128.Add(tmp, 0, xTag, xTagOff + InvAffineSrc(i, 1) * Bf128.LIMBS, xTag, xTagOff + InvAffineSrc(i, 3) * Bf128.LIMBS);
			Bf128.Add(yTag, yTagOff + i * Bf128.LIMBS, tmp, 0, xTag, xTagOff + InvAffineSrc(i, 6) * Bf128.LIMBS);
		}
	}

	internal static void InverseAffineByteProver192(byte[] y, int yOff, long[] yTag, int yTagOff, byte[] x, int xOff, long[] xTag, int xTagOff) {
		for (int i = 0; i < 8; i++) {
			int c = (i == 0 || i == 2) ? 1 : 0;
			y[yOff + i] = (byte)(((sbyte)x[xOff + InvAffineSrc(i, 1)] ^ (sbyte)x[xOff + InvAffineSrc(i, 3)] ^ (sbyte)x[xOff + InvAffineSrc(i, 6)] ^ c) & 1);
			long[] tmp = new long[Bf192.LIMBS];
			Bf192.Add(tmp, 0, xTag, xTagOff + InvAffineSrc(i, 1) * Bf192.LIMBS, xTag, xTagOff + InvAffineSrc(i, 3) * Bf192.LIMBS);
			Bf192.Add(yTag, yTagOff + i * Bf192.LIMBS, tmp, 0, xTag, xTagOff + InvAffineSrc(i, 6) * Bf192.LIMBS);
		}
	}

	internal static void InverseAffineByteProver256(byte[] y, int yOff, long[] yTag, int yTagOff, byte[] x, int xOff, long[] xTag, int xTagOff) {
		for (int i = 0; i < 8; i++) {
			int c = (i == 0 || i == 2) ? 1 : 0;
			y[yOff + i] = (byte)(((sbyte)x[xOff + InvAffineSrc(i, 1)] ^ (sbyte)x[xOff + InvAffineSrc(i, 3)] ^ (sbyte)x[xOff + InvAffineSrc(i, 6)] ^ c) & 1);
			long[] tmp = new long[Bf256.LIMBS];
			Bf256.Add(tmp, 0, xTag, xTagOff + InvAffineSrc(i, 1) * Bf256.LIMBS, xTag, xTagOff + InvAffineSrc(i, 3) * Bf256.LIMBS);
			Bf256.Add(yTag, yTagOff + i * Bf256.LIMBS, tmp, 0, xTag, xTagOff + InvAffineSrc(i, 6) * Bf256.LIMBS);
		}
	}

	internal static void InverseAffineByteVerifier128(long[] yKey, int yKeyOff, long[] xKey, int xKeyOff, long[] delta) {
		long[] tmp = new long[Bf128.LIMBS];
		long[] cDelta = new long[Bf128.LIMBS];
		for (int i = 0; i < 8; i++) {
			int c = (i == 0 || i == 2) ? 1 : 0;
			Bf128.MulBit(cDelta, 0, delta, 0, c);
			Bf128.Add(tmp, 0, xKey, xKeyOff + InvAffineSrc(i, 1) * Bf128.LIMBS, xKey, xKeyOff + InvAffineSrc(i, 3) * Bf128.LIMBS);
			Bf128.AddInPlace(tmp, 0, xKey, xKeyOff + InvAffineSrc(i, 6) * Bf128.LIMBS);
			Bf128.Add(yKey, yKeyOff + i * Bf128.LIMBS, tmp, 0, cDelta, 0);
		}
	}

	internal static void InverseAffineByteVerifier192(long[] yKey, int yKeyOff, long[] xKey, int xKeyOff, long[] delta) {
		long[] tmp = new long[Bf192.LIMBS];
		long[] cDelta = new long[Bf192.LIMBS];
		for (int i = 0; i < 8; i++) {
			int c = (i == 0 || i == 2) ? 1 : 0;
			Bf192.MulBit(cDelta, 0, delta, 0, c);
			Bf192.Add(tmp, 0, xKey, xKeyOff + InvAffineSrc(i, 1) * Bf192.LIMBS, xKey, xKeyOff + InvAffineSrc(i, 3) * Bf192.LIMBS);
			Bf192.AddInPlace(tmp, 0, xKey, xKeyOff + InvAffineSrc(i, 6) * Bf192.LIMBS);
			Bf192.Add(yKey, yKeyOff + i * Bf192.LIMBS, tmp, 0, cDelta, 0);
		}
	}

	internal static void InverseAffineByteVerifier256(long[] yKey, int yKeyOff, long[] xKey, int xKeyOff, long[] delta) {
		long[] tmp = new long[Bf256.LIMBS];
		long[] cDelta = new long[Bf256.LIMBS];
		for (int i = 0; i < 8; i++) {
			int c = (i == 0 || i == 2) ? 1 : 0;
			Bf256.MulBit(cDelta, 0, delta, 0, c);
			Bf256.Add(tmp, 0, xKey, xKeyOff + InvAffineSrc(i, 1) * Bf256.LIMBS, xKey, xKeyOff + InvAffineSrc(i, 3) * Bf256.LIMBS);
			Bf256.AddInPlace(tmp, 0, xKey, xKeyOff + InvAffineSrc(i, 6) * Bf256.LIMBS);
			Bf256.Add(yKey, yKeyOff + i * Bf256.LIMBS, tmp, 0, cDelta, 0);
		}
	}

	internal static void InverseAffineProver128(byte[] y, long[] yTag, byte[] x, long[] xTag, int Nst) {
		int Nstb = Nst * 4;
		for (int i = 0; i < Nstb; i++) {
			InverseAffineByteProver128(y, i * 8, yTag, i * 8 * Bf128.LIMBS, x, i * 8, xTag, i * 8 * Bf128.LIMBS);
		}
	}

	internal static void InverseAffineProver192(byte[] y, long[] yTag, byte[] x, long[] xTag, int Nst) {
		int Nstb = Nst * 4;
		for (int i = 0; i < Nstb; i++) {
			InverseAffineByteProver192(y, i * 8, yTag, i * 8 * Bf192.LIMBS, x, i * 8, xTag, i * 8 * Bf192.LIMBS);
		}
	}

	internal static void InverseAffineProver256(byte[] y, long[] yTag, byte[] x, long[] xTag, int Nst) {
		int Nstb = Nst * 4;
		for (int i = 0; i < Nstb; i++) {
			InverseAffineByteProver256(y, i * 8, yTag, i * 8 * Bf256.LIMBS, x, i * 8, xTag, i * 8 * Bf256.LIMBS);
		}
	}

	internal static void InverseAffineVerifier128(long[] yKey, long[] xKey, long[] delta, int Nst) {
		int Nstb = Nst * 4;
		for (int i = 0; i < Nstb; i++) {
			InverseAffineByteVerifier128(yKey, i * 8 * Bf128.LIMBS, xKey, i * 8 * Bf128.LIMBS, delta);
		}
	}

	internal static void InverseAffineVerifier192(long[] yKey, long[] xKey, long[] delta, int Nst) {
		int Nstb = Nst * 4;
		for (int i = 0; i < Nstb; i++) {
			InverseAffineByteVerifier192(yKey, i * 8 * Bf192.LIMBS, xKey, i * 8 * Bf192.LIMBS, delta);
		}
	}

	internal static void InverseAffineVerifier256(long[] yKey, long[] xKey, long[] delta, int Nst) {
		int Nstb = Nst * 4;
		for (int i = 0; i < Nstb; i++) {
			InverseAffineByteVerifier256(yKey, i * 8 * Bf256.LIMBS, xKey, i * 8 * Bf256.LIMBS, delta);
		}
	}

	// ====== bitwise_mix_column ======
	// faest_aes.c:1583 (prover) / faest_aes.c:1797 (verifier).
	//
	// Bit-level MixColumns over a state of Nst columns × 4 rows × 8 bits.
	// For each column c and row r:
	//   - a_bits = s[r] (8 bits)
	//   - b_bits = xtime(a_bits) — multiplication-by-x in GF(2^8) at bit level
	// Then each output byte is a linear combination of a_bits[r] and b_bits[r]
	// matching the AES MixColumns matrix.
	private static void Xtime128(byte[] aBits, long[] aTag, byte[] bBits, long[] bTag, int r) {
		// b[0] = a[7];      b[1] = a[0] ^ a[7]; b[2] = a[1];      b[3] = a[2] ^ a[7];
		// b[4] = a[3] ^ a[7]; b[5] = a[4]; b[6] = a[5];           b[7] = a[6];
		int ab = r * 8;
		bBits[ab + 0] = aBits[ab + 7];
		bBits[ab + 1] = (byte)(((sbyte)aBits[ab + 0] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 2] = aBits[ab + 1];
		bBits[ab + 3] = (byte)(((sbyte)aBits[ab + 2] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 4] = (byte)(((sbyte)aBits[ab + 3] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 5] = aBits[ab + 4];
		bBits[ab + 6] = aBits[ab + 5];
		bBits[ab + 7] = aBits[ab + 6];
		int abL = ab * Bf128.LIMBS;
		JavaSystem.Arraycopy(aTag, (ab + 7) * Bf128.LIMBS, bTag, abL + 0 * Bf128.LIMBS, Bf128.LIMBS);
		Bf128.Add(bTag, abL + 1 * Bf128.LIMBS, aTag, (ab + 0) * Bf128.LIMBS, aTag, (ab + 7) * Bf128.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 1) * Bf128.LIMBS, bTag, abL + 2 * Bf128.LIMBS, Bf128.LIMBS);
		Bf128.Add(bTag, abL + 3 * Bf128.LIMBS, aTag, (ab + 2) * Bf128.LIMBS, aTag, (ab + 7) * Bf128.LIMBS);
		Bf128.Add(bTag, abL + 4 * Bf128.LIMBS, aTag, (ab + 3) * Bf128.LIMBS, aTag, (ab + 7) * Bf128.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 4) * Bf128.LIMBS, bTag, abL + 5 * Bf128.LIMBS, Bf128.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 5) * Bf128.LIMBS, bTag, abL + 6 * Bf128.LIMBS, Bf128.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 6) * Bf128.LIMBS, bTag, abL + 7 * Bf128.LIMBS, Bf128.LIMBS);
	}

	private static void Xtime192(byte[] aBits, long[] aTag, byte[] bBits, long[] bTag, int r) {
		int ab = r * 8;
		bBits[ab + 0] = aBits[ab + 7];
		bBits[ab + 1] = (byte)(((sbyte)aBits[ab + 0] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 2] = aBits[ab + 1];
		bBits[ab + 3] = (byte)(((sbyte)aBits[ab + 2] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 4] = (byte)(((sbyte)aBits[ab + 3] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 5] = aBits[ab + 4];
		bBits[ab + 6] = aBits[ab + 5];
		bBits[ab + 7] = aBits[ab + 6];
		int abL = ab * Bf192.LIMBS;
		JavaSystem.Arraycopy(aTag, (ab + 7) * Bf192.LIMBS, bTag, abL + 0 * Bf192.LIMBS, Bf192.LIMBS);
		Bf192.Add(bTag, abL + 1 * Bf192.LIMBS, aTag, (ab + 0) * Bf192.LIMBS, aTag, (ab + 7) * Bf192.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 1) * Bf192.LIMBS, bTag, abL + 2 * Bf192.LIMBS, Bf192.LIMBS);
		Bf192.Add(bTag, abL + 3 * Bf192.LIMBS, aTag, (ab + 2) * Bf192.LIMBS, aTag, (ab + 7) * Bf192.LIMBS);
		Bf192.Add(bTag, abL + 4 * Bf192.LIMBS, aTag, (ab + 3) * Bf192.LIMBS, aTag, (ab + 7) * Bf192.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 4) * Bf192.LIMBS, bTag, abL + 5 * Bf192.LIMBS, Bf192.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 5) * Bf192.LIMBS, bTag, abL + 6 * Bf192.LIMBS, Bf192.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 6) * Bf192.LIMBS, bTag, abL + 7 * Bf192.LIMBS, Bf192.LIMBS);
	}

	private static void Xtime256(byte[] aBits, long[] aTag, byte[] bBits, long[] bTag, int r) {
		int ab = r * 8;
		bBits[ab + 0] = aBits[ab + 7];
		bBits[ab + 1] = (byte)(((sbyte)aBits[ab + 0] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 2] = aBits[ab + 1];
		bBits[ab + 3] = (byte)(((sbyte)aBits[ab + 2] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 4] = (byte)(((sbyte)aBits[ab + 3] ^ (sbyte)aBits[ab + 7]) & 1);
		bBits[ab + 5] = aBits[ab + 4];
		bBits[ab + 6] = aBits[ab + 5];
		bBits[ab + 7] = aBits[ab + 6];
		int abL = ab * Bf256.LIMBS;
		JavaSystem.Arraycopy(aTag, (ab + 7) * Bf256.LIMBS, bTag, abL + 0 * Bf256.LIMBS, Bf256.LIMBS);
		Bf256.Add(bTag, abL + 1 * Bf256.LIMBS, aTag, (ab + 0) * Bf256.LIMBS, aTag, (ab + 7) * Bf256.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 1) * Bf256.LIMBS, bTag, abL + 2 * Bf256.LIMBS, Bf256.LIMBS);
		Bf256.Add(bTag, abL + 3 * Bf256.LIMBS, aTag, (ab + 2) * Bf256.LIMBS, aTag, (ab + 7) * Bf256.LIMBS);
		Bf256.Add(bTag, abL + 4 * Bf256.LIMBS, aTag, (ab + 3) * Bf256.LIMBS, aTag, (ab + 7) * Bf256.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 4) * Bf256.LIMBS, bTag, abL + 5 * Bf256.LIMBS, Bf256.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 5) * Bf256.LIMBS, bTag, abL + 6 * Bf256.LIMBS, Bf256.LIMBS);
		JavaSystem.Arraycopy(aTag, (ab + 6) * Bf256.LIMBS, bTag, abL + 7 * Bf256.LIMBS, Bf256.LIMBS);
	}

	internal static void BitwiseMixColumnProver128(byte[] @out, long[] outTag, byte[] s, long[] sTag, int Nst) {
		byte[] aBits = new byte[32];
		long[] aTag = new long[32 * Bf128.LIMBS];
		byte[] bBits = new byte[32];
		long[] bTag = new long[32 * Bf128.LIMBS];
		for (int c = 0; c < Nst; c++) {
			for (int r = 0; r < 4; r++) {
				JavaSystem.Arraycopy(s, 32 * c + 8 * r, aBits, r * 8, 8);
				JavaSystem.Arraycopy(sTag, (32 * c + 8 * r) * Bf128.LIMBS, aTag, r * 8 * Bf128.LIMBS, 8 * Bf128.LIMBS);
				Xtime128(aBits, aTag, bBits, bTag, r);
			}
			for (int ib = 0; ib < 8; ib++) {
				// Upstream rows (rB0, rA1, rA2, rB1, rALast):
				// Row 0: b[0]^a[3]^a[2]^b[1]^a[1]  → (0, 3, 2, 1, 1)
				// Row 1: b[1]^a[0]^a[3]^b[2]^a[2]  → (1, 0, 3, 2, 2)
				// Row 2: b[2]^a[1]^a[0]^b[3]^a[3]  → (2, 1, 0, 3, 3)
				// Row 3: b[3]^a[2]^a[1]^b[0]^a[0]  → (3, 2, 1, 0, 0)
				BitwiseMixRowBit128(@out, outTag, c * 4 + 0, ib, bBits, bTag, aBits, aTag, 0, 3, 2, 1, 1);
				BitwiseMixRowBit128(@out, outTag, c * 4 + 1, ib, bBits, bTag, aBits, aTag, 1, 0, 3, 2, 2);
				BitwiseMixRowBit128(@out, outTag, c * 4 + 2, ib, bBits, bTag, aBits, aTag, 2, 1, 0, 3, 3);
				BitwiseMixRowBit128(@out, outTag, c * 4 + 3, ib, bBits, bTag, aBits, aTag, 3, 2, 1, 0, 0);
			}
		}
	}

	/// <summary>out[dstByte][ib] = b[rB0] ^ a[rA1] ^ a[rA2] ^ b[rB1] ^ a[rALast], at bit position ib.</summary>
	private static void BitwiseMixRowBit128(byte[] @out, long[] outTag, int dstByte, int ib, byte[] bBits, long[] bTag, byte[] aBits, long[] aTag, int rB0, int rA1, int rA2, int rB1, int rALast) {
		int outIdx = (dstByte * 8 + ib);
		@out[outIdx] = (byte)(((sbyte)bBits[rB0 * 8 + ib] ^ (sbyte)aBits[rA1 * 8 + ib] ^ (sbyte)aBits[rA2 * 8 + ib] ^ (sbyte)bBits[rB1 * 8 + ib] ^ (sbyte)aBits[rALast * 8 + ib]) & 1);
		Bf128.Add(outTag, outIdx * Bf128.LIMBS, bTag, (rB0 * 8 + ib) * Bf128.LIMBS, aTag, (rA1 * 8 + ib) * Bf128.LIMBS);
		Bf128.AddInPlace(outTag, outIdx * Bf128.LIMBS, aTag, (rA2 * 8 + ib) * Bf128.LIMBS);
		Bf128.AddInPlace(outTag, outIdx * Bf128.LIMBS, bTag, (rB1 * 8 + ib) * Bf128.LIMBS);
		Bf128.AddInPlace(outTag, outIdx * Bf128.LIMBS, aTag, (rALast * 8 + ib) * Bf128.LIMBS);
	}

	internal static void BitwiseMixColumnProver192(byte[] @out, long[] outTag, byte[] s, long[] sTag, int Nst) {
		byte[] aBits = new byte[32];
		long[] aTag = new long[32 * Bf192.LIMBS];
		byte[] bBits = new byte[32];
		long[] bTag = new long[32 * Bf192.LIMBS];
		for (int c = 0; c < Nst; c++) {
			for (int r = 0; r < 4; r++) {
				JavaSystem.Arraycopy(s, 32 * c + 8 * r, aBits, r * 8, 8);
				JavaSystem.Arraycopy(sTag, (32 * c + 8 * r) * Bf192.LIMBS, aTag, r * 8 * Bf192.LIMBS, 8 * Bf192.LIMBS);
				Xtime192(aBits, aTag, bBits, bTag, r);
			}
			for (int ib = 0; ib < 8; ib++) {
				BitwiseMixRowBit192(@out, outTag, c * 4 + 0, ib, bBits, bTag, aBits, aTag, 0, 3, 2, 1, 1);
				BitwiseMixRowBit192(@out, outTag, c * 4 + 1, ib, bBits, bTag, aBits, aTag, 1, 0, 3, 2, 2);
				BitwiseMixRowBit192(@out, outTag, c * 4 + 2, ib, bBits, bTag, aBits, aTag, 2, 1, 0, 3, 3);
				BitwiseMixRowBit192(@out, outTag, c * 4 + 3, ib, bBits, bTag, aBits, aTag, 3, 2, 1, 0, 0);
			}
		}
	}

	private static void BitwiseMixRowBit192(byte[] @out, long[] outTag, int dstByte, int ib, byte[] bBits, long[] bTag, byte[] aBits, long[] aTag, int rB0, int rA1, int rA2, int rB1, int rALast) {
		int outIdx = (dstByte * 8 + ib);
		@out[outIdx] = (byte)(((sbyte)bBits[rB0 * 8 + ib] ^ (sbyte)aBits[rA1 * 8 + ib] ^ (sbyte)aBits[rA2 * 8 + ib] ^ (sbyte)bBits[rB1 * 8 + ib] ^ (sbyte)aBits[rALast * 8 + ib]) & 1);
		Bf192.Add(outTag, outIdx * Bf192.LIMBS, bTag, (rB0 * 8 + ib) * Bf192.LIMBS, aTag, (rA1 * 8 + ib) * Bf192.LIMBS);
		Bf192.AddInPlace(outTag, outIdx * Bf192.LIMBS, aTag, (rA2 * 8 + ib) * Bf192.LIMBS);
		Bf192.AddInPlace(outTag, outIdx * Bf192.LIMBS, bTag, (rB1 * 8 + ib) * Bf192.LIMBS);
		Bf192.AddInPlace(outTag, outIdx * Bf192.LIMBS, aTag, (rALast * 8 + ib) * Bf192.LIMBS);
	}

	internal static void BitwiseMixColumnProver256(byte[] @out, long[] outTag, byte[] s, long[] sTag, int Nst) {
		byte[] aBits = new byte[32];
		long[] aTag = new long[32 * Bf256.LIMBS];
		byte[] bBits = new byte[32];
		long[] bTag = new long[32 * Bf256.LIMBS];
		for (int c = 0; c < Nst; c++) {
			for (int r = 0; r < 4; r++) {
				JavaSystem.Arraycopy(s, 32 * c + 8 * r, aBits, r * 8, 8);
				JavaSystem.Arraycopy(sTag, (32 * c + 8 * r) * Bf256.LIMBS, aTag, r * 8 * Bf256.LIMBS, 8 * Bf256.LIMBS);
				Xtime256(aBits, aTag, bBits, bTag, r);
			}
			for (int ib = 0; ib < 8; ib++) {
				BitwiseMixRowBit256(@out, outTag, c * 4 + 0, ib, bBits, bTag, aBits, aTag, 0, 3, 2, 1, 1);
				BitwiseMixRowBit256(@out, outTag, c * 4 + 1, ib, bBits, bTag, aBits, aTag, 1, 0, 3, 2, 2);
				BitwiseMixRowBit256(@out, outTag, c * 4 + 2, ib, bBits, bTag, aBits, aTag, 2, 1, 0, 3, 3);
				BitwiseMixRowBit256(@out, outTag, c * 4 + 3, ib, bBits, bTag, aBits, aTag, 3, 2, 1, 0, 0);
			}
		}
	}

	private static void BitwiseMixRowBit256(byte[] @out, long[] outTag, int dstByte, int ib, byte[] bBits, long[] bTag, byte[] aBits, long[] aTag, int rB0, int rA1, int rA2, int rB1, int rALast) {
		int outIdx = (dstByte * 8 + ib);
		@out[outIdx] = (byte)(((sbyte)bBits[rB0 * 8 + ib] ^ (sbyte)aBits[rA1 * 8 + ib] ^ (sbyte)aBits[rA2 * 8 + ib] ^ (sbyte)bBits[rB1 * 8 + ib] ^ (sbyte)aBits[rALast * 8 + ib]) & 1);
		Bf256.Add(outTag, outIdx * Bf256.LIMBS, bTag, (rB0 * 8 + ib) * Bf256.LIMBS, aTag, (rA1 * 8 + ib) * Bf256.LIMBS);
		Bf256.AddInPlace(outTag, outIdx * Bf256.LIMBS, aTag, (rA2 * 8 + ib) * Bf256.LIMBS);
		Bf256.AddInPlace(outTag, outIdx * Bf256.LIMBS, bTag, (rB1 * 8 + ib) * Bf256.LIMBS);
		Bf256.AddInPlace(outTag, outIdx * Bf256.LIMBS, aTag, (rALast * 8 + ib) * Bf256.LIMBS);
	}

	internal static void BitwiseMixColumnVerifier128(long[] outKey, long[] sKeysTag, int Nst) {
		long[] aKey = new long[32 * Bf128.LIMBS];
		long[] bKey = new long[32 * Bf128.LIMBS];
		for (int c = 0; c < Nst; c++) {
			for (int r = 0; r < 4; r++) {
				JavaSystem.Arraycopy(sKeysTag, (32 * c + 8 * r) * Bf128.LIMBS, aKey, r * 8 * Bf128.LIMBS, 8 * Bf128.LIMBS);
			}
			// xtime on key form (no bits, only tag arithmetic).
			for (int r = 0; r < 4; r++) {
				int ab = r * 8 * Bf128.LIMBS;
				JavaSystem.Arraycopy(aKey, ab + 7 * Bf128.LIMBS, bKey, ab + 0 * Bf128.LIMBS, Bf128.LIMBS);
				Bf128.Add(bKey, ab + 1 * Bf128.LIMBS, aKey, ab + 0 * Bf128.LIMBS, aKey, ab + 7 * Bf128.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 1 * Bf128.LIMBS, bKey, ab + 2 * Bf128.LIMBS, Bf128.LIMBS);
				Bf128.Add(bKey, ab + 3 * Bf128.LIMBS, aKey, ab + 2 * Bf128.LIMBS, aKey, ab + 7 * Bf128.LIMBS);
				Bf128.Add(bKey, ab + 4 * Bf128.LIMBS, aKey, ab + 3 * Bf128.LIMBS, aKey, ab + 7 * Bf128.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 4 * Bf128.LIMBS, bKey, ab + 5 * Bf128.LIMBS, Bf128.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 5 * Bf128.LIMBS, bKey, ab + 6 * Bf128.LIMBS, Bf128.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 6 * Bf128.LIMBS, bKey, ab + 7 * Bf128.LIMBS, Bf128.LIMBS);
			}
			for (int ib = 0; ib < 8; ib++) {
				BitwiseMixRowKey128(outKey, c * 4 + 0, ib, bKey, aKey, 0, 3, 2, 1, 1);
				BitwiseMixRowKey128(outKey, c * 4 + 1, ib, bKey, aKey, 1, 0, 3, 2, 2);
				BitwiseMixRowKey128(outKey, c * 4 + 2, ib, bKey, aKey, 2, 1, 0, 3, 3);
				BitwiseMixRowKey128(outKey, c * 4 + 3, ib, bKey, aKey, 3, 2, 1, 0, 0);
			}
		}
	}

	private static void BitwiseMixRowKey128(long[] outKey, int dstByte, int ib, long[] bKey, long[] aKey, int rB0, int rA1, int rA2, int rB1, int rALast) {
		int outIdx = (dstByte * 8 + ib) * Bf128.LIMBS;
		Bf128.Add(outKey, outIdx, bKey, (rB0 * 8 + ib) * Bf128.LIMBS, aKey, (rA1 * 8 + ib) * Bf128.LIMBS);
		Bf128.AddInPlace(outKey, outIdx, aKey, (rA2 * 8 + ib) * Bf128.LIMBS);
		Bf128.AddInPlace(outKey, outIdx, bKey, (rB1 * 8 + ib) * Bf128.LIMBS);
		Bf128.AddInPlace(outKey, outIdx, aKey, (rALast * 8 + ib) * Bf128.LIMBS);
	}

	internal static void BitwiseMixColumnVerifier192(long[] outKey, long[] sKeysTag, int Nst) {
		long[] aKey = new long[32 * Bf192.LIMBS];
		long[] bKey = new long[32 * Bf192.LIMBS];
		for (int c = 0; c < Nst; c++) {
			for (int r = 0; r < 4; r++) {
				JavaSystem.Arraycopy(sKeysTag, (32 * c + 8 * r) * Bf192.LIMBS, aKey, r * 8 * Bf192.LIMBS, 8 * Bf192.LIMBS);
			}
			for (int r = 0; r < 4; r++) {
				int ab = r * 8 * Bf192.LIMBS;
				JavaSystem.Arraycopy(aKey, ab + 7 * Bf192.LIMBS, bKey, ab + 0 * Bf192.LIMBS, Bf192.LIMBS);
				Bf192.Add(bKey, ab + 1 * Bf192.LIMBS, aKey, ab + 0 * Bf192.LIMBS, aKey, ab + 7 * Bf192.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 1 * Bf192.LIMBS, bKey, ab + 2 * Bf192.LIMBS, Bf192.LIMBS);
				Bf192.Add(bKey, ab + 3 * Bf192.LIMBS, aKey, ab + 2 * Bf192.LIMBS, aKey, ab + 7 * Bf192.LIMBS);
				Bf192.Add(bKey, ab + 4 * Bf192.LIMBS, aKey, ab + 3 * Bf192.LIMBS, aKey, ab + 7 * Bf192.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 4 * Bf192.LIMBS, bKey, ab + 5 * Bf192.LIMBS, Bf192.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 5 * Bf192.LIMBS, bKey, ab + 6 * Bf192.LIMBS, Bf192.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 6 * Bf192.LIMBS, bKey, ab + 7 * Bf192.LIMBS, Bf192.LIMBS);
			}
			for (int ib = 0; ib < 8; ib++) {
				BitwiseMixRowKey192(outKey, c * 4 + 0, ib, bKey, aKey, 0, 3, 2, 1, 1);
				BitwiseMixRowKey192(outKey, c * 4 + 1, ib, bKey, aKey, 1, 0, 3, 2, 2);
				BitwiseMixRowKey192(outKey, c * 4 + 2, ib, bKey, aKey, 2, 1, 0, 3, 3);
				BitwiseMixRowKey192(outKey, c * 4 + 3, ib, bKey, aKey, 3, 2, 1, 0, 0);
			}
		}
	}

	private static void BitwiseMixRowKey192(long[] outKey, int dstByte, int ib, long[] bKey, long[] aKey, int rB0, int rA1, int rA2, int rB1, int rALast) {
		int outIdx = (dstByte * 8 + ib) * Bf192.LIMBS;
		Bf192.Add(outKey, outIdx, bKey, (rB0 * 8 + ib) * Bf192.LIMBS, aKey, (rA1 * 8 + ib) * Bf192.LIMBS);
		Bf192.AddInPlace(outKey, outIdx, aKey, (rA2 * 8 + ib) * Bf192.LIMBS);
		Bf192.AddInPlace(outKey, outIdx, bKey, (rB1 * 8 + ib) * Bf192.LIMBS);
		Bf192.AddInPlace(outKey, outIdx, aKey, (rALast * 8 + ib) * Bf192.LIMBS);
	}

	internal static void BitwiseMixColumnVerifier256(long[] outKey, long[] sKeysTag, int Nst) {
		long[] aKey = new long[32 * Bf256.LIMBS];
		long[] bKey = new long[32 * Bf256.LIMBS];
		for (int c = 0; c < Nst; c++) {
			for (int r = 0; r < 4; r++) {
				JavaSystem.Arraycopy(sKeysTag, (32 * c + 8 * r) * Bf256.LIMBS, aKey, r * 8 * Bf256.LIMBS, 8 * Bf256.LIMBS);
			}
			for (int r = 0; r < 4; r++) {
				int ab = r * 8 * Bf256.LIMBS;
				JavaSystem.Arraycopy(aKey, ab + 7 * Bf256.LIMBS, bKey, ab + 0 * Bf256.LIMBS, Bf256.LIMBS);
				Bf256.Add(bKey, ab + 1 * Bf256.LIMBS, aKey, ab + 0 * Bf256.LIMBS, aKey, ab + 7 * Bf256.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 1 * Bf256.LIMBS, bKey, ab + 2 * Bf256.LIMBS, Bf256.LIMBS);
				Bf256.Add(bKey, ab + 3 * Bf256.LIMBS, aKey, ab + 2 * Bf256.LIMBS, aKey, ab + 7 * Bf256.LIMBS);
				Bf256.Add(bKey, ab + 4 * Bf256.LIMBS, aKey, ab + 3 * Bf256.LIMBS, aKey, ab + 7 * Bf256.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 4 * Bf256.LIMBS, bKey, ab + 5 * Bf256.LIMBS, Bf256.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 5 * Bf256.LIMBS, bKey, ab + 6 * Bf256.LIMBS, Bf256.LIMBS);
				JavaSystem.Arraycopy(aKey, ab + 6 * Bf256.LIMBS, bKey, ab + 7 * Bf256.LIMBS, Bf256.LIMBS);
			}
			for (int ib = 0; ib < 8; ib++) {
				BitwiseMixRowKey256(outKey, c * 4 + 0, ib, bKey, aKey, 0, 3, 2, 1, 1);
				BitwiseMixRowKey256(outKey, c * 4 + 1, ib, bKey, aKey, 1, 0, 3, 2, 2);
				BitwiseMixRowKey256(outKey, c * 4 + 2, ib, bKey, aKey, 2, 1, 0, 3, 3);
				BitwiseMixRowKey256(outKey, c * 4 + 3, ib, bKey, aKey, 3, 2, 1, 0, 0);
			}
		}
	}

	private static void BitwiseMixRowKey256(long[] outKey, int dstByte, int ib, long[] bKey, long[] aKey, int rB0, int rA1, int rA2, int rB1, int rALast) {
		int outIdx = (dstByte * 8 + ib) * Bf256.LIMBS;
		Bf256.Add(outKey, outIdx, bKey, (rB0 * 8 + ib) * Bf256.LIMBS, aKey, (rA1 * 8 + ib) * Bf256.LIMBS);
		Bf256.AddInPlace(outKey, outIdx, aKey, (rA2 * 8 + ib) * Bf256.LIMBS);
		Bf256.AddInPlace(outKey, outIdx, bKey, (rB1 * 8 + ib) * Bf256.LIMBS);
		Bf256.AddInPlace(outKey, outIdx, aKey, (rALast * 8 + ib) * Bf256.LIMBS);
	}
}
