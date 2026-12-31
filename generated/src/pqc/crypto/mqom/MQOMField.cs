namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using GF256Aes = Org.BouncyCastle.Math.Raw.GF256Aes;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Low-level GF arithmetic for MQOM v2.1. Each field family in MQOM
/// (GF(2), GF(4), GF(16), GF(256), GF(256^2)) has its own packing and
/// multiplication rules; this class is a single place that mirrors the
/// <c>fields_ref.h</c> primitives from the upstream C reference.
/// </summary>
/// <remarks>
/// <para>Element conventions:
/// </para><list type="bullet">
///  <item><description>GF(256): single byte, Rijndael polynomial x^8 + x^4 + x^3 + x + 1
///      (0x11B), primitive element xi = 3.
///  </description></item><item><description>GF(256^2): two-byte little-endian (a1 high, a0 low) for the element
///      a0 + a1 * X with reduction polynomial X^2 + X + 32 over GF(256).
///  </description></item><item><description>GF(16), GF(4), GF(2): right-justified in low bits of a byte, with
///      packing densities 2, 4, 8 elements/byte respectively.
/// </description></item></list>
///
/// <para>Vector ops operate on the natural packed wire format. Subfield
/// embeddings (GF(2) -&gt; GF(256), GF(4) -&gt; GF(256), GF(16) -&gt; GF(256), and
/// lifts of those to GF(256^2)) follow the exact polynomial maps in the
/// reference; KAT-level interop with the C code depends on this.</para>
/// </remarks>
internal sealed partial class MqomField {
	private MqomField() {
	}

	/* ===================================================================
	 * GF(256) -- a single byte, Rijndael polynomial.
	 * =================================================================== */
	internal static void Gf256ConstantVectMult(int a, byte[] b, int bOff, byte[] c, int cOff, int len) {
		// Constant-time c[i] = a * b[i]: word-parallel over eight lanes per long
		// via the shared GF256AES.mulFx8, scalar tail via GF256AES.mul. The previous
		// form had aa==0/aa==1 scalar fast-paths and a per-element bi==0 branch
		// over EXP_TABLE/LOG_TABLE indices, all secret-dependent on the MPCitH
		// path. Byte-identical, table-free, no data-dependent branch.
		int i = 0;
		for (; i + 8 <= len; i += 8) {
			Pack.LongToLittleEndian(GF256Aes.MulFx8(a, Pack.LittleEndianToLong(b, bOff + i)), c, cOff + i);
		}
		for (; i < len; i++) {
			c[cOff + i] = (byte)GF256Aes.Mul(a, b[bOff + i] & 0xFF);
		}
	}

	internal static int Gf256VectMult(byte[] a, int aOff, byte[] b, int bOff, int len) {
		// Constant-time dot product sum_i a[i]*b[i]. Element-wise GF256AES.mul is
		// table-free and handles zero operands correctly, so the previous
		// ai!=0 && bi!=0 branch over EXP_TABLE/LOG_TABLE indices — secret-
		// dependent on the MPCitH path — is gone. Byte-identical.
		int acc = 0;
		for (int i = 0; i < len; i++) {
			acc ^= GF256Aes.Mul(a[aOff + i] & 0xFF, b[bOff + i] & 0xFF);
		}
		return acc & 0xFF;
	}

	/// <summary>
	/// Y[j] = sum_{k=0..j} A[j][k] * X[k] over GF(256), with the n*n matrix
	/// stored row-major, lower-triangular.
	/// </summary>
	/// <remarks>
	/// Output <c>y</c> must NOT alias input <c>x</c> — writing y[j]
	/// would corrupt x[j] before later j iterations read it.
	/// </remarks>
	internal static void Gf256MatMultTriInf(byte[] a, int aOff, byte[] x, int xOff, byte[] y, int yOff, int n) {
		for (int j = 0; j < n; j++) {
			y[yOff + j] = (byte)Gf256VectMult(a, aOff + j * n, x, xOff, j + 1);
		}
	}

	/* ===================================================================
	 * GF(256^2) = GF(256)[X] / (X^2 + X + 32).
	 * Element stored as int with low byte = a0, high byte = a1.
	 * Vectors stored as 2 bytes per element, little-endian.
	 * =================================================================== */
	internal static int Gf256to2Mult(int a, int b) {
		int a0 = a & 0xFF;
		int a1 = (a >>> 8) & 0xFF;
		int b0 = b & 0xFF;
		int b1 = (b >>> 8) & 0xFF;
		int a1b1 = GF256Aes.Mul(a1, b1);
		int a0b0 = GF256Aes.Mul(a0, b0);
		int c0 = a0b0 ^ GF256Aes.Mul(a1b1, 32);
		int c1 = a0b0 ^ GF256Aes.Mul(a0 ^ a1, b0 ^ b1);
		return ((c1 << 8) | c0) & 0xFFFF;
	}

	internal static int Gf256to2GetElt(byte[] vec, int vecOff, int i) {
		int idx = vecOff + 2 * i;
		return (vec[idx] & 0xFF) | ((vec[idx + 1] & 0xFF) << 8);
	}

	internal static void Gf256to2PutElt(byte[] vec, int vecOff, int i, int v) {
		int idx = vecOff + 2 * i;
		vec[idx] = (byte)(v & 0xFF);
		vec[idx + 1] = (byte)((v >>> 8) & 0xFF);
	}

	/// <summary>XOR two packed GF(256^2) vectors: just byte-wise XOR over 2*len bytes.</summary>
	internal static void Gf256to2VectAdd(byte[] a, int aOff, byte[] b, int bOff, byte[] c, int cOff, int len) {
		for (int i = 0; i < 2 * len; i++) {
			c[cOff + i] = (byte)(((sbyte)a[aOff + i] ^ (sbyte)b[bOff + i]) & 0xFF);
		}
	}

	internal static void Gf256to2ConstantVectMult(int a, byte[] b, int bOff, byte[] c, int cOff, int len) {
		for (int i = 0; i < len; i++) {
			int prod = Gf256to2Mult(a, Gf256to2GetElt(b, bOff, i));
			Gf256to2PutElt(c, cOff, i, prod);
		}
	}

	internal static int Gf256to2VectMult(byte[] a, int aOff, byte[] b, int bOff, int len) {
		int acc = 0;
		for (int i = 0; i < len; i++) {
			int ai = Gf256to2GetElt(a, aOff, i);
			int bi = Gf256to2GetElt(b, bOff, i);
			acc ^= Gf256to2Mult(ai, bi);
		}
		return acc & 0xFFFF;
	}

	/// <summary>
	/// Lower-triangular mat·vec over GF(256^2). Matrix is stored as 2*n*n
	/// bytes (row-major, each element 2 bytes). Output <c>y</c> must NOT
	/// alias input <c>x</c>.
	/// </summary>
	internal static void Gf256to2MatMultTriInf(byte[] a, int aOff, byte[] x, int xOff, byte[] y, int yOff, int n) {
		for (int j = 0; j < n; j++) {
			int acc = 0;
			int rowOff = aOff + j * n * 2;
			for (int k = 0; k <= j; k++) {
				int aJK = Gf256to2GetElt(a, rowOff, k);
				int xK = Gf256to2GetElt(x, xOff, k);
				acc ^= Gf256to2Mult(aJK, xK);
			}
			Gf256to2PutElt(y, yOff, j, acc);
		}
	}

	/* ===================================================================
	 * Subfield embeddings into GF(256) / GF(256^2)
	 * =================================================================== */
	/// <summary>GF(16) -&gt; GF(256) polynomial embedding (from reference gf16_gf256_mult_ref).</summary>
	internal static int Gf16ToGf256(int a16) {
		int x = a16 & 0x0F;
		int acc = (x & 1);
		acc ^= ((-((x >>> 1) & 1)) & 0xE0);
		acc ^= ((-((x >>> 2) & 1)) & 0x5D);
		acc ^= ((-((x >>> 3) & 1)) & 0xB0);
		return acc & 0xFF;
	}

	/// <summary>GF(4) -&gt; GF(256) embedding: a_gf4 = a1*X + a0, lifted via b * mult_0xBC.</summary>
	internal static int Gf4Gf256Mult(int a4, int bGf256) {
		int b = bGf256 & 0xFF;
		int x = GF256Aes.Mul(0xBC, b);
		int t = ((-((a4 >>> 1) & 1)) & x) ^ ((-(a4 & 1)) & b);
		return t & 0xFF;
	}

	/// <summary>GF(16) * GF(256) multiplication.</summary>
	internal static int Gf16Gf256Mult(int a16, int bGf256) {
		int lifted = Gf16ToGf256(a16);
		return GF256Aes.Mul(lifted, bGf256);
	}

	/// <summary>GF(2) * GF(256) multiplication: 0 or b.</summary>
	internal static int Gf2Gf256Mult(int a2, int bGf256) {
		return (a2 & 1) == 0 ? 0 : (bGf256 & 0xFF);
	}

	/* ===================================================================
	 * Packed-byte unpackers (per-element extraction).
	 * =================================================================== */
	internal static int Gf2Unpack(byte[] vec, int vecOff, int i) {
		return ((sbyte)vec[vecOff + (i >>> 3)] >>> (i & 7)) & 1;
	}

	internal static int Gf4Unpack(byte[] vec, int vecOff, int i) {
		return ((sbyte)vec[vecOff + (i >>> 2)] >>> (2 * (i & 3))) & 0x03;
	}

	internal static int Gf16Unpack(byte[] vec, int vecOff, int i) {
		return ((sbyte)vec[vecOff + (i >>> 1)] >>> (4 * (i & 1))) & 0x0F;
	}

	/* ===================================================================
	 * Hybrid base × ext operations.
	 * "ext_base_vect_mult" returns sum_i a_ext[i] * b_base[i] in K.
	 * "ext_base_constant_vect_mult" computes c_ext[i] = a_ext * b_base[i].
	 * "base_ext_constant_vect_mult" computes c_ext[i] = a_base * b_ext[i].
	 * The result is always in the extension field K.
	 * =================================================================== */
	/// <summary>sum_i a_base_packed[i] * b_ext[i] over K = GF(256).</summary>
	internal static int BaseExtVectMult_baseToGf256(int baseLog2, byte[] aBase, int aBaseOff, byte[] bExt, int bExtOff, int n) {
		int acc = 0;
		switch (baseLog2) {
		case 1:
			for (int i = 0; i < n; i++) {
				if (Gf2Unpack(aBase, aBaseOff, i) == 1) {
					acc ^= bExt[bExtOff + i] & 0xFF;
				}
			}
			return acc & 0xFF;
		case 2:
			for (int i = 0; i < n; i++) {
				acc ^= Gf4Gf256Mult(Gf4Unpack(aBase, aBaseOff, i), bExt[bExtOff + i] & 0xFF);
			}
			return acc & 0xFF;
		case 4:
			for (int i = 0; i < n; i++) {
				acc ^= Gf16Gf256Mult(Gf16Unpack(aBase, aBaseOff, i), bExt[bExtOff + i] & 0xFF);
			}
			return acc & 0xFF;
		case 8:
			return Gf256VectMult(aBase, aBaseOff, bExt, bExtOff, n);
		default:
			throw new System.ArgumentException("bad base field log2: " + baseLog2);
		}
	}

	/// <summary>sum_i a_base_packed[i] * b_ext[i] over K = GF(256^2).</summary>
	internal static int BaseExtVectMult_baseToGf256to2(int baseLog2, byte[] aBase, int aBaseOff, byte[] bExt, int bExtOff, int n) {
		int acc = 0;
		for (int i = 0; i < n; i++) {
			int ai;
			switch (baseLog2) {
			case 1:
				ai = Gf2Unpack(aBase, aBaseOff, i);
				break;
			case 2:
				ai = Gf4Unpack(aBase, aBaseOff, i);
				break;
			case 4:
				ai = Gf16Unpack(aBase, aBaseOff, i);
				break;
			case 8:
				ai = aBase[aBaseOff + i] & 0xFF;
				break;
			default:
				throw new System.ArgumentException("bad base field log2: " + baseLog2);
			}
			int bi = Gf256to2GetElt(bExt, bExtOff, i);
			// Embed a (in F) into GF(256^2): subfield element with a1 = 0, a0 = lift_to_gf256(a).
			int aLifted;
			switch (baseLog2) {
			case 1:
				aLifted = ai & 1;
				break;
			case 2:
				// GF(4) element first lifts to GF(256) via gf4Gf256Mult with 1
				aLifted = Gf4Gf256Mult(ai, 1);
				break;
			case 4:
				aLifted = Gf16ToGf256(ai);
				break;
			case 8:
				aLifted = ai;
				break;
			default:
				throw new System.ArgumentException();
			}
			// gf256 * gf256to2: multiply each byte independently by aLifted in GF(256).
			int b0 = bi & 0xFF;
			int b1 = (bi >>> 8) & 0xFF;
			int p0 = GF256Aes.Mul(aLifted, b0);
			int p1 = GF256Aes.Mul(aLifted, b1);
			acc ^= (p0 & 0xFF) | ((p1 & 0xFF) << 8);
		}
		return acc & 0xFFFF;
	}

	/// <summary>
	/// extBaseConstantVectMult: c_ext[i] = a_ext * b_base[i] for K = GF(256).
	/// a is an element of K; b is a packed F-vector; c is a GF(256) vector.
	/// </summary>
	internal static void ExtBaseConstantVectMult_gf256(int baseLog2, int aExt, byte[] bBase, int bBaseOff, byte[] cExt, int cExtOff, int n) {
		for (int i = 0; i < n; i++) {
			int bi;
			switch (baseLog2) {
			case 1:
				bi = Gf2Unpack(bBase, bBaseOff, i);
				break;
			case 2:
				bi = Gf4Unpack(bBase, bBaseOff, i);
				break;
			case 4:
				bi = Gf16Unpack(bBase, bBaseOff, i);
				break;
			case 8:
				bi = bBase[bBaseOff + i] & 0xFF;
				break;
			default:
				throw new System.ArgumentException();
			}
			int prod;
			switch (baseLog2) {
			case 1:
				prod = (bi == 0) ? 0 : (aExt & 0xFF);
				break;
			case 2:
				prod = Gf4Gf256Mult(bi, aExt);
				break;
			case 4:
				prod = Gf16Gf256Mult(bi, aExt);
				break;
			case 8:
				prod = GF256Aes.Mul(aExt, bi);
				break;
			default:
				throw new System.ArgumentException();
			}
			cExt[cExtOff + i] = (byte)(prod & 0xFF);
		}
	}

	/// <summary>
	/// extBaseConstantVectMult for K = GF(256^2). a is K-element (16 bits),
	/// b is packed F-vector, c is a GF(256^2) vector (2 bytes per element).
	/// </summary>
	internal static void ExtBaseConstantVectMult_gf256to2(int baseLog2, int aExt, byte[] bBase, int bBaseOff, byte[] cExt, int cExtOff, int n) {
		for (int i = 0; i < n; i++) {
			int bi;
			switch (baseLog2) {
			case 1:
				bi = Gf2Unpack(bBase, bBaseOff, i);
				break;
			case 2:
				bi = Gf4Unpack(bBase, bBaseOff, i);
				break;
			case 4:
				bi = Gf16Unpack(bBase, bBaseOff, i);
				break;
			case 8:
				bi = bBase[bBaseOff + i] & 0xFF;
				break;
			default:
				throw new System.ArgumentException();
			}
			// F embeds into the GF(256) component of K = GF(256^2) (so the
			// "a1 * X" part stays 0). Lift bi into GF(256) and multiply by aExt
			// bytewise: prod = aExt * lift(bi) treating aExt as (a1, a0).
			int lifted;
			switch (baseLog2) {
			case 1:
				lifted = bi & 1;
				break;
			case 2:
				lifted = Gf4Gf256Mult(bi, 1);
				break;
			case 4:
				lifted = Gf16ToGf256(bi);
				break;
			case 8:
				lifted = bi;
				break;
			default:
				throw new System.ArgumentException();
			}
			int a0 = aExt & 0xFF;
			int a1 = (aExt >>> 8) & 0xFF;
			int p0 = GF256Aes.Mul(a0, lifted);
			int p1 = GF256Aes.Mul(a1, lifted);
			Gf256to2PutElt(cExt, cExtOff, i, ((p1 & 0xFF) << 8) | (p0 & 0xFF));
		}
	}

	/// <summary>
	/// extBaseMatMultTriInf for K = GF(256): Y[j] = sum_{k=0..j} A[j][k] * X[k]
	/// where A is in K^{n*n} (lower-triangular) and X is in F^n (packed).
	/// </summary>
	internal static void ExtBaseMatMultTriInf_gf256(int baseLog2, byte[] a, int aOff, byte[] x, int xOff, byte[] y, int yOff, int n) {
		for (int j = 0; j < n; j++) {
			int acc = 0;
			int rowOff = aOff + j * n;
			for (int k = 0; k <= j; k++) {
				int xk;
				switch (baseLog2) {
				case 1:
					xk = Gf2Unpack(x, xOff, k);
					break;
				case 2:
					xk = Gf4Unpack(x, xOff, k);
					break;
				case 4:
					xk = Gf16Unpack(x, xOff, k);
					break;
				case 8:
					xk = x[xOff + k] & 0xFF;
					break;
				default:
					throw new System.ArgumentException();
				}
				int aJK = a[rowOff + k] & 0xFF;
				int prod;
				switch (baseLog2) {
				case 1:
					prod = (xk == 0) ? 0 : aJK;
					break;
				case 2:
					prod = Gf4Gf256Mult(xk, aJK);
					break;
				case 4:
					prod = Gf16Gf256Mult(xk, aJK);
					break;
				case 8:
					prod = GF256Aes.Mul(aJK, xk);
					break;
				default:
					throw new System.ArgumentException();
				}
				acc ^= prod;
			}
			y[yOff + j] = (byte)(acc & 0xFF);
		}
	}

	/// <summary>extBaseMatMultTriInf for K = GF(256^2).</summary>
	internal static void ExtBaseMatMultTriInf_gf256to2(int baseLog2, byte[] a, int aOff, byte[] x, int xOff, byte[] y, int yOff, int n) {
		for (int j = 0; j < n; j++) {
			int acc = 0;
			int rowOff = aOff + j * n * 2;
			for (int k = 0; k <= j; k++) {
				int xk;
				switch (baseLog2) {
				case 1:
					xk = Gf2Unpack(x, xOff, k);
					break;
				case 2:
					xk = Gf4Unpack(x, xOff, k);
					break;
				case 4:
					xk = Gf16Unpack(x, xOff, k);
					break;
				case 8:
					xk = x[xOff + k] & 0xFF;
					break;
				default:
					throw new System.ArgumentException();
				}
				int aJK = Gf256to2GetElt(a, rowOff, k);
				int lifted;
				switch (baseLog2) {
				case 1:
					lifted = xk & 1;
					break;
				case 2:
					lifted = Gf4Gf256Mult(xk, 1);
					break;
				case 4:
					lifted = Gf16ToGf256(xk);
					break;
				case 8:
					lifted = xk;
					break;
				default:
					throw new System.ArgumentException();
				}
				int a0 = aJK & 0xFF;
				int a1 = (aJK >>> 8) & 0xFF;
				int p0 = GF256Aes.Mul(lifted, a0);
				int p1 = GF256Aes.Mul(lifted, a1);
				acc ^= ((p1 & 0xFF) << 8) | (p0 & 0xFF);
			}
			Gf256to2PutElt(y, yOff, j, acc);
		}
	}

	/* ===================================================================
	 * Gray-code / evaluation point helpers (always over K).
	 * =================================================================== */
	internal static int GrayCodeBitPosition(int i, int nbEvals) {
		int g1 = i ^ (i >>> 1);
		int g2 = (i + 1 < nbEvals) ? (i + 1) ^ ((i + 1) >>> 1) : 0;
		int diff = g1 ^ g2;
		int idx = 0;
		while ((diff & 1) == 0) {
			diff >>>= 1;
			idx++;
		}
		return idx;
	}

	/// <summary>omega_i in K. The C reference uses w_i = gray(i) cast to field_ext_elt.</summary>
	internal static int EvaluationPoint(int i, int extFieldLog2) {
		int g = i ^ (i >>> 1);
		return (extFieldLog2 == 8) ? (g & 0xFF) : (g & 0xFFFF);
	}
}
