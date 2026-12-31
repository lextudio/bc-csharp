namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using GF256Aes = Org.BouncyCastle.Math.Raw.GF256Aes;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>GF(256) arithmetic helpers for SDitH, port of the reference gf256.c.</summary>
/// <remarks>
/// The generator polynomial is 0x11b = x^8 + x^4 + x^3 + x + 1 (AES polynomial),
/// the multiplicative generator is 0x41 — matching the reference and the f_poly
/// / Lagrangian-coefficient precomputed tables in the submission package.
/// </remarks>
internal sealed partial class SDitHgf256 {
	internal const int GEN = 0x41;

	private static readonly byte[] DEXP;

	private static readonly byte[] DLOG;

	private SDitHgf256() {
	}

	/// <summary>Discrete log in GF(256). log(0) = 0xff by convention.</summary>
	internal static int Dlog(int x) {
		return DLOG[x & 0xff] & 0xff;
	}

	/// <summary>Discrete exp in GF(256).</summary>
	internal static int Dexp(int x) {
		return DEXP[x & 0xff] & 0xff;
	}

	/// <summary>
	/// Performs vz[16] += vx[m] * my[m][16] over GF(256); byte-identical to the
	/// naive per-element form (gf256_vec_mat16cols_muladd_ref_ct) but accumulates
	/// the two 8-byte halves in registers and multiplies via the word-parallel
	/// <see cref="GF256Aes.MulFx8"/> rather than per-element <see cref="GF256Aes.Mul"/>. The
	/// matrix is a flat byte array laid out row-major.
	/// </summary>
	internal static void VecMat16ColsMulAdd(byte[] vz, int vzOff, byte[] vx, int vxOff, byte[] my, int myOff, int m) {
		long z0 = Pack.LittleEndianToLong(vz, vzOff);
		long z1 = Pack.LittleEndianToLong(vz, vzOff + 8);
		for (int i = 0; i < m; ++i) {
			int xi = vx[vxOff + i] & 0xff;
			int rowOff = myOff + i * 16;
			z0 ^= GF256Aes.MulFx8(xi, Pack.LittleEndianToLong(my, rowOff));
			z1 ^= GF256Aes.MulFx8(xi, Pack.LittleEndianToLong(my, rowOff + 8));
		}
		Pack.LongToLittleEndian(z0, vz, vzOff);
		Pack.LongToLittleEndian(z1, vz, vzOff + 8);
	}

	/// <summary>
	/// Performs vz[N] += vx[m] * my[m][N] over GF(256); byte-identical to the
	/// naive per-element form (gf256_vec_mat128cols_muladd_ref_ct, which
	/// hard-codes N = 128) but processes each 8-column block in a register via
	/// the word-parallel <see cref="GF256Aes.MulFx8"/>, with a scalar tail for any
	/// columns past the last full block. For SDitH-cat1 the syndrome length 116
	/// is &lt; 128 and only one slice of width N is used; for higher categories
	/// the matrix is sliced 128 columns at a time and this helper is invoked per
	/// slice. The C reference always zero-pads the slice to 128 columns
	/// regardless of how many y bytes are live.
	/// </summary>
	internal static void VecMatNColsMulAdd(byte[] vz, int vzOff, byte[] vx, int vxOff, byte[] my, int myOff, int m, int n) {
		// Word-parallel over each 8-column block: hold the block accumulator in
		// a register across all m rows (no per-call scratch allocation), then a
		// scalar tail for any columns past the last full block.
		int b = 0;
		for (; b + 8 <= n; b += 8) {
			long z = Pack.LittleEndianToLong(vz, vzOff + b);
			for (int i = 0; i < m; ++i) {
				z ^= GF256Aes.MulFx8(vx[vxOff + i] & 0xff, Pack.LittleEndianToLong(my, myOff + i * n + b));
			}
			Pack.LongToLittleEndian(z, vz, vzOff + b);
		}
		for (; b < n; ++b) {
			int acc = vz[vzOff + b] & 0xff;
			for (int i = 0; i < m; ++i) {
				acc ^= GF256Aes.Mul(vx[vxOff + i] & 0xff, my[myOff + i * n + b] & 0xff);
			}
			vz[vzOff + b] = (byte)acc;
		}
	}

	static SDitHgf256() {
		DEXP = new byte[256];
		DLOG = new byte[256];
		{
			// dexp[0] = 1, dexp[i] = gen * dexp[i-1] for i in [1, 254], dexp[255] = 0.
			int acc = 1;
			DEXP[0] = unchecked((byte)(1));
			for (int i = 1; i < 255; ++i) {
				acc = GF256Aes.Mul(acc, GEN);
				DEXP[i] = (byte)acc;
			}
			DEXP[255] = 0;
			for (int i = 0; i < 256; ++i) {
				DLOG[DEXP[i] & 0xff] = (byte)i;
			}
		}
	}
}
