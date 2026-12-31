namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using GF256Aes = Org.BouncyCastle.Math.Raw.GF256Aes;

/// <summary>GF(2^32) arithmetic helpers for SDitH, port of the reference gf2p32.c.</summary>
/// <remarks>
/// <para>
/// Tower-field construction:
/// </para><list type="bullet">
///   <item><description>GF(2^16) = GF(256)[X] / (X^2 + X + 0x20), generator 0x118a.</description></item>
///   <item><description>GF(2^32) = GF(2^16)[Y] / (Y^2 + Y + 0x2000), generator 0x8d1f8c20.</description></item>
/// </list>
/// Multiplication is performed via log/exp tables (non-constant-time) for
/// compatibility with the reference; constant-time naive multiplication is also
/// provided for verification. The tables are lazily initialised.
/// </remarks>
internal sealed partial class SDitHgf2p32 {
	internal const int GEN_GF2P16 = 0x118a;

	internal const int GEN_GF2P32 = unchecked((int)0x8d1f8c20);

	internal const int IRRED_CST_GF2P16 = 0x20;

	internal const int IRRED_CST_GF2P32 = 0x2000;

	private static readonly char[] LOG16;

	private static readonly char[] EXP16;

	private static readonly int[] LOG1_32;

	private static readonly char[] EXP1_32_U;

	private static readonly char[] EXP1_32_V;

	private SDitHgf2p32() {
	}

	internal static int MulNaive16(int x, int y) {
		x &= 0xffff;
		y &= 0xffff;
		int xx0 = x & 0xff;
		int xx1 = (x >>> 8) & 0xff;
		int yy0 = y & 0xff;
		int yy1 = (y >>> 8) & 0xff;
		int a0 = GF256Aes.Mul(xx0, yy0);
		int a1 = GF256Aes.Mul(xx0, yy1) ^ GF256Aes.Mul(xx1, yy0);
		int a2 = GF256Aes.Mul(xx1, yy1);
		a1 ^= a2;
		a0 ^= GF256Aes.Mul(IRRED_CST_GF2P16, a2);
		return ((a1 & 0xff) << 8) | (a0 & 0xff);
	}

	internal static int MulNaive(int x, int y) {
		int xx0 = x & 0xffff;
		int xx1 = (x >>> 16) & 0xffff;
		int yy0 = y & 0xffff;
		int yy1 = (y >>> 16) & 0xffff;
		int a0 = MulNaive16(xx0, yy0);
		int a1 = MulNaive16(xx0, yy1) ^ MulNaive16(xx1, yy0);
		int a2 = MulNaive16(xx1, yy1);
		a1 ^= a2;
		a0 ^= MulNaive16(IRRED_CST_GF2P32, a2);
		return (a1 << 16) | (a0 & 0xffff);
	}

	internal static int Dlog(int x) {
		int lu = LOG16[x & 0xffff];
		int lv = LOG16[(x >>> 16) & 0xffff];
		if (lv == 0xffff) {
			return 0x10001 * lu;
		}
		int ldiff = (lu == 0xffff) ? 0xffff : (lu >= lv ? lu - lv : 0xffff + lu - lv);
		long v = ((long)LOG1_32[ldiff] & 0xffffffffL) + 0x10001L * lv;
		return (int)(v % 0xffffffffL);
	}

	internal static int Dexp(int x) {
		long xl = x & 0xffffffffL;
		if (xl == 0xffffffffL) {
			return 0;
		}
		int lv = (int)(xl / 0x10001L);
		int lu = (int)(xl % 0x10001L);
		if (lu == 0) {
			return EXP16[lv] & 0xffff;
		}
		int ru = EXP1_32_U[lu] & 0xffff;
		int rv = EXP1_32_V[lu] & 0xffff;
		int lru = (ru == 0xffff) ? 0xffff : (ru + lv) % 0xffff;
		int lrv = (rv == 0xffff) ? 0xffff : (rv + lv) % 0xffff;
		return ((EXP16[lrv] & 0xffff) << 16) | (EXP16[lru] & 0xffff);
	}

	internal static int DlogPow(int logx, int p) {
		if (logx == unchecked((int)0xffffffff)) {
			return unchecked((int)0xffffffff);
		}
		long v = ((long)p & 0xffffffffL) * ((long)logx & 0xffffffffL);
		return (int)(v % 0xffffffffL);
	}

	internal static int DlogMul(int logx, int logy) {
		if (logx == unchecked((int)0xffffffff) || logy == unchecked((int)0xffffffff)) {
			return unchecked((int)0xffffffff);
		}
		long order = 0xffffffffL;
		long l = ((long)logx & 0xffffffffL) + ((long)logy & 0xffffffffL);
		if (l >= order) {
			l -= order;
		}
		return (int)l;
	}

	internal static int MulTable(int x, int y) {
		return Dexp(DlogMul(Dlog(x), Dlog(y)));
	}

	private static void InitGF2P16Tables() {
		EXP16[0xffff] = unchecked((char)(0));
		EXP16[0] = unchecked((char)(1));
		EXP16[1] = unchecked((char)(GEN_GF2P16));
		for (int i = 2; i < 0x101; ++i) {
			EXP16[i] = (char)MulNaive16(EXP16[i - 1] & 0xffff, GEN_GF2P16);
		}
		for (int i = 0; i < 0x101; ++i) {
			int l = EXP16[i] & 0xffff;
			int l0 = SDitHgf256.Dlog(l & 0xff);
			int l1 = SDitHgf256.Dlog((l >>> 8) & 0xff);
			for (int j = 1; j < 255; ++j) {
				l0 = (l0 == 255) ? 255 : (l0 == 254 ? 0 : l0 + 1);
				l1 = (l1 == 255) ? 255 : (l1 == 254 ? 0 : l1 + 1);
				int e = (SDitHgf256.Dexp(l0) & 0xff) | ((SDitHgf256.Dexp(l1) & 0xff) << 8);
				EXP16[i + 0x101 * j] = (char)e;
			}
		}
		for (int i = 0; i < 65536; ++i) {
			LOG16[EXP16[i]] = (char)i;
		}
	}

	private static void InitGF2P32Tables() {
		int z = 1;
		EXP1_32_U[0] = unchecked((char)(0));
		EXP1_32_V[0] = unchecked((char)(0xffff));
		for (int i = 1; i < 0x10001; ++i) {
			z = MulNaive(z, GEN_GF2P32);
			int zlo = z & 0xffff;
			int zhi = (z >>> 16) & 0xffff;
			int lu = LOG16[zlo];
			int lv = LOG16[zhi];
			EXP1_32_U[i] = (char)lu;
			EXP1_32_V[i] = (char)lv;
			int ldiff = (lu == 0xffff) ? 0xffff : (lu >= lv ? lu - lv : 0xffff + lu - lv);
			long v = (lv == 0) ? i : (0xffffffffL + i - 0x10001L * lv);
			LOG1_32[ldiff] = (int)v;
		}
	}

	static SDitHgf2p32() {
		LOG16 = new char[65536];
		EXP16 = new char[65536];
		LOG1_32 = new int[65536];
		EXP1_32_U = new char[65537];
		EXP1_32_V = new char[65537];
		{
			InitGF2P16Tables();
			InitGF2P32Tables();
		}
	}
}
