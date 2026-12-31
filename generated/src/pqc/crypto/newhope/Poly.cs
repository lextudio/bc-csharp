namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class Poly {
	internal static void Add(short[] x, short[] y, short[] z) {
		for (int i = 0; i < Params.N; ++i) {
			z[i] = Reduce.Barrett((short)(x[i] + y[i]));
		}
	}

	internal static void FromBytes(short[] r, byte[] a) {
		for (int i = 0; i < Params.N / 4; ++i) {
			int j = 7 * i;
			int a0 = a[j + 0] & 0xFF;
			int a1 = a[j + 1] & 0xFF;
			int a2 = a[j + 2] & 0xFF;
			int a3 = a[j + 3] & 0xFF;
			int a4 = a[j + 4] & 0xFF;
			int a5 = a[j + 5] & 0xFF;
			int a6 = a[j + 6] & 0xFF;
			int k = 4 * i;
			r[k + 0] = (short)(a0 | ((a1 & 0x3F) << 8));
			r[k + 1] = (short)((a1 >>> 6) | (a2 << 2) | ((a3 & 0x0F) << 10));
			r[k + 2] = (short)((a3 >>> 4) | (a4 << 4) | ((a5 & 0x03) << 12));
			r[k + 3] = (short)((a5 >>> 2) | (a6 << 6));
		}
	}

	internal static void FromNTT(short[] r) {
		Ntt.BitReverse(r);
		Ntt.Core(r, Precomp.OMEGAS_INV_MONTGOMERY);
		Ntt.MulCoefficients(r, Precomp.PSIS_INV_MONTGOMERY);
	}

	internal static void GetNoise(short[] r, byte[] seed, byte nonce) {
		byte[] iv = new byte[8];
		iv[0] = nonce;
		byte[] buf = new byte[4 * Params.N];
		ChaCha20.Process(seed, iv, buf, 0, buf.Length);
		for (int i = 0; i < Params.N; ++i) {
			int t = Pack.BigEndianToInt(buf, i * 4);
			//r[i] = (short)(bitCount(t) + Params.Q - Params.K);
			int d = 0;
			for (int j = 0; j < 8; ++j) {
				d += (t >> j) & 0x01010101;
			}
			int a = ((d >>> 24) + (d >>> 0)) & 0xFF;
			int b = ((d >>> 16) + (d >>> 8)) & 0xFF;
			r[i] = (short)(a + Params.Q - b);
		}
	}

	internal static void PointWise(short[] x, short[] y, short[] z) {
		for (int i = 0; i < Params.N; ++i) {
			int xi = x[i] & 0xFFFF;
			int yi = y[i] & 0xFFFF;
			short t = Reduce.Montgomery(3186 * yi);
			// t is now in Montgomery domain
			z[i] = Reduce.Montgomery(xi * (t & 0xFFFF));
			// z[i] is back in normal domain
		}
	}

	internal static void ToBytes(byte[] r, short[] p) {
		for (int i = 0; i < Params.N / 4; ++i) {
			int j = 4 * i;
			// Make sure that coefficients are in [0,q]
			short t0 = Normalize(p[j + 0]);
			short t1 = Normalize(p[j + 1]);
			short t2 = Normalize(p[j + 2]);
			short t3 = Normalize(p[j + 3]);
			int k = 7 * i;
			r[k + 0] = (byte)t0;
			r[k + 1] = (byte)((t0 >> 8) | (t1 << 6));
			r[k + 2] = (byte)(t1 >> 2);
			r[k + 3] = (byte)((t1 >> 10) | (t2 << 4));
			r[k + 4] = (byte)(t2 >> 4);
			r[k + 5] = (byte)((t2 >> 12) | (t3 << 2));
			r[k + 6] = (byte)(t3 >> 6);
		}
	}

	internal static void ToNTT(short[] r) {
		Ntt.MulCoefficients(r, Precomp.PSIS_BITREV_MONTGOMERY);
		Ntt.Core(r, Precomp.OMEGAS_MONTGOMERY);
	}

	internal static void Uniform(short[] a, byte[] seed) {
		ShakeDigest xof = new ShakeDigest(128);
		xof.BlockUpdate(seed, 0, seed.Length);
		int pos = 0;
		for (; ; ) {
			byte[] output = new byte[256];
			xof.Output(output, 0, output.Length);
			for (int i = 0; i < output.Length; i += 2) {
				int val = (output[i] & 0xFF) | ((output[i + 1] & 0xFF) << 8);
				if (val < 5 * Params.Q) {
					a[pos++] = (short)val;
					if (pos == Params.N) {
						return;
					}
				}
			}
		}
	}

	//    private static int bitCount(int n)
	//    {
	/// <summary>/        return Integer.bitCount(n)</summary>
	//        n = n - ((n >>> 1) & 0x55555555);
	//        n = (n & 0x33333333) + ((n >>> 2) & 0x33333333);
	//        return ((n + (n >>> 4) & 0x0F0F0F0F) * 0x01010101) >>> 24;
	//    }
	private static short Normalize(short x) {
		int t = Reduce.Barrett(x);
		int m = t - Params.Q;
		int c = m >> 31;
		t = m ^ ((t ^ m) & c);
		return (short)t;
	}
}
