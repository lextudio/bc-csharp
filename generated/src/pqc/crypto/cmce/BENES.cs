namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;

internal abstract partial class Benes {
	private static readonly long[] TransposeMasks = new long[] { 0x5555555555555555L, 0x3333333333333333L, 0x0F0F0F0F0F0F0F0FL, 0x00FF00FF00FF00FFL, 0x0000FFFF0000FFFFL, 0x00000000FFFFFFFFL };

	protected readonly int SYS_N;

	protected readonly int SYS_T;

	protected readonly int GFBITS;

	public Benes(int n, int t, int m) {
		SYS_N = n;
		SYS_T = t;
		GFBITS = m;
	}

	/* input: in, a 64x64 matrix over GF(2) */
	/* output: out, transpose of in */
	internal static void Transpose64x64(ulong[] @out, ulong[] @in) {
		long[] out_ = ((long[])(object)@out);
		long[] in_ = ((long[])(object)@in);
		Transpose64x64((ulong[])(object)(out_), (ulong[])(object)(in_), 0);
	}

	internal static void Transpose64x64(ulong[] @out, ulong[] @in, int offset) {
		long[] out_ = ((long[])(object)@out);
		long[] in_ = ((long[])(object)@in);
		JavaSystem.Arraycopy(in_, offset, out_, offset, 64);
		int d = 5;
		do {
			long m = TransposeMasks[d];
			int s = 1 << d;
			for (int i = offset; i < offset + 64; i += s * 2) {
				for (int j = i; j < i + s; j += 4) {
					//                    Bits.bitPermuteStep2(ref out[j + s + 0], ref out[j + 0], m, s);
					//                    Bits.bitPermuteStep2(ref out[j + s + 1], ref out[j + 1], m, s);
					//                    Bits.bitPermuteStep2(ref out[j + s + 2], ref out[j + 2], m, s);
					//                    Bits.bitPermuteStep2(ref out[j + s + 3], ref out[j + 3], m, s);
					long lo0 = out_[j + 0];
					long lo1 = out_[j + 1];
					long lo2 = out_[j + 2];
					long lo3 = out_[j + 3];
					long hi0 = out_[j + s + 0];
					long hi1 = out_[j + s + 1];
					long hi2 = out_[j + s + 2];
					long hi3 = out_[j + s + 3];
					long t0 = ((lo0 >>> s) ^ hi0) & m;
					long t1 = ((lo1 >>> s) ^ hi1) & m;
					long t2 = ((lo2 >>> s) ^ hi2) & m;
					long t3 = ((lo3 >>> s) ^ hi3) & m;
					out_[j + 0] = lo0 ^ t0 << s;
					out_[j + 1] = lo1 ^ t1 << s;
					out_[j + 2] = lo2 ^ t2 << s;
					out_[j + 3] = lo3 ^ t3 << s;
					out_[j + s + 0] = hi0 ^ t0;
					out_[j + s + 1] = hi1 ^ t1;
					out_[j + s + 2] = hi2 ^ t2;
					out_[j + s + 3] = hi3 ^ t3;
				}
			}
		} while (--d >= 2);
		do {
			long m = TransposeMasks[d];
			int s = 1 << d;
			for (int i = offset; i < offset + 64; i += s * 2) {
				for (int j = i; j < i + s; ++j) {
					//                    Bits.bitPermuteStep2(ref out[j + s], ref out[j], m, s);
					long lo = out_[j + 0];
					long hi = out_[j + s];
					long t = ((lo >>> s) ^ hi) & m;
					out_[j + 0] = lo ^ t << s;
					out_[j + s] = hi ^ t;
				}
			}
		} while (--d >= 0);
	}

	public abstract void SupportGen(ushort[] s, byte[] c);
}
