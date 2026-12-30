namespace Org.BouncyCastle.Pqc.Math.Ntru;

using Org.BouncyCastle.Sharpen;
using NtruhrssParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruhrssParameterSet;

public partial class Hrss1373Polynomial : HrssPolynomial {
	private const int L = ((1373 + 31) / 32) * 32;

	private const int M = L / 4;

	private const int K = L / 16;

	public Hrss1373Polynomial(NtruhrssParameterSet @params) : base(@params) {
	}

	public override byte[] SqToBytes(int len) {
		byte[] r = new byte[len];
		int i;
		int j;
		short[] t = new short[4];
		for (i = 0; i < @params.PackDegree() / 4; i++) {
			for (j = 0; j < 4; j++) {
				t[j] = (short)Polynomial.ModQ(this.coeffs[4 * i + j] & 0xffff, @params.Q());
			}
			//     t0   t1  t2  t3
			//  r0  8
			//  r1  6 | 2
			//  r2      8
			//  r3      4 | 4
			//  r4          8
			//  r5          2 | 6
			//  r6              8
			r[7 * i + 0] = (byte)(t[0] & 0xff);
			r[7 * i + 1] = (byte)((t[0] >>> 8) | ((t[1] & 0x03) << 6));
			r[7 * i + 2] = (byte)((t[1] >>> 2) & 0xff);
			r[7 * i + 3] = (byte)((t[1] >>> 10) | ((t[2] & 0x0f) << 4));
			r[7 * i + 4] = (byte)((t[2] >>> 4) & 0xff);
			r[7 * i + 5] = (byte)((t[2] >>> 12) | ((t[3] & 0x3f) << 2));
			r[7 * i + 6] = (byte)(t[3] >>> 6);
		}
		// i=NTRU_PACK_DEG/4;
		if (@params.PackDegree() % 4 == 2) {
			t[0] = (short)Polynomial.ModQ(this.coeffs[@params.PackDegree() - 2] & 0xffff, @params.Q());
			t[1] = (short)Polynomial.ModQ(this.coeffs[@params.PackDegree() - 1] & 0xffff, @params.Q());
			r[7 * i + 0] = (byte)(t[0] & 0xff);
			r[7 * i + 1] = (byte)((t[0] >>> 8) | ((t[1] & 0x03) << 6));
			r[7 * i + 2] = (byte)((t[1] >>> 2) & 0xff);
			r[7 * i + 3] = (byte)(t[1] >>> 10);
		}
		return r;
	}

	public override void SqFromBytes(byte[] a) {
		int i;
		for (i = 0; i < @params.PackDegree() / 4; i++) {
			this.coeffs[4 * i + 0] = (short)((a[7 * i + 0] & 0xff) | (((short)(a[7 * i + 1] & 0xff) & 0x3f) << 8));
			this.coeffs[4 * i + 1] = (short)(((a[7 * i + 1] & 0xff) >>> 6) | (((short)(a[7 * i + 2] & 0xff)) << 2) | ((short)(a[7 * i + 3] & 0x0f) << 10));
			this.coeffs[4 * i + 2] = (short)(((a[7 * i + 3] & 0xff) >>> 4) | (((short)(a[7 * i + 4] & 0xff) & 0xff) << 4) | ((short)(a[7 * i + 5] & 0x03) << 12));
			this.coeffs[4 * i + 3] = (short)(((a[7 * i + 5] & 0xff) >>> 2) | (((short)(a[7 * i + 6] & 0xff)) << 6));
		}
		// i=NTRU_PACK_DEG/4;
		if (@params.PackDegree() % 4 == 2) {
			this.coeffs[4 * i + 0] = (short)((sbyte)a[7 * i + 0] | ((a[7 * i + 1] & 0x3f) << 8));
			this.coeffs[4 * i + 1] = (short)(((sbyte)a[7 * i + 1] >>> 6) | (((short)(sbyte)a[7 * i + 2]) << 2) | (((short)(sbyte)a[7 * i + 3] & 0x0f) << 10));
		}
		this.coeffs[@params.N() - 1] = 0;
	}
}
