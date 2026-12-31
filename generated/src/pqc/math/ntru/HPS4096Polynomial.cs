namespace Org.BouncyCastle.Pqc.Math.Ntru;

using Org.BouncyCastle.Sharpen;
using NtruhpsParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruhpsParameterSet;

/// <summary>Polynomial class for HPS parameters with q = 4096</summary>
public partial class Hps4096Polynomial : HpsPolynomial {
	public Hps4096Polynomial(NtruhpsParameterSet @params) : base(@params) {
	}

	public override byte[] SqToBytes(int len) {
		byte[] r = new byte[len];
		int q = @params.Q();
		int i;
		for (i = 0; i < @params.PackDegree() / 2; i++) {
			r[3 * i + 0] = (byte)(Polynomial.ModQ((this.coeffs[2 * i + 0] & 0xffff), q) & 0xff);
			r[3 * i + 1] = (byte)((Polynomial.ModQ((this.coeffs[2 * i + 0] & 0xffff), q) >>> 8) | ((Polynomial.ModQ((this.coeffs[2 * i + 1] & 0xffff), q) & 0x0f) << 4));
			r[3 * i + 2] = (byte)(Polynomial.ModQ((this.coeffs[2 * i + 1] & 0xffff), q) >>> 4);
		}
		return r;
	}

	public override void SqFromBytes(byte[] a) {
		int i;
		for (i = 0; i < @params.PackDegree() / 2; i++) {
			this.coeffs[2 * i + 0] = (short)(((a[3 * i + 0] & 0xff) >>> 0) | (((short)(a[3 * i + 1] & 0xff) & 0x0f) << 8));
			this.coeffs[2 * i + 1] = (short)(((a[3 * i + 1] & 0xff) >>> 4) | (((short)(a[3 * i + 2] & 0xff) & 0xff) << 4));
		}
		this.coeffs[@params.N() - 1] = 0;
	}
}
