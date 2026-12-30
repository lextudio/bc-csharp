namespace Org.BouncyCastle.Crypto.Modes.Gcm;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class Tables4kGcmMultiplier : IGcmMultiplier {
	private byte[] H;

	private long[][] T;

	public virtual void Init(byte[] H) {
		if (T == null) {
			T = Arrays.New<long>(256, 2);
		}
		else if (0 != GcmUtilities.AreEqual(this.H, H)) {
			return;
		}
		this.H = new byte[GcmUtilities.SIZE_BYTES];
		GcmUtilities.Copy(H, this.H);
		// T[0] = 0
		// T[1] = H.p^7
		GcmUtilities.AsLongs(this.H, T[1]);
		GcmUtilities.MultiplyP7(T[1], T[1]);
		for (int n = 2; n < 256; n += 2) {
			// T[2.n] = T[n].p^-1
			GcmUtilities.DivideP(T[n >> 1], T[n]);
			// T[2.n + 1] = T[2.n] + T[1]
			GcmUtilities.Xor(T[n], T[1], T[n + 1]);
		}
	}

	public virtual void MultiplyH(byte[] x) {
		//        long[] z = new long[2];
		//        GCMUtil.copy(T[x[15] & 0xFF], z);
		//        for (int i = 14; i >= 0; --i)
		//        {
		//            GCMUtil.multiplyP8(z);
		//            GCMUtil.xor(z, T[x[i] & 0xFF]);
		//        }
		//        Pack.longToBigEndian(z, x, 0);
		long[] t = T[x[15] & 0xFF];
		long z0 = t[0];
		long z1 = t[1];
		for (int i = 14; i >= 0; --i) {
			t = T[x[i] & 0xFF];
			long c = z1 << 56;
			z1 = t[1] ^ ((z1 >>> 8) | (z0 << 56));
			z0 = t[0] ^ (z0 >>> 8) ^ c ^ (c >>> 1) ^ (c >>> 2) ^ (c >>> 7);
		}
		Pack.LongToBigEndian(z0, x, 0);
		Pack.LongToBigEndian(z1, x, 8);
	}
}
