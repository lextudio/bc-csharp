namespace Org.BouncyCastle.Crypto.Modes.Kgcm;

using Org.BouncyCastle.Sharpen;

public partial class Tables4kKgcmMultiplier_128 : IKgcmMultiplier {
	private long[][] T;

	public virtual void Init(long[] H) {
		if (T == null) {
			T = Arrays.New<long>(256, KgcmUtil_128.SIZE);
		}
		else if (KgcmUtil_128.Equal(H, T[1])) {
			return;
		}
		// T[0] = 0
		// T[1] = H
		KgcmUtil_128.Copy(H, T[1]);
		for (int n = 2; n < 256; n += 2) {
			// T[2.n] = x.T[n]
			KgcmUtil_128.MultiplyX(T[n >> 1], T[n]);
			// T[2.n + 1] = T[2.n] + T[1]
			KgcmUtil_128.Add(T[n], T[1], T[n + 1]);
		}
	}

	public virtual void MultiplyH(long[] z) {
		long[] r = new long[KgcmUtil_128.SIZE];
		KgcmUtil_128.Copy(T[(int)(z[KgcmUtil_128.SIZE - 1] >>> 56) & 0xFF], r);
		for (int i = (KgcmUtil_128.SIZE << 3) - 2; i >= 0; --i) {
			KgcmUtil_128.MultiplyX8(r, r);
			KgcmUtil_128.Add(T[(int)(z[i >>> 3] >>> ((i & 7) << 3)) & 0xFF], r, r);
		}
		KgcmUtil_128.Copy(r, z);
	}
}
