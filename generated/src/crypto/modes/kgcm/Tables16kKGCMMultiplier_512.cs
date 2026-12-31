namespace Org.BouncyCastle.Crypto.Modes.Kgcm;

using Org.BouncyCastle.Sharpen;

public partial class Tables16kKgcmMultiplier_512 : IKgcmMultiplier {
	private long[][] T;

	public virtual void Init(long[] H) {
		if (T == null) {
			T = Arrays.New<long>(256, KgcmUtil_512.Size);
		}
		else if (KgcmUtil_512.Equal(H, T[1])) {
			return;
		}
		// T[0] = 0
		// T[1] = H
		KgcmUtil_512.Copy(H, T[1]);
		for (int n = 2; n < 256; n += 2) {
			// T[2.n] = x.T[n]
			KgcmUtil_512.MultiplyX(T[n >> 1], T[n]);
			// T[2.n + 1] = T[2.n] + T[1]
			KgcmUtil_512.Add(T[n], T[1], T[n + 1]);
		}
	}

	public virtual void MultiplyH(long[] z) {
		long[] r = new long[KgcmUtil_512.Size];
		KgcmUtil_512.Copy(T[(int)(z[KgcmUtil_512.Size - 1] >>> 56) & 0xFF], r);
		for (int i = (KgcmUtil_512.Size << 3) - 2; i >= 0; --i) {
			KgcmUtil_512.MultiplyX8(r, r);
			KgcmUtil_512.Add(T[(int)(z[i >>> 3] >>> ((i & 7) << 3)) & 0xFF], r, r);
		}
		KgcmUtil_512.Copy(r, z);
	}
}
