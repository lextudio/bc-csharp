namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;

public abstract partial class Bits {
	public static uint BitPermuteStep(uint x, uint m, int s) {
		int x_ = unchecked((int)(x));
		int m_ = unchecked((int)(m));
		int t = (x_ ^ (x_ >>> s)) & m_;
		return unchecked((uint)((t ^ (t << s)) ^ x_));
	}

	public static ulong BitPermuteStep(ulong x, ulong m, int s) {
		long x_ = unchecked((long)(x));
		long m_ = unchecked((long)(m));
		long t = (x_ ^ (x_ >>> s)) & m_;
		return unchecked((ulong)((t ^ (t << s)) ^ x_));
	}

	public static uint BitPermuteStepSimple(uint x, uint m, int s) {
		int x_ = unchecked((int)(x));
		int m_ = unchecked((int)(m));
		return unchecked((uint)(((x_ & m_) << s) | ((x_ >>> s) & m_)));
	}

	public static ulong BitPermuteStepSimple(ulong x, ulong m, int s) {
		long x_ = unchecked((long)(x));
		long m_ = unchecked((long)(m));
		return unchecked((ulong)(((x_ & m_) << s) | ((x_ >>> s) & m_)));
	}
}
