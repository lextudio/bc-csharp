namespace Org.BouncyCastle.Crypto.Modes.Gcm;

using Org.BouncyCastle.Sharpen;

public partial class Tables1kGcmExponentiator : IGcmExponentiator {
	// A lookup table of the power-of-two powers of 'x'
	// - lookupPowX2[i] = x^(2^i)
	private List<object> lookupPowX2;

	public virtual void Init(byte[] x) {
		long[] y = GcmUtilities.AsLongs(x);
		if (lookupPowX2 != null && 0L != GcmUtilities.AreEqual(y, (long[])lookupPowX2.Get(0))) {
			return;
		}
		lookupPowX2 = new ArrayList<object>(8);
		lookupPowX2.Add(y);
	}

	public virtual void ExponentiateX(long pow, byte[] output) {
		long[] y = GcmUtilities.OneAsLongs();
		int bit = 0;
		while (pow > 0) {
			if ((pow & 1L) != 0) {
				GcmUtilities.Multiply(y, GetPowX2(bit));
			}
			++bit;
			pow >>>= 1;
		}
		GcmUtilities.AsBytes(y, output);
	}

	private long[] GetPowX2(int bit) {
		int last = lookupPowX2.Size() - 1;
		if (last < bit) {
			long[] prev = (long[])lookupPowX2.Get(last);
			do {
				long[] next = new long[GcmUtilities.SIZE_LONGS];
				GcmUtilities.Square(prev, next);
				lookupPowX2.Add(next);
				prev = next;
			} while (++last < bit);
		}
		return (long[])lookupPowX2.Get(bit);
	}
}
