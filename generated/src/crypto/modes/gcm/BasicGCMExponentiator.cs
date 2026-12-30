namespace Org.BouncyCastle.Crypto.Modes.Gcm;

using Org.BouncyCastle.Sharpen;

public partial class BasicGcmExponentiator : IGcmExponentiator {
	private long[] x;

	public virtual void Init(byte[] x) {
		this.x = GcmUtilities.AsLongs(x);
	}

	public virtual void ExponentiateX(long pow, byte[] output) {
		// Initial value is little-endian 1
		long[] y = GcmUtilities.OneAsLongs();
		if (pow > 0) {
			long[] powX = new long[GcmUtilities.SIZE_LONGS];
			GcmUtilities.Copy(x, powX);
			do {
				if ((pow & 1L) != 0) {
					GcmUtilities.Multiply(y, powX);
				}
				GcmUtilities.Square(powX, powX);
				pow >>>= 1;
			} while (pow > 0);
		}
		GcmUtilities.AsBytes(y, output);
	}
}
