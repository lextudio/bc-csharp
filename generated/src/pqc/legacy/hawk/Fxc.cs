namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;

/*
 * Immutable fixed-point complex value (Q32.32 real and imaginary parts) used to
 * hold the precomputed FFT twiddle factors in {@link Utils#GM_TAB}. The FFT
 * butterflies in {@link HawkEngine} read the {@code re}/{@code im} fields
 * directly and do the arithmetic inline, so no instance methods are needed here.
 */
internal partial class Fxc {
	internal long re;

	// Real part (fixed-point representation)
	internal long im;

	// Imaginary part (fixed-point representation)
	public Fxc(long re, long im) {
		this.re = re;
		this.im = im;
	}

	public override string ToString() {
		return "(" + Strings.Of((re / (double)(1L << 32))) + ", " + Strings.Of((im / (double)(1L << 32))) + ")";
	}

	public override bool Equals(object obj) {
		if ((object)this == (object)obj) {
			return true;
		}
		if (obj == null || this.GetType() != obj.GetType()) {
			return false;
		}
		Fxc other = (Fxc)obj;
		return re == other.re && im == other.im;
	}
}
