namespace Org.BouncyCastle.Crypto.Threshold;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class ShamirSplitSecret : ISplitSecret {
	private readonly ShamirSplitSecretShare[] secretShares;

	private readonly Polynomial poly;

	/// <summary>Recombine a set of shares using constant-time GF(256) arithmetic.</summary>
	/// <param name="algorithm">the reduction polynomial the shares were produced over.</param>
	/// <param name="secretShares">the shares to recombine.</param>
	public static ShamirSplitSecret GetInstance(ShamirSecretSplitter.Algorithm algorithm, ShamirSplitSecretShare[] secretShares) {
		return new ShamirSplitSecret(new Polynomial(algorithm), secretShares);
	}

	/// <remarks>
	/// Deprecated. the mode is ignored - see <see cref="ShamirSecretSplitter.Mode"/>. Use
	/// <see cref="ShamirSplitSecret.GetInstance"/>.
	/// </remarks>
	public ShamirSplitSecret(ShamirSecretSplitter.Algorithm algorithm, ShamirSecretSplitter.Mode mode, ShamirSplitSecretShare[] secretShares) : this(new Polynomial(algorithm), secretShares) {
	}

	internal ShamirSplitSecret(Polynomial poly, ShamirSplitSecretShare[] secretShares) {
		this.secretShares = secretShares;
		this.poly = poly;
	}

	public virtual ShamirSplitSecretShare[] SecretShares {
		get {
			return secretShares;
		}
	}

	public virtual ShamirSplitSecret Multiple(int mul) {
		// gfMul reduces the multiplier modulo 256, so any mul with (mul & 0xFF) == 0 is the field's
		// zero element, which would rewrite every share in place to zero and irreversibly destroy the
		// secret. The multiplier is a caller parameter rather than secret material, so rejecting it up
		// front leaks nothing.
		if ((mul & 0xFF) == 0) {
			throw new System.ArgumentException("Invalid input: the multiplier cannot be zero.");
		}
		byte[] ss;
		for (int i = 0; i < secretShares.Length; ++i) {
			ss = secretShares[i].GetEncoded();
			for (int j = 0; j < ss.Length; ++j) {
				ss[j] = poly.GfMul(ss[j] & 0xFF, mul);
			}
			secretShares[i] = new ShamirSplitSecretShare(ss, i + 1);
			Arrays.Clear(ss);
		}
		return this;
	}

	public virtual ShamirSplitSecret Divide(int div) {
		// gfPow/gfMul reduce the operand modulo 256, so any divisor with (div & 0xFF) == 0 - zero, or
		// a multiple of 256 - is the field's zero element. Division by zero is undefined, and every
		// share is rewritten in place, so accepting it would silently overwrite the whole set with
		// zeroes. The divisor is a caller parameter rather than secret material, so rejecting it up
		// front leaks nothing.
		if ((div & 0xFF) == 0) {
			throw new System.ArgumentException("Invalid input: the divisor cannot be zero.");
		}
		// one inversion for the whole set, rather than one for every byte of every share
		int inverse = poly.GfPow(div, unchecked((byte)(254))) & 0xFF;
		byte[] ss;
		for (int i = 0; i < secretShares.Length; ++i) {
			ss = secretShares[i].GetEncoded();
			for (int j = 0; j < ss.Length; ++j) {
				ss[j] = poly.GfMul(ss[j] & 0xFF, inverse);
			}
			secretShares[i] = new ShamirSplitSecretShare(ss, i + 1);
			Arrays.Clear(ss);
		}
		return this;
	}

	public virtual byte[] Secret {
		get {
			int n = secretShares.Length;
			if (n == 0) {
				throw new System.ArgumentException("Invalid input: at least one secret share is required.");
			}
			byte[] r = new byte[n];
			byte[][] splits = new byte[n][];
			try {
				for (int i = 0; i < n; i++) {
					splits[i] = secretShares[i].GetEncoded();
					// the Lagrange coefficient is the product over j != i of x_j / (x_i - x_j): the numerators and
					// denominators are multiplied up separately and inverted once, as x^254 distributes over a
					// product, zero factors included.
					int numerator = 1;
					int denominator = 1;
					for (int j = 0; j < n; j++) {
						if (j != i) {
							numerator = poly.GfMul(numerator, secretShares[j].r & 0xff) & 0xff;
							denominator = poly.GfMul(denominator, (secretShares[i].r ^ secretShares[j].r) & 0xff) & 0xff;
						}
					}
					r[i] = poly.GfMul(numerator, poly.GfPow(denominator, unchecked((byte)(254))) & 0xff);
				}
				return poly.GfVecMul(r, splits);
			}
			finally {
				// the copies of the shares taken above
				for (int i = 0; i < n; i++) {
					Arrays.Clear(splits[i]);
				}
			}
		}
	}

	ISecretShare[] ISplitSecret.GetSecretShares() {
		return SecretShares;
	}
}
