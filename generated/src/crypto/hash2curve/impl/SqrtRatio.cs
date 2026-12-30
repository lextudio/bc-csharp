namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * The result of a sqrt_ratio calculation
 */
public partial class SqrtRatio {
	/*
	 * A boolean flag indicating whether the computed value is a quadratic residue (QR) modulo a
	 * specific field. In the context of square root calculations or related operations, this variable
	 * helps distinguish cases where the ratio under consideration has a valid square root (is a QR) or
	 * not.
	 */
	private readonly bool isQR;

	/*
	 * Represents the ratio value resulting from the square root ratio computation.
	 */
	private readonly BigInteger ratio;

	/*
	 * Constructs an instance of SqrtRatio representing the result of a square root ratio computation.
	 *
	 * @param isQR A boolean flag indicating whether the computed value is a quadratic residue (QR)
	 * modulo a specific field. This helps determine if the ratio under consideration has a valid square
	 * root.
	 * @param ratio The ratio value resulting from the square root ratio computation.
	 */
	protected internal SqrtRatio(bool isQR, BigInteger ratio) {
		this.isQR = isQR;
		this.ratio = ratio;
	}

	/*
	 * Checks whether the computed value is a quadratic residue (QR) modulo a specific field.
	 *
	 * @return true if the computed value is a quadratic residue (QR); false otherwise.
	 */
	public virtual bool IsQR() {
		return isQR;
	}

	/*
	 * Retrieves the ratio value resulting from the square root ratio computation.
	 *
	 * @return the ratio value as a BigInteger.
	 */
	public virtual BigInteger GetRatio() {
		return ratio;
	}
}
