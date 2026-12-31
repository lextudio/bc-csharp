namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>The result of a sqrt_ratio calculation</summary>
public partial class SqrtRatio {
	/// <summary>
	/// A boolean flag indicating whether the computed value is a quadratic residue (QR) modulo a
	/// specific field. In the context of square root calculations or related operations, this variable
	/// helps distinguish cases where the ratio under consideration has a valid square root (is a QR) or
	/// not.
	/// </summary>
	private readonly bool isQR;

	/// <summary>Represents the ratio value resulting from the square root ratio computation.</summary>
	private readonly BigInteger ratio;

	/// <summary>
	/// Constructs an instance of SqrtRatio representing the result of a square root ratio computation.
	/// </summary>
	/// <param name="isQR">
	/// A boolean flag indicating whether the computed value is a quadratic residue (QR)
	/// modulo a specific field. This helps determine if the ratio under consideration has a valid square
	/// root.
	/// </param>
	/// <param name="ratio">The ratio value resulting from the square root ratio computation.</param>
	protected internal SqrtRatio(bool isQR, BigInteger ratio) {
		this.isQR = isQR;
		this.ratio = ratio;
	}

	/// <summary>Checks whether the computed value is a quadratic residue (QR) modulo a specific field.</summary>
	/// <value>true if the computed value is a quadratic residue (QR); false otherwise.</value>
	public virtual bool IsQR {
		get {
			return isQR;
		}
	}

	/// <summary>Retrieves the ratio value resulting from the square root ratio computation.</summary>
	/// <value>the ratio value as a BigInteger.</value>
	public virtual BigInteger Ratio {
		get {
			return ratio;
		}
	}
}
