namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Class representing a simple version of a big decimal. A
/// <c>SimpleBigDecimal</c> is basically a
/// <c>BigInteger</c> with a few digits on the right of
/// the decimal point. The number of (binary) digits on the right of the decimal
/// point is called the <c>scale</c> of the <c>SimpleBigDecimal</c>.
/// Unlike in <c>BigDecimal</c>, the scale is not adjusted
/// automatically, but must be set manually. All <c>SimpleBigDecimal</c>s
/// taking part in the same arithmetic operation must have equal scale. The
/// result of a multiplication of two <c>SimpleBigDecimal</c>s returns a
/// <c>SimpleBigDecimal</c> with double scale.
/// </summary>
internal partial class SimpleBigDecimal {
	//extends Number   // not in J2ME - add compatibility class?
	private readonly BigInteger bigInt;

	private readonly int scale;

	/// <summary>
	/// Returns a <c>SimpleBigDecimal</c> representing the same numerical
	/// value as <c>value</c>.
	/// </summary>
	/// <param name="value">
	/// The value of the <c>SimpleBigDecimal</c> to be
	/// created.
	/// </param>
	/// <param name="scale">
	/// The scale of the <c>SimpleBigDecimal</c> to be
	/// created.
	/// </param>
	/// <returns>The such created <c>SimpleBigDecimal</c>.</returns>
	public static SimpleBigDecimal GetInstance(BigInteger value, int scale) {
		return new SimpleBigDecimal(value.ShiftLeft(scale), scale);
	}

	/// <summary>
	/// Constructor for <c>SimpleBigDecimal</c>. The value of the
	/// constructed <c>SimpleBigDecimal</c> equals <c>bigInt /
	/// 2scale</c>.
	/// </summary>
	/// <param name="bigInt">The <c>bigInt</c> value parameter.</param>
	/// <param name="scale">The scale of the constructed <c>SimpleBigDecimal</c>.</param>
	public SimpleBigDecimal(BigInteger bigInt, int scale) {
		if (scale < 0) {
			throw new System.ArgumentException("scale may not be negative");
		}
		this.bigInt = bigInt;
		this.scale = scale;
	}

	private void CheckScale(SimpleBigDecimal b) {
		if (scale != b.scale) {
			throw new System.ArgumentException("Only SimpleBigDecimal of " + "same scale allowed in arithmetic operations");
		}
	}

	public virtual SimpleBigDecimal AdjustScale(int newScale) {
		if (newScale < 0) {
			throw new System.ArgumentException("scale may not be negative");
		}
		if (newScale == scale) {
			return this;
		}
		return new SimpleBigDecimal(bigInt.ShiftLeft(newScale - scale), newScale);
	}

	public virtual SimpleBigDecimal Add(SimpleBigDecimal b) {
		CheckScale(b);
		return new SimpleBigDecimal(bigInt.Add(b.bigInt), scale);
	}

	public virtual SimpleBigDecimal Add(BigInteger b) {
		return new SimpleBigDecimal(bigInt.Add(b.ShiftLeft(scale)), scale);
	}

	public virtual SimpleBigDecimal Negate() {
		return new SimpleBigDecimal(bigInt.Negate(), scale);
	}

	public virtual SimpleBigDecimal Subtract(SimpleBigDecimal b) {
		return Add(b.Negate());
	}

	public virtual SimpleBigDecimal Subtract(BigInteger b) {
		return new SimpleBigDecimal(bigInt.Subtract(b.ShiftLeft(scale)), scale);
	}

	public virtual SimpleBigDecimal Multiply(SimpleBigDecimal b) {
		CheckScale(b);
		return new SimpleBigDecimal(bigInt.Multiply(b.bigInt), scale + scale);
	}

	public virtual SimpleBigDecimal Multiply(BigInteger b) {
		return new SimpleBigDecimal(bigInt.Multiply(b), scale);
	}

	public virtual SimpleBigDecimal Divide(SimpleBigDecimal b) {
		CheckScale(b);
		BigInteger dividend = bigInt.ShiftLeft(scale);
		return new SimpleBigDecimal(dividend.Divide(b.bigInt), scale);
	}

	public virtual SimpleBigDecimal Divide(BigInteger b) {
		return new SimpleBigDecimal(bigInt.Divide(b), scale);
	}

	public virtual SimpleBigDecimal ShiftLeft(int n) {
		return new SimpleBigDecimal(bigInt.ShiftLeft(n), scale);
	}

	public virtual int CompareTo(SimpleBigDecimal val) {
		CheckScale(val);
		return bigInt.CompareTo(val.bigInt);
	}

	public virtual int CompareTo(BigInteger val) {
		return bigInt.CompareTo(val.ShiftLeft(scale));
	}

	public virtual BigInteger Floor() {
		return bigInt.ShiftRight(scale);
	}

	public virtual BigInteger Round() {
		SimpleBigDecimal oneHalf = new SimpleBigDecimal(IECConstants.One, 1);
		return Add(oneHalf.AdjustScale(scale)).Floor();
	}

	public virtual int IntValue() {
		return Floor().IntValue();
	}

	public virtual long LongValue() {
		return Floor().LongValue();
	}

	/* NON-J2ME compliant.
	public double doubleValue()
	{
	return Double.valueOf(toString()).doubleValue();
	}

	public float floatValue()
	{
	return Float.valueOf(toString()).floatValue();
	}
	 */
	public virtual int GetScale() {
		return scale;
	}

	public override string ToString() {
		if (scale == 0) {
			return bigInt.ToString();
		}
		BigInteger floorBigInt = Floor();
		BigInteger fract = bigInt.Subtract(floorBigInt.ShiftLeft(scale));
		if (bigInt.Signum() == -1) {
			fract = IECConstants.One.ShiftLeft(scale).Subtract(fract);
		}
		if ((floorBigInt.Signum() == -1) && (!(fract.Equals(IECConstants.Zero)))) {
			floorBigInt = floorBigInt.Add(IECConstants.One);
		}
		string leftOfPoint = floorBigInt.ToString();
		char[] fractCharArr = new char[scale];
		string fractStr = fract.ToString(2);
		int fractLen = fractStr.Length;
		int zeroes = scale - fractLen;
		for (int i = 0; i < zeroes; i++) {
			fractCharArr[i] = '0';
		}
		for (int j = 0; j < fractLen; j++) {
			fractCharArr[zeroes + j] = fractStr[j];
		}
		string rightOfPoint = Strings.New(fractCharArr);
		StringBuilder sb = new StringBuilder(leftOfPoint);
		sb.Append(".");
		sb.Append(rightOfPoint);
		return sb.ToString();
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (!(o is SimpleBigDecimal)) {
			return false;
		}
		SimpleBigDecimal other = (SimpleBigDecimal)o;
		return ((bigInt.Equals(other.bigInt)) && (scale == other.scale));
	}

	public override int GetHashCode() {
		return bigInt.GetHashCode() ^ scale;
	}
}
