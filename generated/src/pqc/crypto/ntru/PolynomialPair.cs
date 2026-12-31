namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/// <summary>Class containing a pair of polynomials.</summary>
/// <remarks>
/// Note that this class is merely a container of two polynomials and does not guarantee the properties for each of them.
/// </remarks>
internal partial class PolynomialPair {
	private readonly Polynomial _a;

	private readonly Polynomial _b;

	public PolynomialPair(Polynomial a, Polynomial b) {
		this._a = a;
		this._b = b;
	}

	public virtual Polynomial F() {
		return this._a;
	}

	public virtual Polynomial G() {
		return this._b;
	}

	public virtual Polynomial R() {
		return this._a;
	}

	public virtual Polynomial M() {
		return this._b;
	}
}
