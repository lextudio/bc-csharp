namespace Org.BouncyCastle.Crypto.Prng.Drbg;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// General class for providing point pairs for use with DualEC DRBG. See NIST SP 800-90A for further details.
/// </summary>
/// <remarks>
/// Deprecated. Dual_EC_DRBG was withdrawn from SP 800-90A in Revision 1 (2015); see <see cref="DualEcsp800drbg"/>.
/// </remarks>
public partial class DualECPoints {
	private readonly ECPoint p;

	private readonly ECPoint q;

	private readonly int securityStrength;

	private readonly int cofactor;

	/// <summary>Base Constructor.</summary>
	/// <param name="securityStrength">maximum security strength to be associated with these parameters</param>
	/// <param name="p">the P point.</param>
	/// <param name="q">the Q point.</param>
	/// <param name="cofactor">cofactor associated with the domain parameters for the point generation.</param>
	/// <remarks>
	/// The cofactor is used to calculate the output block length (maxOutlen) according to
	/// <code>
	///     max_outlen = largest multiple of 8 less than ((field size in bits) - (13 + log2(cofactor))
	/// </code>
	/// </remarks>
	public DualECPoints(int securityStrength, ECPoint p, ECPoint q, int cofactor) {
		if (!p.Curve.Equals(q.Curve)) {
			throw new System.ArgumentException("points need to be on the same curve");
		}
		this.securityStrength = securityStrength;
		this.p = p;
		this.q = q;
		this.cofactor = cofactor;
	}

	public virtual int SeedLen {
		get {
			return p.Curve.FieldSize;
		}
	}

	public virtual int MaxOutlen {
		get {
			return ((p.Curve.FieldSize - (13 + Log2(cofactor))) / 8) * 8;
		}
	}

	public virtual ECPoint P {
		get {
			return p;
		}
	}

	public virtual ECPoint Q {
		get {
			return q;
		}
	}

	public virtual int SecurityStrength {
		get {
			return securityStrength;
		}
	}

	public virtual int Cofactor {
		get {
			return cofactor;
		}
	}

	private static int Log2(int value) {
		int log = 0;
		while ((value >>= 1) != 0) {
			log++;
		}
		return log;
	}
}
