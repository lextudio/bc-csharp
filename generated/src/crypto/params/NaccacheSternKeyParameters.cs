namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Public key parameters for NaccacheStern cipher. For details on this cipher,
/// please see
///
/// https://www.gemplus.com/smart/rd/publications/pdf/NS98pkcs.pdf
/// </summary>
public partial class NaccacheSternKeyParameters : AsymmetricKeyParameter {
	private BigInteger g;

	private BigInteger n;

	internal int lowerSigmaBound;

	public NaccacheSternKeyParameters(bool privateKey, BigInteger g, BigInteger n, int lowerSigmaBound) : base(privateKey) {
		this.g = g;
		this.n = n;
		this.lowerSigmaBound = lowerSigmaBound;
	}

	/// <returns>Returns the g.</returns>
	public virtual BigInteger G {
		get {
			return g;
		}
	}

	/// <returns>Returns the lowerSigmaBound.</returns>
	public virtual int LowerSigmaBound {
		get {
			return lowerSigmaBound;
		}
	}

	/// <returns>Returns the n.</returns>
	public virtual BigInteger Modulus {
		get {
			return n;
		}
	}
}
