namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Public key parameters for NaccacheStern cipher. For details on this cipher,
 * please see
 *
 * https://www.gemplus.com/smart/rd/publications/pdf/NS98pkcs.pdf
 */
public partial class NaccacheSternKeyParameters : AsymmetricKeyParameter {
	private BigInteger g;

	private BigInteger n;

	internal int lowerSigmaBound;

	/*
	 * @param privateKey
	 */
	public NaccacheSternKeyParameters(bool privateKey, BigInteger g, BigInteger n, int lowerSigmaBound) : base(privateKey) {
		this.g = g;
		this.n = n;
		this.lowerSigmaBound = lowerSigmaBound;
	}

	/*
	 * @return Returns the g.
	 */
	public virtual BigInteger G {
		get {
			return g;
		}
	}

	/*
	 * @return Returns the lowerSigmaBound.
	 */
	public virtual int LowerSigmaBound {
		get {
			return lowerSigmaBound;
		}
	}

	/*
	 * @return Returns the n.
	 */
	public virtual BigInteger Modulus {
		get {
			return n;
		}
	}
}
