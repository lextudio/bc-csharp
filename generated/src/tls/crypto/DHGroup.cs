namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Carrier class for Diffie-Hellman group parameters.
 */
public partial class DHGroup {
	private readonly BigInteger g;

	private readonly BigInteger p;

	private readonly BigInteger q;

	private readonly int l;

	/*
	 * Base constructor with the prime factor of (p - 1).
	 *
	 * @param p the prime modulus.
	 * @param q specifies the prime factor of (p - 1).
	 * @param g the base generator.
	 */
	public DHGroup(BigInteger p, BigInteger q, BigInteger g, int l) {
		this.p = p;
		this.g = g;
		this.q = q;
		this.l = l;
	}

	public virtual BigInteger G {
		get {
			return g;
		}
	}

	public virtual int L {
		get {
			return l;
		}
	}

	public virtual BigInteger P {
		get {
			return p;
		}
	}

	public virtual BigInteger Q {
		get {
			return q;
		}
	}
}
