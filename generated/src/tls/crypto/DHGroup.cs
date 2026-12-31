namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>Carrier class for Diffie-Hellman group parameters.</summary>
public partial class DHGroup {
	private readonly BigInteger g;

	private readonly BigInteger p;

	private readonly BigInteger q;

	private readonly int l;

	/// <summary>Base constructor with the prime factor of (p - 1).</summary>
	/// <param name="p">the prime modulus.</param>
	/// <param name="q">specifies the prime factor of (p - 1).</param>
	/// <param name="g">the base generator.</param>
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
