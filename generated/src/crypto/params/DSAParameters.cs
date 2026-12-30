namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class DsaParameters : ICipherParameters {
	private BigInteger g;

	private BigInteger q;

	private BigInteger p;

	private DsaValidationParameters validation;

	public DsaParameters(BigInteger p, BigInteger q, BigInteger g) {
		this.g = g;
		this.p = p;
		this.q = q;
	}

	public DsaParameters(BigInteger p, BigInteger q, BigInteger g, DsaValidationParameters @params) {
		this.g = g;
		this.p = p;
		this.q = q;
		this.validation = @params;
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

	public virtual BigInteger G {
		get {
			return g;
		}
	}

	public virtual DsaValidationParameters ValidationParameters {
		get {
			return validation;
		}
	}

	public override bool Equals(object obj) {
		if (!(obj is DsaParameters)) {
			return false;
		}
		DsaParameters pm = (DsaParameters)obj;
		return (pm.P.Equals(p) && pm.Q.Equals(q) && pm.G.Equals(g));
	}

	public override int GetHashCode() {
		return P.GetHashCode() ^ Q.GetHashCode() ^ G.GetHashCode();
	}
}
