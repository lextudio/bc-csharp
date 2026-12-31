namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using Properties = Org.BouncyCastle.Utilities.Properties;

public partial class DHParameters : ICipherParameters {
	private const int DEFAULT_MINIMUM_LENGTH = 160;

	// not final due to compiler bug in "simpler" JDKs
	private BigInteger g;

	private BigInteger p;

	private BigInteger q;

	private BigInteger j;

	private int m;

	private int l;

	private DHValidationParameters validation;

	private static int GetDefaultMParam(int lParam) {
		if (lParam == 0) {
			return DEFAULT_MINIMUM_LENGTH;
		}
		return lParam < DEFAULT_MINIMUM_LENGTH ? lParam : DEFAULT_MINIMUM_LENGTH;
	}

	public DHParameters(BigInteger p, BigInteger g) : this(p, g, null, 0) {
	}

	public DHParameters(BigInteger p, BigInteger g, BigInteger q) : this(p, g, q, 0) {
	}

	public DHParameters(BigInteger p, BigInteger g, BigInteger q, int l) : this(p, g, q, GetDefaultMParam(l), l, null, null) {
	}

	public DHParameters(BigInteger p, BigInteger g, BigInteger q, int m, int l) : this(p, g, q, m, l, null, null) {
	}

	public DHParameters(BigInteger p, BigInteger g, BigInteger q, BigInteger j, DHValidationParameters validation) : this(p, g, q, DEFAULT_MINIMUM_LENGTH, 0, j, validation) {
	}

	public DHParameters(BigInteger p, BigInteger g, BigInteger q, int m, int l, BigInteger j, DHValidationParameters validation) {
		if (l != 0) {
			// PKCS#3 sec. 6: 2^(l-1) <= p, so l may be up to the length of p
			if (l > p.BitLength()) {
				throw new System.ArgumentException("when l value specified, it must not be greater than bitlength(p)");
			}
			if (l < m) {
				throw new System.ArgumentException("when l value specified, it may not be less than m value");
			}
		}
		if (m >= p.BitLength() && !Properties.IsOverrideSet("org.bouncycastle.dh.allow_unsafe_p_value")) {
			throw new System.ArgumentException("unsafe p value so small specific l required");
		}
		this.g = g;
		this.p = p;
		this.q = q;
		this.m = m;
		this.l = l;
		this.j = j;
		this.validation = validation;
	}

	public virtual BigInteger P {
		get {
			return p;
		}
	}

	public virtual BigInteger G {
		get {
			return g;
		}
	}

	public virtual BigInteger Q {
		get {
			return q;
		}
	}

	/// <summary>Return the subgroup factor J.</summary>
	/// <returns>subgroup factor</returns>
	public virtual BigInteger J {
		get {
			return j;
		}
	}

	/// <summary>Return the minimum length of the private value.</summary>
	/// <returns>the minimum length of the private value in bits.</returns>
	public virtual int M {
		get {
			return m;
		}
	}

	/// <summary>Return the private value length in bits - if set, zero otherwise</summary>
	/// <returns>the private value length in bits, zero otherwise.</returns>
	public virtual int L {
		get {
			return l;
		}
	}

	public virtual DHValidationParameters ValidationParameters {
		get {
			return validation;
		}
	}

	public override bool Equals(object obj) {
		if (!(obj is DHParameters)) {
			return false;
		}
		DHParameters pm = (DHParameters)obj;
		if (this.Q != null) {
			if (!this.Q.Equals(pm.Q)) {
				return false;
			}
		}
		else {
			if (pm.Q != null) {
				return false;
			}
		}
		return pm.P.Equals(p) && pm.G.Equals(g);
	}

	public override int GetHashCode() {
		return P.GetHashCode() ^ G.GetHashCode() ^ (Q != null ? Q.GetHashCode() : 0);
	}
}
