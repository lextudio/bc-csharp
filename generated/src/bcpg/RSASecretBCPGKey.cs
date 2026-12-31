namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>base class for an RSA Secret (or Private) Key.</summary>
public partial class RsaSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger d;

	internal MPInteger p;

	internal MPInteger q;

	internal MPInteger u;

	internal BigInteger expP;

	internal BigInteger expQ;

	internal BigInteger crt;

	/// <remarks>Throws <c>IOException</c></remarks>
	public RsaSecretBcpgKey(BcpgInputStream @in) {
		this.d = new MPInteger(@in);
		this.p = new MPInteger(@in);
		this.q = new MPInteger(@in);
		this.u = new MPInteger(@in);
		expP = d.Value.Remainder(p.Value.Subtract(BigInteger.ValueOf(1)));
		expQ = d.Value.Remainder(q.Value.Subtract(BigInteger.ValueOf(1)));
		crt = BigIntegers.ModOddInverse(p.Value, q.Value);
	}

	public RsaSecretBcpgKey(BigInteger d, BigInteger p, BigInteger q) {
		//
		// pgp requires (p < q)
		//
		int cmp = p.CompareTo(q);
		if (cmp >= 0) {
			if (cmp == 0) {
				throw new System.ArgumentException("p and q cannot be equal");
			}
			BigInteger tmp = p;
			p = q;
			q = tmp;
		}
		this.d = new MPInteger(d);
		this.p = new MPInteger(p);
		this.q = new MPInteger(q);
		this.u = new MPInteger(BigIntegers.ModOddInverse(q, p));
		expP = d.Remainder(p.Subtract(BigInteger.ValueOf(1)));
		expQ = d.Remainder(q.Subtract(BigInteger.ValueOf(1)));
		crt = BigIntegers.ModOddInverse(p, q);
	}

	/// <summary>return the modulus for this key.</summary>
	/// <returns>BigInteger</returns>
	public virtual BigInteger Modulus {
		get {
			return p.Value.Multiply(q.Value);
		}
	}

	/// <summary>return the private exponent for this key.</summary>
	/// <returns>BigInteger</returns>
	public virtual BigInteger PrivateExponent {
		get {
			return d.Value;
		}
	}

	/// <summary>return the prime P</summary>
	public virtual BigInteger PrimeP {
		get {
			return p.Value;
		}
	}

	/// <summary>return the prime Q</summary>
	public virtual BigInteger PrimeQ {
		get {
			return q.Value;
		}
	}

	/// <summary>return the prime exponent of p</summary>
	public virtual BigInteger PrimeExponentP {
		get {
			return expP;
		}
	}

	/// <summary>return the prime exponent of q</summary>
	public virtual BigInteger PrimeExponentQ {
		get {
			return expQ;
		}
	}

	/// <summary>return the crt coefficient</summary>
	public virtual BigInteger CrtCoefficient {
		get {
			return crt;
		}
	}

	/// <summary>return "PGP"</summary>
	/// <seealso cref="IBcpgKey.Format"/>
	public virtual string Format {
		get {
			return "PGP";
		}
	}

	/// <summary>return the standard PGP encoding of the key.</summary>
	/// <seealso cref="IBcpgKey.GetEncoded"/>
	public override byte[] GetEncoded() {
		return BcpgOutputStream.GetEncodedOrNull(this);
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WriteObject(d);
		@out.WriteObject(p);
		@out.WriteObject(q);
		@out.WriteObject(u);
	}
}
