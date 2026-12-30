namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/*
 * base class for an RSA Secret (or Private) Key.
 */
public partial class RsaSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger d;

	internal MPInteger p;

	internal MPInteger q;

	internal MPInteger u;

	internal BigInteger expP;

	internal BigInteger expQ;

	internal BigInteger crt;

	/*
	 *
	 * @param in
	 * @throws IOException
	 */
	public RsaSecretBcpgKey(BcpgInputStream @in) {
		this.d = new MPInteger(@in);
		this.p = new MPInteger(@in);
		this.q = new MPInteger(@in);
		this.u = new MPInteger(@in);
		expP = d.Value.Remainder(p.Value.Subtract(BigInteger.ValueOf(1)));
		expQ = d.Value.Remainder(q.Value.Subtract(BigInteger.ValueOf(1)));
		crt = BigIntegers.ModOddInverse(p.Value, q.Value);
	}

	/*
	 *
	 * @param d
	 * @param p
	 * @param q
	 */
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

	/*
	 * return the modulus for this key.
	 *
	 * @return BigInteger
	 */
	public virtual BigInteger Modulus {
		get {
			return p.Value.Multiply(q.Value);
		}
	}

	/*
	 * return the private exponent for this key.
	 *
	 * @return BigInteger
	 */
	public virtual BigInteger PrivateExponent {
		get {
			return d.Value;
		}
	}

	/*
	 * return the prime P
	 */
	public virtual BigInteger PrimeP {
		get {
			return p.Value;
		}
	}

	/*
	 * return the prime Q
	 */
	public virtual BigInteger PrimeQ {
		get {
			return q.Value;
		}
	}

	/*
	 * return the prime exponent of p
	 */
	public virtual BigInteger PrimeExponentP {
		get {
			return expP;
		}
	}

	/*
	 * return the prime exponent of q
	 */
	public virtual BigInteger PrimeExponentQ {
		get {
			return expQ;
		}
	}

	/*
	 * return the crt coefficient
	 */
	public virtual BigInteger CrtCoefficient {
		get {
			return crt;
		}
	}

	/*
	 *  return "PGP"
	 *
	 * @see org.bouncycastle.bcpg.BCPGKey#getFormat()
	 */
	public virtual string Format {
		get {
			return "PGP";
		}
	}

	/*
	 * return the standard PGP encoding of the key.
	 *
	 * @see org.bouncycastle.bcpg.BCPGKey#getEncoded()
	 */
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
