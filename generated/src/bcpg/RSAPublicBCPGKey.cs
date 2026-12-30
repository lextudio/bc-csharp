namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * base class for an RSA Public Key.
 */
public partial class RsaPublicBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger n;

	internal MPInteger e;

	/*
	 * Construct an RSA public key from the passed in stream.
	 *
	 * @param in
	 * @throws IOException
	 */
	public RsaPublicBcpgKey(BcpgInputStream @in) {
		this.n = new MPInteger(@in);
		this.e = new MPInteger(@in);
	}

	/*
	 *
	 * @param n the modulus
	 * @param e the public exponent
	 */
	public RsaPublicBcpgKey(BigInteger n, BigInteger e) {
		this.n = new MPInteger(n);
		this.e = new MPInteger(e);
	}

	public virtual BigInteger PublicExponent {
		get {
			return e.Value;
		}
	}

	public virtual BigInteger Modulus {
		get {
			return n.Value;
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
		@out.WriteObject(n);
		@out.WriteObject(e);
	}
}
