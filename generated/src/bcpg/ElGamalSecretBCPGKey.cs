namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * base class for an ElGamal Secret Key.
 */
public partial class ElGamalSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger x;

	/*
	 *
	 * @param in
	 * @throws IOException
	 */
	public ElGamalSecretBcpgKey(BcpgInputStream @in) {
		this.x = new MPInteger(@in);
	}

	/*
	 *
	 * @param x
	 */
	public ElGamalSecretBcpgKey(BigInteger x) {
		this.x = new MPInteger(x);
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

	public virtual BigInteger X {
		get {
			return x.Value;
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
		@out.WriteObject(x);
	}
}
