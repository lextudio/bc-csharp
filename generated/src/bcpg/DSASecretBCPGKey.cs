namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * base class for a DSA Secret Key.
 */
public partial class DsaSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger x;

	/*
	 *
	 * @param in
	 * @throws IOException
	 */
	public DsaSecretBcpgKey(BcpgInputStream @in) {
		this.x = new MPInteger(@in);
	}

	/*
	 *
	 * @param x
	 */
	public DsaSecretBcpgKey(BigInteger x) {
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

	/*
	 * @return x
	 */
	public virtual BigInteger X {
		get {
			return x.Value;
		}
	}
}
