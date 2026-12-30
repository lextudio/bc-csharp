namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * base class for an ElGamal Public Key.
 */
public partial class ElGamalPublicBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger p;

	internal MPInteger g;

	internal MPInteger y;

	/*
	 *
	 */
	public ElGamalPublicBcpgKey(BcpgInputStream @in) {
		this.p = new MPInteger(@in);
		this.g = new MPInteger(@in);
		this.y = new MPInteger(@in);
	}

	public ElGamalPublicBcpgKey(BigInteger p, BigInteger g, BigInteger y) {
		this.p = new MPInteger(p);
		this.g = new MPInteger(g);
		this.y = new MPInteger(y);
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

	public virtual BigInteger P {
		get {
			return p.Value;
		}
	}

	public virtual BigInteger G {
		get {
			return g.Value;
		}
	}

	public virtual BigInteger Y {
		get {
			return y.Value;
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WriteObject(p);
		@out.WriteObject(g);
		@out.WriteObject(y);
	}
}
