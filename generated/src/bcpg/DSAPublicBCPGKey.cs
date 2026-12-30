namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * base class for a DSA Public Key.
 */
public partial class DsaPublicBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger p;

	internal MPInteger q;

	internal MPInteger g;

	internal MPInteger y;

	/*
	 * @param in the stream to read the packet from.
	 */
	public DsaPublicBcpgKey(BcpgInputStream @in) {
		this.p = new MPInteger(@in);
		this.q = new MPInteger(@in);
		this.g = new MPInteger(@in);
		this.y = new MPInteger(@in);
	}

	public DsaPublicBcpgKey(BigInteger p, BigInteger q, BigInteger g, BigInteger y) {
		this.p = new MPInteger(p);
		this.q = new MPInteger(q);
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

	public override void Encode(BcpgOutputStream @out) {
		@out.WriteObject(p);
		@out.WriteObject(q);
		@out.WriteObject(g);
		@out.WriteObject(y);
	}

	/*
	 * @return g
	 */
	public virtual BigInteger G {
		get {
			return g.Value;
		}
	}

	/*
	 * @return p
	 */
	public virtual BigInteger P {
		get {
			return p.Value;
		}
	}

	/*
	 * @return q
	 */
	public virtual BigInteger Q {
		get {
			return q.Value;
		}
	}

	/*
	 * @return g
	 */
	public virtual BigInteger Y {
		get {
			return y.Value;
		}
	}
}
