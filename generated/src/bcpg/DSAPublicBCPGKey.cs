namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>base class for a DSA Public Key.</summary>
public partial class DsaPublicBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger p;

	internal MPInteger q;

	internal MPInteger g;

	internal MPInteger y;

	/// <param name="in">the stream to read the packet from.</param>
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
		@out.WriteObject(p);
		@out.WriteObject(q);
		@out.WriteObject(g);
		@out.WriteObject(y);
	}

	/// <returns>g</returns>
	public virtual BigInteger G {
		get {
			return g.Value;
		}
	}

	/// <returns>p</returns>
	public virtual BigInteger P {
		get {
			return p.Value;
		}
	}

	/// <returns>q</returns>
	public virtual BigInteger Q {
		get {
			return q.Value;
		}
	}

	/// <returns>g</returns>
	public virtual BigInteger Y {
		get {
			return y.Value;
		}
	}
}
