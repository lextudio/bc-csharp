namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>base class for an RSA Public Key.</summary>
public partial class RsaPublicBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger n;

	internal MPInteger e;

	/// <summary>Construct an RSA public key from the passed in stream.</summary>
	/// <remarks>Throws <c>IOException</c></remarks>
	public RsaPublicBcpgKey(BcpgInputStream @in) {
		this.n = new MPInteger(@in);
		this.e = new MPInteger(@in);
	}

	/// <param name="n">the modulus</param>
	/// <param name="e">the public exponent</param>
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
		@out.WriteObject(n);
		@out.WriteObject(e);
	}
}
