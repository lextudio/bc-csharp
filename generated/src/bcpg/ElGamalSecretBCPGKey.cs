namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>base class for an ElGamal Secret Key.</summary>
public partial class ElGamalSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger x;

	/// <remarks>Throws <c>IOException</c></remarks>
	public ElGamalSecretBcpgKey(BcpgInputStream @in) {
		this.x = new MPInteger(@in);
	}

	public ElGamalSecretBcpgKey(BigInteger x) {
		this.x = new MPInteger(x);
	}

	/// <summary>return "PGP"</summary>
	/// <seealso cref="IBcpgKey.Format"/>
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

	/// <summary>return the standard PGP encoding of the key.</summary>
	/// <seealso cref="IBcpgKey.GetEncoded"/>
	public override byte[] GetEncoded() {
		return BcpgOutputStream.GetEncodedOrNull(this);
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WriteObject(x);
	}
}
