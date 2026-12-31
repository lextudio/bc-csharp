namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>base class for a DSA Secret Key.</summary>
public partial class DsaSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger x;

	/// <remarks>Throws <c>IOException</c></remarks>
	public DsaSecretBcpgKey(BcpgInputStream @in) {
		this.x = new MPInteger(@in);
	}

	public DsaSecretBcpgKey(BigInteger x) {
		this.x = new MPInteger(x);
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
		@out.WriteObject(x);
	}

	/// <returns>x</returns>
	public virtual BigInteger X {
		get {
			return x.Value;
		}
	}
}
