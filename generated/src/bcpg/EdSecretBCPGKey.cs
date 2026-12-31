namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Base class for an Edwards Curve (EdDSA) Secret Key.
/// This class is used with <see cref="IPublicKeyAlgorithmTags.EddsaLegacy"/> only and MUST NOT be used with v6 keys.
/// Modern OpenPGP uses dedicated key types:
/// For <see cref="IPublicKeyAlgorithmTags.Ed25519"/> see <see cref="Ed25519SecretBcpgKey"/> instead.
/// For <see cref="IPublicKeyAlgorithmTags.Ed448"/> see <see cref="Ed448SecretBcpgKey"/> instead.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ed"/>
public partial class EdSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger x;

	/// <remarks>Throws <c>IOException</c></remarks>
	public EdSecretBcpgKey(BcpgInputStream @in) {
		this.x = new MPInteger(@in);
	}

	public EdSecretBcpgKey(BigInteger x) {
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
