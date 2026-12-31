namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Base class for an EC Secret Key.
/// This type is for use with <see cref="IPublicKeyAlgorithmTags.Ecdh"/> or <see cref="IPublicKeyAlgorithmTags.Ecdsa"/>.
/// The specific curve is identified by providing an OID.
/// Regarding X25519, X448, consider the following:
/// ECDH keys using curve448 are unspecified.
/// ECDH secret keys using curve25519 use big-endian MPI encoding, contrary to <see cref="X25519SecretBcpgKey"/> which uses
/// native encoding.
/// Modern implementations use dedicated key types <see cref="X25519SecretBcpgKey"/>, <see cref="X448SecretBcpgKey"/> along with
/// dedicated algorithm tags <see cref="IPublicKeyAlgorithmTags.X25519"/>, <see cref="IPublicKeyAlgorithmTags.X448"/>.
/// If you want to be compatible with legacy applications however, you should use this class instead.
/// Note though, that for v6 keys, <see cref="X25519SecretBcpgKey"/> or <see cref="X448SecretBcpgKey"/> MUST be used for X25519, X448.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ecd"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ec"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-curve25519legacy-ecdh-secre"/>
public partial class ECSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger x;

	/// <remarks>Throws <c>IOException</c></remarks>
	public ECSecretBcpgKey(BcpgInputStream @in) {
		this.x = new MPInteger(@in);
	}

	public ECSecretBcpgKey(BigInteger x) {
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
