namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Secret key of type <see cref="IPublicKeyAlgorithmTags.X25519"/>.
/// This type was introduced with RFC9580 and can be used with v4, v6 keys.
/// Note however, that legacy implementations might not understand this key type yet.
/// For a key type compatible with legacy v4 implementations, see <see cref="ECSecretBcpgKey"/> with
/// <see cref="IPublicKeyAlgorithmTags.Ecdh"/>.
/// Note: Contrary to <see cref="ECSecretBcpgKey"/> using <see cref="IPublicKeyAlgorithmTags.Ecdh"/>, which uses big-endian
/// MPI encoding to encode the secret key material, <see cref="X25519SecretBcpgKey"/> uses native little-endian encoding.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-x"/>
public partial class X25519SecretBcpgKey : OctetArrayBcpgKey {
	// 32 octets of the native secret key
	public static readonly int Length = 32;

	public X25519SecretBcpgKey(BcpgInputStream @in) : base(Length, @in) {
	}

	public X25519SecretBcpgKey(byte[] key) : base(Length, key) {
	}
}
