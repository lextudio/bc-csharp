namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Secret key of type <see cref="IPublicKeyAlgorithmTags.Ed448"/>.
/// This type was introduced with RFC9580 and can be used with v4, v6 keys.
/// Note however, that legacy implementations might not understand this key type yet.
/// For a key type compatible with legacy v4 implementations, see <see cref="EdSecretBcpgKey"/> with
/// <see cref="IPublicKeyAlgorithmTags.EddsaLegacy"/>.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ed4"/>
public partial class Ed448SecretBcpgKey : OctetArrayBcpgKey {
	// 57 octets of the native secret key
	public static readonly int Length = 57;

	public Ed448SecretBcpgKey(BcpgInputStream @in) : base(Length, @in) {
	}

	public Ed448SecretBcpgKey(byte[] key) : base(Length, key) {
	}
}
