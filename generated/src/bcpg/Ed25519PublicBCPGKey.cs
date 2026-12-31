namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Public key of type <see cref="IPublicKeyAlgorithmTags.Ed25519"/>.
/// This type was introduced with RFC9580 and can be used with v4, v6 keys.
/// Note however, that legacy implementations might not understand this key type yet.
/// For a key type compatible with legacy v4 implementations, see <see cref="EdDsaPublicBcpgKey"/> with
/// <see cref="IPublicKeyAlgorithmTags.EddsaLegacy"/>.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ed2"/>
public partial class Ed25519PublicBcpgKey : OctetArrayBcpgKey {
	// 32 octets of the native public key
	public static readonly int Length = 32;

	public Ed25519PublicBcpgKey(BcpgInputStream @in) : base(Length, @in) {
	}

	public Ed25519PublicBcpgKey(byte[] key) : base(Length, key) {
	}
}
