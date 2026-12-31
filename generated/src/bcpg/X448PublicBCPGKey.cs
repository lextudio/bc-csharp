namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Public key of type <see cref="IPublicKeyAlgorithmTags.X448"/>.
/// This type was introduced with RFC9580 and can be used with v4, v6 keys.
/// Note however, that legacy implementations might not understand this key type yet.
/// For a key type compatible with legacy v4 implementations, see <see cref="ECDHPublicBcpgKey"/> with
/// <see cref="IPublicKeyAlgorithmTags.Ecdh"/>.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-x4"/>
public partial class X448PublicBcpgKey : OctetArrayBcpgKey {
	// 56 octets of the native public key
	public static readonly int Length = 56;

	public X448PublicBcpgKey(BcpgInputStream @in) : base(Length, @in) {
	}

	public X448PublicBcpgKey(byte[] key) : base(Length, key) {
	}
}
