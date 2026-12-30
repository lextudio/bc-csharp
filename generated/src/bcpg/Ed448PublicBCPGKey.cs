namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Public key of type {@link PublicKeyAlgorithmTags#Ed448}.
 * This type was introduced with RFC9580 and can be used with v4, v6 keys.
 * Note however, that legacy implementations might not understand this key type yet.
 * For a key type compatible with legacy v4 implementations, see {@link EdDSAPublicBCPGKey} with
 * {@link PublicKeyAlgorithmTags#EDDSA_LEGACY}.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ed4">
 *     OpenPGP - Algorithm-Specific Part for Ed448 Keys</a>
 */
public partial class Ed448PublicBcpgKey : OctetArrayBcpgKey {
	// 57 octets of the native public key
	public static readonly int Length = 57;

	public Ed448PublicBcpgKey(BcpgInputStream @in) : base(Length, @in) {
	}

	public Ed448PublicBcpgKey(byte[] key) : base(Length, key) {
	}
}
