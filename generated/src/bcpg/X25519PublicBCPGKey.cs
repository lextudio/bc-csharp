namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Public key of type {@link PublicKeyAlgorithmTags#X25519}.
 * This type was introduced with RFC9580 and can be used with v4, v6 keys.
 * Note however, that legacy implementations might not understand this key type yet.
 * For a key type compatible with legacy v4 implementations, see {@link ECDHPublicBCPGKey} with
 * {@link PublicKeyAlgorithmTags#ECDH}.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-x">
 *     OpenPGP - Algorithm-Specific Part for X25519 Keys</a>
 */
public partial class X25519PublicBcpgKey : OctetArrayBcpgKey {
	// 32 octets of the native public key
	public static readonly int Length = 32;

	public X25519PublicBcpgKey(BcpgInputStream @in) : base(Length, @in) {
	}

	public X25519PublicBcpgKey(byte[] key) : base(Length, key) {
	}
}
