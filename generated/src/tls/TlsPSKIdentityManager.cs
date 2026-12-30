namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for an object that can process a PSK identity.
 */
public partial interface TlsPskIdentityManager {
	byte[] GetHint();

	/*
	 * Return the pre-shared key for an identity. The key exchange takes a copy, so the array returned is
	 * neither kept nor modified.
	 *
	 * @param identity the identity the client sent.
	 * @return the pre-shared key, or null if the identity is not known.
	 */
	byte[] GetPsk(byte[] identity);
}
