namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * Processor interface for a PSK identity.
 */
public partial interface TlsPskIdentity {
	void SkipIdentityHint();

	void NotifyIdentityHint(byte[] psk_identity_hint);

	byte[] GetPskIdentity();

	/*
	 * Return the pre-shared key. The key exchange takes a copy, so the array returned is neither kept nor
	 * modified.
	 *
	 * @return the pre-shared key.
	 */
	byte[] GetPsk();
}
