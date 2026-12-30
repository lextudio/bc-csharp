namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Interface for MAC services based on HMAC.
 */
public partial interface TlsHmac : TlsMac {
	/*
	 * Return the internal block size for the message digest underlying this HMAC service.
	 *
	 * @return the internal block size for the digest (in bytes).
	 */
	int InternalBlockSize { get; }
}
