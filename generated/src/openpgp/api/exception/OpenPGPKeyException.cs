namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpCertificate = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpCertificate;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;

/*
 * Exception representing an unusable or invalid {@link org.bouncycastle.openpgp.api.OpenPGPKey}
 * or {@link OpenPGPCertificate}.
 * Note: The term "key" is used to refer to both a certificate and a key.
 */
public partial class OpenPgpKeyException : PgpException {
	private readonly OpenPgpCertificate key;

	private readonly OpenPgpCertificate.OpenPgpComponentKey componentKey;

	private OpenPgpKeyException(OpenPgpCertificate key, OpenPgpCertificate.OpenPgpComponentKey componentKey, string message) : base(message) {
		this.key = key;
		this.componentKey = componentKey;
	}

	/*
	 * Something is wrong with a key or certificate in general (no particular subkey).
	 *
	 * @param key certificate or key
	 * @param message message
	 */
	public OpenPgpKeyException(OpenPgpCertificate key, string message) : this(key, null, message) {
	}

	/*
	 * Something is wrong with an individual component key of a key or certificate.
	 *
	 * @param componentKey component key
	 * @param message message
	 */
	public OpenPgpKeyException(OpenPgpCertificate.OpenPgpComponentKey componentKey, string message) : this(componentKey.GetCertificate(), componentKey, message) {
	}

	/*
	 * Return the problematic key or certificate.
	 *
	 * @return key or certificate
	 */
	public virtual OpenPgpCertificate GetKey() {
		return key;
	}

	/*
	 * Return the problematic component key.
	 * Might be null, if the problem affects the entire key or certificate.
	 *
	 * @return component key
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentKey GetComponentKey() {
		return componentKey;
	}
}
