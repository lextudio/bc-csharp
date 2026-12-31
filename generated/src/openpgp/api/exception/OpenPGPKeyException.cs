namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpCertificate = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpCertificate;
using OpenPgpKey = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKey;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;

/// <summary>
/// Exception representing an unusable or invalid <see cref="OpenPgpKey"/>
/// or <see cref="OpenPgpCertificate"/>.
/// Note: The term "key" is used to refer to both a certificate and a key.
/// </summary>
public partial class OpenPgpKeyException : PgpException {
	private readonly OpenPgpCertificate key;

	private readonly OpenPgpCertificate.OpenPgpComponentKey componentKey;

	private OpenPgpKeyException(OpenPgpCertificate key, OpenPgpCertificate.OpenPgpComponentKey componentKey, string message) : base(message) {
		this.key = key;
		this.componentKey = componentKey;
	}

	/// <summary>Something is wrong with a key or certificate in general (no particular subkey).</summary>
	/// <param name="key">certificate or key</param>
	/// <param name="message">message</param>
	public OpenPgpKeyException(OpenPgpCertificate key, string message) : this(key, null, message) {
	}

	/// <summary>Something is wrong with an individual component key of a key or certificate.</summary>
	/// <param name="componentKey">component key</param>
	/// <param name="message">message</param>
	public OpenPgpKeyException(OpenPgpCertificate.OpenPgpComponentKey componentKey, string message) : this(componentKey.Certificate, componentKey, message) {
	}

	/// <summary>Return the problematic key or certificate.</summary>
	/// <value>key or certificate</value>
	public virtual OpenPgpCertificate Key {
		get {
			return key;
		}
	}

	/// <summary>
	/// Return the problematic component key.
	/// Might be null, if the problem affects the entire key or certificate.
	/// </summary>
	/// <value>component key</value>
	public virtual OpenPgpCertificate.OpenPgpComponentKey ComponentKey {
		get {
			return componentKey;
		}
	}
}
