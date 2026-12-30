namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for interfaces/classes carrying TLS credentials.
 */
public partial interface TlsCredentials {
	/*
	 * Return the certificate structure representing our identity.
	 *
	 * @return our certificate structure.
	 */
	global::Org.BouncyCastle.Tls.Certificate Certificate { get; }
}

public sealed class TlsCredentialsLambda(System.Func<Certificate> body) : TlsCredentials {
	public Certificate Certificate => body();
}
