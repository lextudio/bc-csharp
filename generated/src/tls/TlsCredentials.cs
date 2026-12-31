namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for interfaces/classes carrying TLS credentials.</summary>
public partial interface ITlsCredentials {
	/// <summary>Return the certificate structure representing our identity.</summary>
	/// <returns>our certificate structure.</returns>
	global::Org.BouncyCastle.Tls.Certificate Certificate { get; }
}

public sealed class TlsCredentialsLambda(System.Func<Certificate> body) : ITlsCredentials {
	public Certificate Certificate => body();
}
