namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface to provide TLS authentication credentials.</summary>
public partial interface ITlsAuthentication {
	/// <summary>
	/// Called by the protocol handler to report the server certificate
	/// Note: this method is responsible for certificate verification and validation
	/// </summary>
	/// <param name="serverCertificate">the server certificate received</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	void NotifyServerCertificate(ITlsServerCertificate serverCertificate);

	/// <summary>
	/// Return client credentials in response to server's certificate request. The returned value may
	/// be null, or else it MUST implement exactly one of <see cref="TlsCredentialedAgreement"/>,
	/// <see cref="TlsCredentialedDecryptor"/>, or <see cref="TlsCredentialedSigner"/>, depending on the key
	/// exchange that was negotiated and the details of the <see cref="CertificateRequest"/>.
	/// </summary>
	/// <param name="certificateRequest">details of the certificate request</param>
	/// <returns>a TlsCredentials object or null for no client authentication</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	ITlsCredentials GetClientCredentials(CertificateRequest certificateRequest);
}
