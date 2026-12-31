namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>Support interface for generating a secret based on the credentials sent by a TLS peer.</summary>
public partial interface ITlsCredentialedAgreement : ITlsCredentials {
	/// <summary>
	/// Calculate an agreed secret based on our credentials and the public key credentials of our peer.
	/// </summary>
	/// <param name="peerCertificate">public key certificate of our TLS peer.</param>
	/// <returns>the agreed secret.</returns>
	/// <remarks>Throws <c>IOException</c> in case of an exception on generation of the secret.</remarks>
	ITlsSecret GenerateAgreement(ITlsCertificate peerCertificate);
}
