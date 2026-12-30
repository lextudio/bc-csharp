namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * Support interface for generating a secret based on the credentials sent by a TLS peer.
 */
public partial interface TlsCredentialedAgreement : TlsCredentials {
	/*
	 * Calculate an agreed secret based on our credentials and the public key credentials of our peer.
	 *
	 * @param peerCertificate public key certificate of our TLS peer.
	 * @return the agreed secret.
	 * @throws IOException in case of an exception on generation of the secret.
	 */
	TlsSecret GenerateAgreement(TlsCertificate peerCertificate);
}
