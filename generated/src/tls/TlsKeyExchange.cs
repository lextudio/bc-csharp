namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * A generic interface for key exchange implementations in (D)TLS.
 */
public partial interface TlsKeyExchange {
	void Init(TlsContext context);

	void SkipServerCredentials();

	void ProcessServerCredentials(TlsCredentials serverCredentials);

	void ProcessServerCertificate(Certificate serverCertificate);

	bool RequiresServerKeyExchange { get; }

	byte[] GenerateServerKeyExchange();

	void SkipServerKeyExchange();

	void ProcessServerKeyExchange(System.IO.Stream input);

	short[] GetClientCertificateTypes();

	void SkipClientCredentials();

	void ProcessClientCredentials(TlsCredentials clientCredentials);

	void ProcessClientCertificate(Certificate clientCertificate);

	void GenerateClientKeyExchange(System.IO.Stream output);

	void ProcessClientKeyExchange(System.IO.Stream input);

	bool RequiresCertificateVerify { get; }

	TlsSecret GeneratePreMasterSecret();
}
