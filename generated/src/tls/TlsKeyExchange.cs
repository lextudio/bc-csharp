namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>A generic interface for key exchange implementations in (D)TLS.</summary>
public partial interface ITlsKeyExchange {
	void Init(ITlsContext context);

	void SkipServerCredentials();

	void ProcessServerCredentials(ITlsCredentials serverCredentials);

	void ProcessServerCertificate(Certificate serverCertificate);

	bool RequiresServerKeyExchange { get; }

	byte[] GenerateServerKeyExchange();

	void SkipServerKeyExchange();

	void ProcessServerKeyExchange(System.IO.Stream input);

	short[] ClientCertificateTypes { get; }

	void SkipClientCredentials();

	void ProcessClientCredentials(ITlsCredentials clientCredentials);

	void ProcessClientCertificate(Certificate clientCertificate);

	void GenerateClientKeyExchange(System.IO.Stream output);

	void ProcessClientKeyExchange(System.IO.Stream input);

	bool RequiresCertificateVerify { get; }

	ITlsSecret GeneratePreMasterSecret();
}
