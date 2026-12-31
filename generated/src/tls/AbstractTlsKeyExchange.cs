namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>Base class for supporting a TLS key exchange implementation.</summary>
public abstract partial class AbstractTlsKeyExchange : ITlsKeyExchange {
	protected int m_keyExchange;

	protected ITlsContext m_context;

	protected AbstractTlsKeyExchange(int keyExchange) {
		this.m_keyExchange = keyExchange;
	}

	public virtual void Init(ITlsContext context) {
		this.m_context = context;
	}

	public virtual void ProcessServerCertificate(Certificate serverCertificate) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual bool RequiresServerKeyExchange {
		get {
			return false;
		}
	}

	public virtual byte[] GenerateServerKeyExchange() {
		if (RequiresServerKeyExchange) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return null;
	}

	public virtual void SkipServerKeyExchange() {
		if (RequiresServerKeyExchange) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	public virtual void ProcessServerKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (!RequiresServerKeyExchange) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	public virtual short[] ClientCertificateTypes {
		get {
			return null;
		}
	}

	public virtual void SkipClientCredentials() {
	}

	public virtual void ProcessClientCertificate(Certificate clientCertificate) {
	}

	public virtual void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		// Key exchange implementation MUST support client key exchange
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual bool RequiresCertificateVerify {
		get {
			return true;
		}
	}

	public abstract void GenerateClientKeyExchange(System.IO.Stream a0);

	public abstract ITlsSecret GeneratePreMasterSecret();

	public abstract void ProcessClientCredentials(ITlsCredentials a0);

	public abstract void ProcessServerCredentials(ITlsCredentials a0);

	public abstract void SkipServerCredentials();
}
