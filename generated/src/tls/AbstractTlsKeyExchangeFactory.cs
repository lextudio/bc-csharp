namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;

/// <summary>Base class for supporting a TLS key exchange factory implementation.</summary>
public abstract partial class AbstractTlsKeyExchangeFactory : ITlsKeyExchangeFactory {
	public virtual ITlsKeyExchange CreateDHKeyExchange(int keyExchange) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateDHanonKeyExchangeClient(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateDHanonKeyExchangeServer(int keyExchange, TlsDHConfig dhConfig) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateDheKeyExchangeClient(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateDheKeyExchangeServer(int keyExchange, TlsDHConfig dhConfig) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateECDHKeyExchange(int keyExchange) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateECDHanonKeyExchangeClient(int keyExchange) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateECDHanonKeyExchangeServer(int keyExchange, TlsECConfig ecConfig) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateECDheKeyExchangeClient(int keyExchange) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateECDheKeyExchangeServer(int keyExchange, TlsECConfig ecConfig) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreatePskKeyExchangeClient(int keyExchange, ITlsPskIdentity pskIdentity, ITlsDHGroupVerifier dhGroupVerifier) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreatePskKeyExchangeServer(int keyExchange, ITlsPskIdentityManager pskIdentityManager, TlsDHConfig dhConfig, TlsECConfig ecConfig) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateRsaKeyExchange(int keyExchange) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateSrpKeyExchangeClient(int keyExchange, ITlsSrpIdentity srpIdentity, ITlsSrpConfigVerifier srpConfigVerifier) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsKeyExchange CreateSrpKeyExchangeServer(int keyExchange, TlsSrpLoginParameters loginParameters) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}
}
