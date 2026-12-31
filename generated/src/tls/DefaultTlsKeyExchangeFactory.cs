namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;

public partial class DefaultTlsKeyExchangeFactory : AbstractTlsKeyExchangeFactory {
	public override ITlsKeyExchange CreateDHKeyExchange(int keyExchange) {
		return new TlsDHKeyExchange(keyExchange);
	}

	public override ITlsKeyExchange CreateDHanonKeyExchangeClient(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier) {
		return new TlsDHanonKeyExchange(keyExchange, dhGroupVerifier);
	}

	public override ITlsKeyExchange CreateDHanonKeyExchangeServer(int keyExchange, TlsDHConfig dhConfig) {
		return new TlsDHanonKeyExchange(keyExchange, dhConfig);
	}

	public override ITlsKeyExchange CreateDheKeyExchangeClient(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier) {
		return new TlsDheKeyExchange(keyExchange, dhGroupVerifier);
	}

	public override ITlsKeyExchange CreateDheKeyExchangeServer(int keyExchange, TlsDHConfig dhConfig) {
		return new TlsDheKeyExchange(keyExchange, dhConfig);
	}

	public override ITlsKeyExchange CreateECDHKeyExchange(int keyExchange) {
		return new TlsECDHKeyExchange(keyExchange);
	}

	public override ITlsKeyExchange CreateECDHanonKeyExchangeClient(int keyExchange) {
		return new TlsECDHanonKeyExchange(keyExchange);
	}

	public override ITlsKeyExchange CreateECDHanonKeyExchangeServer(int keyExchange, TlsECConfig ecConfig) {
		return new TlsECDHanonKeyExchange(keyExchange, ecConfig);
	}

	public override ITlsKeyExchange CreateECDheKeyExchangeClient(int keyExchange) {
		return new TlsECDheKeyExchange(keyExchange);
	}

	public override ITlsKeyExchange CreateECDheKeyExchangeServer(int keyExchange, TlsECConfig ecConfig) {
		return new TlsECDheKeyExchange(keyExchange, ecConfig);
	}

	public override ITlsKeyExchange CreatePskKeyExchangeClient(int keyExchange, ITlsPskIdentity pskIdentity, ITlsDHGroupVerifier dhGroupVerifier) {
		return new TlsPskKeyExchange(keyExchange, pskIdentity, dhGroupVerifier);
	}

	public override ITlsKeyExchange CreatePskKeyExchangeServer(int keyExchange, ITlsPskIdentityManager pskIdentityManager, TlsDHConfig dhConfig, TlsECConfig ecConfig) {
		return new TlsPskKeyExchange(keyExchange, pskIdentityManager, dhConfig, ecConfig);
	}

	public override ITlsKeyExchange CreateRsaKeyExchange(int keyExchange) {
		return new TlsRsaKeyExchange(keyExchange);
	}

	public override ITlsKeyExchange CreateSrpKeyExchangeClient(int keyExchange, ITlsSrpIdentity srpIdentity, ITlsSrpConfigVerifier srpConfigVerifier) {
		return new TlsSrpKeyExchange(keyExchange, srpIdentity, srpConfigVerifier);
	}

	public override ITlsKeyExchange CreateSrpKeyExchangeServer(int keyExchange, TlsSrpLoginParameters loginParameters) {
		return new TlsSrpKeyExchange(keyExchange, loginParameters);
	}
}
