namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;

/// <summary>Interface for a key exchange factory offering a variety of specific algorithms.</summary>
public partial interface ITlsKeyExchangeFactory {
	ITlsKeyExchange CreateDHKeyExchange(int keyExchange);

	ITlsKeyExchange CreateDHanonKeyExchangeClient(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier);

	ITlsKeyExchange CreateDHanonKeyExchangeServer(int keyExchange, TlsDHConfig dhConfig);

	ITlsKeyExchange CreateDheKeyExchangeClient(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier);

	ITlsKeyExchange CreateDheKeyExchangeServer(int keyExchange, TlsDHConfig dhConfig);

	ITlsKeyExchange CreateECDHKeyExchange(int keyExchange);

	ITlsKeyExchange CreateECDHanonKeyExchangeClient(int keyExchange);

	ITlsKeyExchange CreateECDHanonKeyExchangeServer(int keyExchange, TlsECConfig ecConfig);

	ITlsKeyExchange CreateECDheKeyExchangeClient(int keyExchange);

	ITlsKeyExchange CreateECDheKeyExchangeServer(int keyExchange, TlsECConfig ecConfig);

	ITlsKeyExchange CreatePskKeyExchangeClient(int keyExchange, ITlsPskIdentity pskIdentity, ITlsDHGroupVerifier dhGroupVerifier);

	ITlsKeyExchange CreatePskKeyExchangeServer(int keyExchange, ITlsPskIdentityManager pskIdentityManager, TlsDHConfig dhConfig, TlsECConfig ecConfig);

	ITlsKeyExchange CreateRsaKeyExchange(int keyExchange);

	ITlsKeyExchange CreateSrpKeyExchangeClient(int keyExchange, ITlsSrpIdentity srpIdentity, ITlsSrpConfigVerifier srpConfigVerifier);

	ITlsKeyExchange CreateSrpKeyExchangeServer(int keyExchange, TlsSrpLoginParameters loginParameters);
}
