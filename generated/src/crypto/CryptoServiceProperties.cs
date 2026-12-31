namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface ICryptoServiceProperties {
	int BitsOfSecurity();

	string ServiceName { get; }

	CryptoServicePurpose Purpose { get; }

	object Params { get; }
}
