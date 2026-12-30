namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface ICryptoServiceProperties {
	int BitsOfSecurity();

	string GetServiceName();

	CryptoServicePurpose GetPurpose();

	object GetParams();
}
