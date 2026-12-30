namespace Org.BouncyCastle.Crypto;

using Sharpen;

public partial interface ICryptoServiceProperties {
	int BitsOfSecurity();

	string GetServiceName();

	CryptoServicePurpose GetPurpose();

	object GetParams();
}
