namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial interface IECPairTransform {
	void Init(ICipherParameters @params);

	ECPair Transform(ECPair cipherText);
}
