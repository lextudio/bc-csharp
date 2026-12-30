namespace Org.BouncyCastle.Crypto.EC;

using Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial interface IECEncryptor {
	void Init(ICipherParameters @params);

	ECPair Encrypt(ECPoint point);
}
