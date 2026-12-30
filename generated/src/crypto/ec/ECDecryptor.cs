namespace Org.BouncyCastle.Crypto.EC;

using Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial interface IECDecryptor {
	void Init(ICipherParameters @params);

	ECPoint Decrypt(ECPair cipherText);
}
