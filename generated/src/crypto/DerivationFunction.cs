namespace Org.BouncyCastle.Crypto;

using Sharpen;

/*
 * base interface for general purpose byte derivation functions.
 */
public partial interface IDerivationFunction {
	void Init(IDerivationParameters param);

	int GenerateBytes(byte[] @out, int outOff, int len);
}
