namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>base interface for general purpose byte derivation functions.</summary>
public partial interface IDerivationFunction {
	void Init(IDerivationParameters param);

	int GenerateBytes(byte[] @out, int outOff, int len);
}
