namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMultiBlockCipher = Org.BouncyCastle.Crypto.IMultiBlockCipher;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;

public partial interface ICfbModeCipher : IMultiBlockCipher, IStreamCipher {
	new string AlgorithmName { get; }

	new void Init(bool a0, ICipherParameters a1);

	new void Reset();
}
