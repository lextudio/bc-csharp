namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMultiBlockCipher = Org.BouncyCastle.Crypto.IMultiBlockCipher;
using ISkippingStreamCipher = Org.BouncyCastle.Crypto.ISkippingStreamCipher;

public partial interface ICtrModeCipher : IMultiBlockCipher, ISkippingStreamCipher {
	/*
	 * return the underlying block cipher that we are wrapping.
	 *
	 * @return the underlying block cipher that we are wrapping.
	 */
	IBlockCipher GetUnderlyingCipher();

	new string AlgorithmName { get; }

	new void Init(bool a0, ICipherParameters a1);

	new void Reset();
}
