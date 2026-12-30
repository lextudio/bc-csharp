namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IMultiBlockCipher = Org.BouncyCastle.Crypto.IMultiBlockCipher;

public partial interface ICbcModeCipher : IMultiBlockCipher {
	/*
	 * return the underlying block cipher that we are wrapping.
	 *
	 * @return the underlying block cipher that we are wrapping.
	 */
	IBlockCipher UnderlyingCipher { get; }
}
