namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;

/*
 * An {@link AEADCipher} based on a {@link BlockCipher}.
 */
public partial interface IAeadBlockCipher : IAeadCipher {
	/*
	 * return the {@link BlockCipher} this object wraps.
	 *
	 * @return the {@link BlockCipher} this object wraps.
	 */
	IBlockCipher UnderlyingCipher { get; }
}
