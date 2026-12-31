namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;

/// <summary>An <see cref="IAeadCipher"/> based on a <see cref="IBlockCipher"/>.</summary>
public partial interface IAeadBlockCipher : IAeadCipher {
	/// <summary>return the <see cref="IBlockCipher"/> this object wraps.</summary>
	/// <returns>the <see cref="IBlockCipher"/> this object wraps.</returns>
	IBlockCipher UnderlyingCipher { get; }
}
