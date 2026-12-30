using System;

namespace Org.BouncyCastle.Crypto.Modes
{
	partial interface IAeadBlockCipher
	{
        /// <summary>Return the block size for this cipher (in bytes).</summary>
        /// <returns>The block size for this cipher, in bytes.</returns>
        int GetBlockSize() => throw new System.NotSupportedException();
	}
}
