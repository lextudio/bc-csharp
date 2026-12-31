namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for a cipher engine capable of processing multiple blocks at a time.</summary>
public partial interface IMultiBlockCipher : IBlockCipher {
	/// <summary>Return the multi-block size for this cipher (in bytes).</summary>
	/// <value>the multi-block size for this cipher in bytes.</value>
	int MultiBlockSize { get; }

	/// <summary>
	/// Process blockCount blocks from input in offset inOff and place the output in
	/// out from offset outOff.
	/// </summary>
	/// <param name="in">input data array.</param>
	/// <param name="inOff">start of input data in in.</param>
	/// <param name="blockCount">number of blocks to be processed.</param>
	/// <param name="out">output data array.</param>
	/// <param name="outOff">start position for output data.</param>
	/// <returns>number of bytes written to out.</returns>
	/// <exception cref="DataLengthException"></exception>
	/// <remarks>Throws <c>IllegalStateException</c></remarks>
	int ProcessBlocks(byte[] @in, int inOff, int blockCount, byte[] @out, int outOff);
}
