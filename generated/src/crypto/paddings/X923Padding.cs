namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// A padder that adds X9.23 padding to a block - if a SecureRandom is
/// passed in random padding is assumed, otherwise padding with zeros is used.
/// </summary>
public partial class X923Padding : IBlockCipherPadding {
	internal SecureRandom random = null;

	/// <summary>Initialise the padder.</summary>
	/// <param name="random">a SecureRandom if one is available.</param>
	public virtual void Init(SecureRandom random) {
		this.random = random;
	}

	/// <summary>Return the name of the algorithm the padder implements.</summary>
	/// <returns>the name of the algorithm the padder implements.</returns>
	public virtual string PaddingName {
		get {
			return "X9.23";
		}
	}

	/// <summary>
	/// add the pad bytes to the passed in block, returning the
	/// number of bytes added.
	/// </summary>
	public virtual int AddPadding(byte[] @in, int inOff) {
		byte code = (byte)(@in.Length - inOff);
		if (random == null) {
			System.Array.Clear(@in, inOff, @in.Length - 1 - inOff);
		}
		else if (code > 1) {
			random.NextBytes(@in, inOff, @in.Length - 1 - inOff);
		}
		@in[@in.Length - 1] = code;
		return (sbyte)code;
	}

	/// <summary>return the number of pad bytes present in the block.</summary>
	public virtual int PadCount(byte[] @in) {
		int count = @in[@in.Length - 1] & 0xFF;
		int position = @in.Length - count;
		int failed = (position | (count - 1)) >> 31;
		if (failed != 0) {
			throw new InvalidCipherTextException("pad block corrupted");
		}
		return count;
	}
}
