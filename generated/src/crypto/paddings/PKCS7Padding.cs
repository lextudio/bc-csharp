namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>A padder that adds PKCS7/PKCS5 padding to a block.</summary>
public partial class Pkcs7Padding : IBlockCipherPadding {
	/// <summary>Initialise the padder.</summary>
	/// <param name="random">- a SecureRandom if available.</param>
	public virtual void Init(SecureRandom random) {
		// nothing to do.
	}

	/// <summary>Return the name of the algorithm the padder implements.</summary>
	/// <returns>the name of the algorithm the padder implements.</returns>
	public virtual string PaddingName {
		get {
			return "PKCS7";
		}
	}

	/// <summary>
	/// add the pad bytes to the passed in block, returning the
	/// number of bytes added.
	/// </summary>
	public virtual int AddPadding(byte[] @in, int inOff) {
		byte code = (byte)(@in.Length - inOff);
		while (inOff < @in.Length) {
			@in[inOff] = code;
			inOff++;
		}
		return (sbyte)code;
	}

	/// <summary>return the number of pad bytes present in the block.</summary>
	public virtual int PadCount(byte[] @in) {
		byte countAsByte = @in[@in.Length - 1];
		int count = countAsByte & 0xFF;
		int position = @in.Length - count;
		int failed = (position | (count - 1)) >> 31;
		for (int i = 0; i < @in.Length; ++i) {
			failed |= ((sbyte)@in[i] ^ (sbyte)countAsByte) & ~((i - position) >> 31);
		}
		if (failed != 0) {
			throw new InvalidCipherTextException("pad block corrupted");
		}
		return count;
	}
}
