namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// A padder that adds the padding according to the scheme referenced in
/// ISO 7816-4 - scheme 2 from ISO 9797-1. The first byte is 0x80, rest is 0x00
/// </summary>
public partial class ISO7816d4Padding : IBlockCipherPadding {
	/// <summary>Initialise the padder.</summary>
	/// <param name="random">- a SecureRandom if available.</param>
	public virtual void Init(SecureRandom random) {
		// nothing to do.
	}

	/// <summary>Return the name of the algorithm the padder implements.</summary>
	/// <returns>the name of the algorithm the padder implements.</returns>
	public virtual string PaddingName {
		get {
			return "ISO7816-4";
		}
	}

	/// <summary>
	/// add the pad bytes to the passed in block, returning the
	/// number of bytes added.
	/// </summary>
	public virtual int AddPadding(byte[] @in, int inOff) {
		int added = (@in.Length - inOff);
		@in[inOff] = unchecked((byte)(0x80));
		inOff++;
		while (inOff < @in.Length) {
			@in[inOff] = unchecked((byte)(0));
			inOff++;
		}
		return added;
	}

	/// <summary>return the number of pad bytes present in the block.</summary>
	public virtual int PadCount(byte[] @in) {
		int position = -1;
		int still00Mask = -1;
		int i = @in.Length;
		while (--i >= 0) {
			int next = @in[i] & 0xFF;
			int match00Mask = ((next ^ 0x00) - 1) >> 31;
			int match80Mask = ((next ^ 0x80) - 1) >> 31;
			position ^= (i ^ position) & (still00Mask & match80Mask);
			still00Mask &= match00Mask;
		}
		if (position < 0) {
			throw new InvalidCipherTextException("pad block corrupted");
		}
		return @in.Length - position;
	}
}
