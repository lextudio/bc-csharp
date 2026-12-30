namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A padder that adds NULL byte padding to a block.
 */
public partial class ZeroBytePadding : IBlockCipherPadding {
	/*
	 * Initialise the padder.
	 *
	 * @param random - a SecureRandom if available.
	 */
	public virtual void Init(SecureRandom random) {
		// nothing to do.
	}

	/*
	 * Return the name of the algorithm the padder implements.
	 *
	 * @return the name of the algorithm the padder implements.
	 */
	public virtual string PaddingName {
		get {
			return "ZeroByte";
		}
	}

	/*
	 * add the pad bytes to the passed in block, returning the
	 * number of bytes added.
	 */
	public virtual int AddPadding(byte[] @in, int inOff) {
		int added = (@in.Length - inOff);
		while (inOff < @in.Length) {
			@in[inOff] = unchecked((byte)(0));
			inOff++;
		}
		return added;
	}

	/*
	 * return the number of pad bytes present in the block.
	 */
	public virtual int PadCount(byte[] @in) {
		int count = 0;
		int still00Mask = -1;
		int i = @in.Length;
		while (--i >= 0) {
			int next = @in[i] & 0xFF;
			int match00Mask = ((next ^ 0x00) - 1) >> 31;
			still00Mask &= match00Mask;
			count -= still00Mask;
		}
		return count;
	}
}
