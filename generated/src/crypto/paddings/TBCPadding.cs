namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A padder that adds Trailing-Bit-Compliment padding to a block.
 * <p>
 * This padding pads the block out with the compliment of the last bit
 * of the plain text.
 * </p>
 */
public partial class TbcPadding : IBlockCipherPadding {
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
			return "TBC";
		}
	}

	/*
	 * add the pad bytes to the passed in block, returning the
	 * number of bytes added.
	 * <p>
	 * Note: this assumes that the last block of plain text is always
	 * passed to it inside in. i.e. if inOff is zero, indicating the
	 * entire block is to be overwritten with padding the value of in
	 * should be the same as the last block of plain text.
	 * </p>
	 */
	public virtual int AddPadding(byte[] @in, int inOff) {
		int count = @in.Length - inOff;
		byte code;
		if (inOff > 0) {
			code = (byte)((@in[inOff - 1] & 0x01) == 0 ? 0xff : 0x00);
		}
		else {
			code = (byte)((@in[@in.Length - 1] & 0x01) == 0 ? 0xff : 0x00);
		}
		while (inOff < @in.Length) {
			@in[inOff] = code;
			inOff++;
		}
		return count;
	}

	/*
	 * return the number of pad bytes present in the block.
	 */
	public virtual int PadCount(byte[] @in) {
		int i = @in.Length;
		int code = @in[--i] & 0xFF;
		int count = 1;
		int countingMask = -1;
		while (--i >= 0) {
			int next = @in[i] & 0xFF;
			int matchMask = ((next ^ code) - 1) >> 31;
			countingMask &= matchMask;
			count -= countingMask;
		}
		return count;
	}
}
