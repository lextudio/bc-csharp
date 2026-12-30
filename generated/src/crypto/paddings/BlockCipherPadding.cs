namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Block cipher padders are expected to conform to this interface
 */
public partial interface IBlockCipherPadding {
	/*
	 * Initialise the padder.
	 *
	 * @param random the source of randomness for the padding, if required.
	 */
	void Init(SecureRandom random);

	/*
	 * Return the name of the algorithm the cipher implements.
	 *
	 * @return the name of the algorithm the cipher implements.
	 */
	string PaddingName { get; }

	/*
	 * add the pad bytes to the passed in block, returning the
	 * number of bytes added.
	 * <p>
	 * Note: this assumes that the last block of plain text is always
	 * passed to it inside in. i.e. if inOff is zero, indicating the
	 * entire block is to be overwritten with padding the value of in
	 * should be the same as the last block of plain text. The reason
	 * for this is that some modes such as "trailing bit compliment"
	 * base the padding on the last byte of plain text.
	 * </p>
	 */
	int AddPadding(byte[] @in, int inOff);

	/*
	 * return the number of pad bytes present in the block.
	 * @throws InvalidCipherTextException if the padding is badly formed
	 * or invalid.
	 */
	int PadCount(byte[] @in);
}
