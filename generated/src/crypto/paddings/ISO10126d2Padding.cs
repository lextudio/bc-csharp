namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A padder that adds ISO10126-2 padding to a block.
 */
public partial class ISO10126d2Padding : IBlockCipherPadding {
	internal SecureRandom random;

	/*
	 * Initialise the padder.
	 *
	 * @param random a SecureRandom if available.
	 */
	public virtual void Init(SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	/*
	 * Return the name of the algorithm the padder implements.
	 *
	 * @return the name of the algorithm the padder implements.
	 */
	public virtual string PaddingName {
		get {
			return "ISO10126-2";
		}
	}

	/*
	 * add the pad bytes to the passed in block, returning the
	 * number of bytes added.
	 */
	public virtual int AddPadding(byte[] @in, int inOff) {
		byte code = (byte)(@in.Length - inOff);
		if (code > 1) {
			random.NextBytes(@in, inOff, @in.Length - 1 - inOff);
		}
		@in[@in.Length - 1] = code;
		return (sbyte)code;
	}

	/*
	 * return the number of pad bytes present in the block.
	 */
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
