namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>A padder that adds ISO10126-2 padding to a block.</summary>
public partial class ISO10126d2Padding : IBlockCipherPadding {
	internal SecureRandom random;

	/// <summary>Initialise the padder.</summary>
	/// <param name="random">a SecureRandom if available.</param>
	public virtual void Init(SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	/// <summary>Return the name of the algorithm the padder implements.</summary>
	/// <returns>the name of the algorithm the padder implements.</returns>
	public virtual string PaddingName {
		get {
			return "ISO10126-2";
		}
	}

	/// <summary>
	/// add the pad bytes to the passed in block, returning the
	/// number of bytes added.
	/// </summary>
	public virtual int AddPadding(byte[] @in, int inOff) {
		byte code = (byte)(@in.Length - inOff);
		if (code > 1) {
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
