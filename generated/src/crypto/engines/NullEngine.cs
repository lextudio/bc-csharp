namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/*
 * The no-op engine that just copies bytes through, irrespective of whether encrypting and decrypting.
 * Provided for the sake of completeness.
 */
public partial class NullEngine : IBlockCipher {
	private bool initialised;

	protected const int DEFAULT_BLOCK_SIZE = 1;

	private readonly int blockSize;

	/*
	 * Constructs a null engine with a block size of 1 byte.
	 */
	public NullEngine() : this(DEFAULT_BLOCK_SIZE) {
	}

	/*
	 * Constructs a null engine with a specific block size.
	 *
	 * @param blockSize the block size in bytes.
	 */
	public NullEngine(int blockSize) {
		this.blockSize = blockSize;
	}

	/* (non-Javadoc)
	 * @see org.bouncycastle.crypto.BlockCipher#init(boolean, org.bouncycastle.crypto.CipherParameters)
	 */
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		// we don't mind any parameters that may come in
		this.initialised = true;
	}

	/* (non-Javadoc)
	 * @see org.bouncycastle.crypto.BlockCipher#getAlgorithmName()
	 */
	public virtual string AlgorithmName {
		get {
			return "Null";
		}
	}

	/* (non-Javadoc)
	 * @see org.bouncycastle.crypto.BlockCipher#getBlockSize()
	 */
	public virtual int GetBlockSize() {
		return blockSize;
	}

	/* (non-Javadoc)
	 * @see org.bouncycastle.crypto.BlockCipher#processBlock(byte[], int, byte[], int)
	 */
	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (!initialised) {
			throw new System.InvalidOperationException("Null engine not initialised");
		}
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + blockSize) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		for (int i = 0; i < blockSize; ++i) {
			@out[outOff + i] = @in[inOff + i];
		}
		return blockSize;
	}

	/* (non-Javadoc)
	 * @see org.bouncycastle.crypto.BlockCipher#reset()
	 */
	public virtual void Reset() {
		// nothing needs to be done
	}
}
