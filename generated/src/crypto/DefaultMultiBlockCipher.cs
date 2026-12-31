namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public abstract partial class DefaultMultiBlockCipher : IMultiBlockCipher {
	protected DefaultMultiBlockCipher() {
	}

	public virtual int MultiBlockSize {
		get {
			return this.GetBlockSize();
		}
	}

	public virtual int ProcessBlocks(byte[] @in, int inOff, int blockCount, byte[] @out, int outOff) {
		int resultLen = 0;
		int blockSize = this.GetBlockSize();
		int len = blockCount * blockSize;
		if (@in == @out) {
			@in = new byte[len];
			JavaSystem.Arraycopy(@out, inOff, @in, 0, len);
			inOff = 0;
		}
		for (int i = 0; i != blockCount; i++) {
			resultLen += this.ProcessBlock(@in, inOff, @out, outOff + resultLen);
			inOff += blockSize;
		}
		return resultLen;
	}

	public abstract string AlgorithmName { get; }

	public abstract int GetBlockSize();

	public abstract void Init(bool a0, ICipherParameters a1);

	public abstract int ProcessBlock(byte[] a0, int a1, byte[] a2, int a3);

	public abstract void Reset();
}
