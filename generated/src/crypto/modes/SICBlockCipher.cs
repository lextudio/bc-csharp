namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>
/// Implements the Segmented Integer Counter (SIC) mode on top of a simple
/// block cipher. This mode is also known as CTR mode.
/// </summary>
/// <remarks>
/// With an IV shorter than the block size, the counter occupies the remaining low bytes and
/// running past its range throws an IllegalStateException. With a full-block IV the whole block
/// is the counter; the advance since init is bounded at 2^64 blocks (the widest range
/// getPosition()/skip arithmetic can represent), past which the same exception is thrown.
/// </remarks>
public partial class SicBlockCipher : StreamBlockCipher, ICtrModeCipher {
	private readonly IBlockCipher cipher;

	private readonly int blockSize;

	// where the low 8-byte counter lane starts; 0 for block sizes of 8 or less
	private readonly int laneOff;

	private byte[] IV;

	private byte[] counter;

	private byte[] counterOut;

	private int byteCount;

	private bool fullBlockIV;

	// full-block IV, block size over 8: counter[laneOff - 1] != guardByte proves the advance since init is below 2^64 blocks
	private byte guardByte;

	// full-block IV, block size of 8 or less: advance since init in blocks mod 2^64, resynced on skip/seekTo
	private long used;

	// full-block IV only: the advance since init has been seen to be out of range
	private bool overflow;

	// scratch for populateDelta in the range checks
	private byte[] delta;

	/// <summary>Return a new SIC/CTR mode cipher based on the passed in base cipher</summary>
	/// <param name="cipher">the base cipher for the SIC/CTR mode.</param>
	public static ICtrModeCipher NewInstance(IBlockCipher cipher) {
		return new SicBlockCipher(cipher);
	}

	/// <summary>Basic constructor.</summary>
	/// <param name="c">the block cipher to be used.</param>
	/// <remarks>Deprecated. use newInstance() method.</remarks>
	public SicBlockCipher(IBlockCipher c) : base(c) {
		this.cipher = c;
		this.blockSize = cipher.GetBlockSize();
		this.laneOff = (blockSize > 8) ? blockSize - 8 : 0;
		this.IV = new byte[blockSize];
		this.counter = new byte[blockSize];
		this.counterOut = new byte[blockSize];
		this.delta = new byte[blockSize];
		this.byteCount = 0;
	}

	public override void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			this.IV = Arrays.Clone(ivParam.IV);
			if (blockSize < IV.Length) {
				throw new System.ArgumentException("CTR/SIC mode requires IV no greater than: " + blockSize + " bytes.");
			}
			int maxCounterSize = (8 > blockSize / 2) ? blockSize / 2 : 8;
			if (blockSize - IV.Length > maxCounterSize) {
				throw new System.ArgumentException("CTR/SIC mode requires IV of at least: " + (blockSize - maxCounterSize) + " bytes.");
			}
			this.fullBlockIV = (IV.Length == blockSize);
			if (fullBlockIV && laneOff > 0) {
				this.guardByte = (byte)((sbyte)IV[laneOff - 1] + 1);
			}
			// if null it's an IV changed only.
			if (ivParam.Parameters != null) {
				cipher.Init(true, ivParam.Parameters);
			}
			Reset();
		}
		else {
			throw new System.ArgumentException("CTR/SIC mode requires ParametersWithIV");
		}
	}

	public override string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/SIC";
		}
	}

	public override int GetBlockSize() {
		return cipher.GetBlockSize();
	}

	public override int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (byteCount != 0) {
			ProcessBytes(@in, inOff, blockSize, @out, outOff);
			return blockSize;
		}
		if (inOff + blockSize > @in.Length) {
			throw new DataLengthException("input buffer too small");
		}
		if (outOff + blockSize > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		CheckLastIncrement();
		cipher.ProcessBlock(counter, 0, counterOut, 0);
		for (int i = 0; i < blockSize; ++i) {
			@out[outOff + i] = (byte)((sbyte)@in[inOff + i] ^ (sbyte)counterOut[i]);
		}
		IncrementCounter();
		return blockSize;
	}

	public override void ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (inOff + len > @in.Length) {
			throw new DataLengthException("input buffer too small");
		}
		if (outOff + len > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		// output overlapping the input from ahead of it would overwrite input not yet read, so the input is first moved to where the output goes
		if (@in == @out && inOff < outOff && outOff - inOff < len) {
			JavaSystem.Arraycopy(@in, inOff, @out, outOff, len);
			inOff = outOff;
		}
		for (int i = 0; i < len; ++i) {
			byte next;
			if (byteCount == 0) {
				CheckLastIncrement();
				cipher.ProcessBlock(counter, 0, counterOut, 0);
				next = (byte)((sbyte)@in[inOff + i] ^ (sbyte)counterOut[byteCount++]);
			}
			else {
				next = (byte)((sbyte)@in[inOff + i] ^ (sbyte)counterOut[byteCount++]);
				if (byteCount == counter.Length) {
					byteCount = 0;
					IncrementCounter();
				}
			}
			@out[outOff + i] = next;
		}
	}

	protected internal override byte CalculateByte(byte @in) {
		if (byteCount == 0) {
			CheckLastIncrement();
			cipher.ProcessBlock(counter, 0, counterOut, 0);
			return (byte)((sbyte)counterOut[byteCount++] ^ (sbyte)@in);
		}
		byte rv = (byte)((sbyte)counterOut[byteCount++] ^ (sbyte)@in);
		if (byteCount == counter.Length) {
			byteCount = 0;
			IncrementCounter();
		}
		return rv;
	}

	private void CheckCounter() {
		if (IV.Length < blockSize) {
			for (int i = IV.Length - 1; i >= 0; i--) {
				if (counter[i] != IV[i]) {
					throw new System.InvalidOperationException("Counter in CTR/SIC mode out of range.");
				}
			}
		}
		else {
			// full-block IV: the authoritative bound of the advance since init at 2^64 blocks, run per skip/seekTo
			if (overflow || PopulateDelta(delta)) {
				overflow = true;
				throw new System.InvalidOperationException("Counter in CTR/SIC mode out of range.");
			}
			if (laneOff == 0) {
				// no upper lane to watch per block - resync the block accumulator instead
				used = Pack.BigEndianToLong(delta, delta.Length - 8);
			}
		}
	}

	private void CheckLastIncrement() {
		if (IV.Length < blockSize) {
			if (counter[IV.Length - 1] != IV[IV.Length - 1]) {
				throw new System.InvalidOperationException("Counter in CTR/SIC mode out of range.");
			}
		}
		else if (laneOff > 0) {
			// full-block IV: on a guard byte match the full-width delta separates the legal terminal window from 2^64 blocks reached
			if (overflow || (counter[laneOff - 1] == guardByte && PopulateDelta(delta))) {
				overflow = true;
				throw new System.InvalidOperationException("Counter in CTR/SIC mode out of range.");
			}
		}
		else if (overflow) {
			// full-block IV on a block size of 8 or less: the block accumulator came around
			throw new System.InvalidOperationException("Counter in CTR/SIC mode out of range.");
		}
	}

	private void IncrementCounter() {
		int i = counter.Length;
		while (--i >= 0) {
			if (++counter[i] != 0) {
				break;
			}
		}
		if (laneOff == 0 && ++used == 0 && fullBlockIV) {
			// the advance since init has come around to 2^64 blocks - see checkLastIncrement
			overflow = true;
		}
	}

	// single big-endian addition of a 64-bit block count into the counter, modular like incrementCounter
	private void AddToCounter(long numBlocks) {
		int carry = 0;
		for (int i = counter.Length - 1; i >= 0; i--) {
			int pos = counter.Length - 1 - i;
			int sum = (counter[i] & 0xff) + carry;
			if (pos < 8) {
				sum += (int)(numBlocks >>> (8 * pos)) & 0xff;
			}
			counter[i] = (byte)sum;
			carry = sum >>> 8;
		}
	}

	// single big-endian subtraction of a 64-bit block count from the counter, modular like addToCounter
	private void SubtractFromCounter(long numBlocks) {
		int borrow = 0;
		for (int i = counter.Length - 1; i >= 0; i--) {
			int pos = counter.Length - 1 - i;
			int v = (counter[i] & 0xff) - borrow;
			if (pos < 8) {
				v -= (int)(numBlocks >>> (8 * pos)) & 0xff;
			}
			if (v < 0) {
				v += 256;
				borrow = 1;
			}
			else {
				borrow = 0;
			}
			counter[i] = (byte)v;
		}
	}

	private void AdjustCounter(long n) {
		// split moves at the extremes of the long range in two: the (n + byteCount) / (-n - byteCount) arithmetic below overflows on them
		if (n == Long.MIN_VALUE || n > Long.MAX_VALUE - blockSize) {
			long half = n / 2;
			AdjustCounter(half);
			AdjustCounter(n - half);
			return;
		}
		if (n >= 0) {
			long numBlocks = (n + byteCount) / blockSize;
			AddToCounter(numBlocks);
			byteCount = (int)((n + byteCount) - (blockSize * numBlocks));
		}
		else {
			long numBlocks = (-n - byteCount) / blockSize;
			SubtractFromCounter(numBlocks);
			int gap = (int)(byteCount + n + (blockSize * numBlocks));
			if (gap >= 0) {
				byteCount = gap;
			}
			else {
				SubtractFromCounter(1);
				byteCount = blockSize + gap;
			}
		}
	}

	public override void Reset() {
		Arrays.Fill(counter, unchecked((byte)(0)));
		JavaSystem.Arraycopy(IV, 0, counter, 0, IV.Length);
		cipher.Reset();
		this.byteCount = 0;
		this.used = 0;
		this.overflow = false;
	}

	public virtual long Skip(long numberOfBytes) {
		AdjustCounter(numberOfBytes);
		CheckCounter();
		cipher.ProcessBlock(counter, 0, counterOut, 0);
		return numberOfBytes;
	}

	public virtual long SeekTo(long position) {
		Reset();
		return Skip(position);
	}

	/// <summary>
	/// Big-endian modular subtraction of the initial counter (the IV, zero-padded on the right) from
	/// the current counter into res, carrying the borrow explicitly across every byte - a raw byte
	/// decrement drops the borrow when the decremented byte wraps 0x00 -&gt; 0xFF.
	/// </summary>
	/// <returns>
	/// true when the difference has a non-zero byte above the low 8 - the counter has
	///         advanced 2^64 or more blocks since init, or moved below its starting value.
	/// </returns>
	private bool PopulateDelta(byte[] res) {
		int borrow = 0;
		for (int i = res.Length - 1; i >= 0; i--) {
			int v = (counter[i] & 0xff) - borrow;
			if (i < IV.Length) {
				v -= (IV[i] & 0xff);
			}
			if (v < 0) {
				v += 256;
				borrow = 1;
			}
			else {
				borrow = 0;
			}
			res[i] = (byte)v;
		}
		for (int i = 0; i != laneOff; i++) {
			if (res[i] != 0) {
				return true;
			}
		}
		return false;
	}

	public virtual long Position {
		get {
			PopulateDelta(delta);
			return Pack.BigEndianToLong(delta, delta.Length - 8) * blockSize + byteCount;
		}
	}
}
