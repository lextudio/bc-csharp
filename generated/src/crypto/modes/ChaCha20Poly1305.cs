namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ChaCha7539Engine = Org.BouncyCastle.Crypto.Engines.ChaCha7539Engine;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Longs = Org.BouncyCastle.Utilities.Longs;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Poly1305 = Org.BouncyCastle.Crypto.Macs.Poly1305;

public partial class ChaCha20Poly1305 : IAeadCipher {
	internal sealed partial class State {
		internal const int UNINITIALIZED = 0;

		internal const int ENC_INIT = 1;

		internal const int ENC_AAD = 2;

		internal const int ENC_DATA = 3;

		internal const int ENC_FINAL = 4;

		internal const int DEC_INIT = 5;

		internal const int DEC_AAD = 6;

		internal const int DEC_DATA = 7;

		internal const int DEC_FINAL = 8;
	}

	private const int BUF_SIZE = 64;

	private const int KEY_SIZE = 32;

	private const int MAC_SIZE = 16;

	private static readonly byte[] ZEROES = new byte[MAC_SIZE - 1];

	private const long AAD_LIMIT = unchecked(unchecked(Long.MAX_VALUE - Long.MIN_VALUE));

	private const long DATA_LIMIT = ((1L << 32) - 1) * 64;

	private readonly ChaCha7539Engine chacha20;

	private readonly IMac poly1305;

	private readonly int nonceSize;

	private readonly byte[] key = new byte[KEY_SIZE];

	private readonly byte[] nonce;

	private readonly byte[] buf = new byte[BUF_SIZE + MAC_SIZE];

	private readonly byte[] mac = new byte[MAC_SIZE];

	private byte[] initialAAD;

	private long aadCount;

	private long dataCount;

	private int state = ChaCha20Poly1305.State.UNINITIALIZED;

	private int bufPos;

	public ChaCha20Poly1305() : this(new Poly1305()) {
	}

	public ChaCha20Poly1305(IMac poly1305) : this(poly1305, new ChaCha7539Engine(), 12) {
	}

	/// <summary>
	/// Subclass-only constructor allowing the underlying ChaCha20 engine and
	/// nonce size to be supplied (used by XChaCha20-Poly1305, which swaps in
	/// an XChaCha20Engine and a 24-byte nonce while reusing the rest of the
	/// AEAD construction unchanged).
	/// </summary>
	protected ChaCha20Poly1305(IMac poly1305, ChaCha7539Engine chacha20, int nonceSize) {
		if (null == poly1305) {
			throw new System.ArgumentNullException(null, "'poly1305' cannot be null");
		}
		if (MAC_SIZE != poly1305.GetMacSize()) {
			throw new System.ArgumentException("'poly1305' must be a 128-bit MAC");
		}
		this.chacha20 = chacha20;
		this.poly1305 = poly1305;
		this.nonceSize = nonceSize;
		this.nonce = new byte[nonceSize];
	}

	public virtual string AlgorithmName {
		get {
			return "ChaCha20Poly1305";
		}
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		KeyParameter keyParameter = null;
		byte[] initNonce;
		ICipherParameters chacha20Params;
		if (@params is AeadParameters) {
			AeadParameters aeadParameters = (AeadParameters)@params;
			int macSizeInBits = aeadParameters.MacSize;
			if ((MAC_SIZE * 8) != macSizeInBits) {
				throw new System.ArgumentException("Invalid value for MAC size: " + macSizeInBits);
			}
			keyParameter = aeadParameters.Key;
			initNonce = aeadParameters.Nonce;
			chacha20Params = new ParametersWithIV(keyParameter, initNonce);
			this.initialAAD = aeadParameters.AssociatedText;
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV withIV = (ParametersWithIV)@params;
			ICipherParameters innerParameters = withIV.Parameters;
			if (innerParameters != null) {
				if (!(innerParameters is KeyParameter)) {
					throw new System.ArgumentException("invalid parameters passed to " + AlgorithmName);
				}
				keyParameter = (KeyParameter)innerParameters;
			}
			initNonce = withIV.IV;
			chacha20Params = withIV;
			this.initialAAD = null;
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to " + AlgorithmName);
		}
		// Validate key
		if (null == keyParameter) {
			if (ChaCha20Poly1305.State.UNINITIALIZED == state) {
				throw new System.ArgumentException("Key must be specified in initial init");
			}
		}
		else {
			if (KEY_SIZE != keyParameter.KeyLength) {
				throw new System.ArgumentException("Key must be 256 bits");
			}
		}
		// Validate nonce
		if (null == initNonce || nonceSize != initNonce.Length) {
			throw new System.ArgumentException("Nonce must be " + (nonceSize * 8) + " bits");
		}
		// Check for encryption with reused nonce
		if (ChaCha20Poly1305.State.UNINITIALIZED != state && forEncryption && Arrays.AreEqual(nonce, initNonce)) {
			if (null == keyParameter || Arrays.AreEqual(key, keyParameter.Key)) {
				throw new System.ArgumentException("cannot reuse nonce for " + AlgorithmName + " encryption");
			}
		}
		if (null != keyParameter) {
			keyParameter.CopyTo(key, 0, KEY_SIZE);
		}
		JavaSystem.Arraycopy(initNonce, 0, nonce, 0, nonceSize);
		chacha20.Init(true, chacha20Params);
		this.state = forEncryption ? ChaCha20Poly1305.State.ENC_INIT : ChaCha20Poly1305.State.DEC_INIT;
		Reset(true, false);
	}

	public virtual int GetOutputSize(int len) {
		int total = JavaMath.Max(0, len) + bufPos;
		switch (state) {
		case ChaCha20Poly1305.State.DEC_INIT:
		case ChaCha20Poly1305.State.DEC_AAD:
		case ChaCha20Poly1305.State.DEC_DATA:
			return JavaMath.Max(0, total - MAC_SIZE);
		case ChaCha20Poly1305.State.ENC_INIT:
		case ChaCha20Poly1305.State.ENC_AAD:
		case ChaCha20Poly1305.State.ENC_DATA:
			return total + MAC_SIZE;
		default:
			throw new System.InvalidOperationException();
		}
	}

	public virtual int GetUpdateOutputSize(int len) {
		int total = JavaMath.Max(0, len) + bufPos;
		switch (state) {
		case ChaCha20Poly1305.State.DEC_INIT:
		case ChaCha20Poly1305.State.DEC_AAD:
		case ChaCha20Poly1305.State.DEC_DATA:
			total = JavaMath.Max(0, total - MAC_SIZE);
			break;
		case ChaCha20Poly1305.State.ENC_INIT:
		case ChaCha20Poly1305.State.ENC_AAD:
		case ChaCha20Poly1305.State.ENC_DATA:
			break;
		default:
			throw new System.InvalidOperationException();
		}
		return total - (total % BUF_SIZE);
	}

	public virtual void ProcessAadByte(byte @in) {
		CheckAAD();
		this.aadCount = IncrementCount(aadCount, 1, AAD_LIMIT);
		poly1305.Update(@in);
	}

	public virtual void ProcessAadBytes(byte[] @in, int inOff, int len) {
		if (null == @in) {
			throw new System.ArgumentNullException(null, "'in' cannot be null");
		}
		if (inOff < 0) {
			throw new System.ArgumentException("'inOff' cannot be negative");
		}
		if (len < 0) {
			throw new System.ArgumentException("'len' cannot be negative");
		}
		if (inOff > (@in.Length - len)) {
			throw new DataLengthException("Input buffer too short");
		}
		CheckAAD();
		if (len > 0) {
			this.aadCount = IncrementCount(aadCount, len, AAD_LIMIT);
			poly1305.BlockUpdate(@in, inOff, len);
		}
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		CheckData();
		switch (state) {
		case ChaCha20Poly1305.State.DEC_DATA:
			{
				buf[bufPos] = @in;
				if (++bufPos == buf.Length) {
					poly1305.BlockUpdate(buf, 0, BUF_SIZE);
					ProcessData(buf, 0, BUF_SIZE, @out, outOff);
					JavaSystem.Arraycopy(buf, BUF_SIZE, buf, 0, MAC_SIZE);
					this.bufPos = MAC_SIZE;
					return BUF_SIZE;
				}
				return 0;
			}
		case ChaCha20Poly1305.State.ENC_DATA:
			{
				buf[bufPos] = @in;
				if (++bufPos == BUF_SIZE) {
					ProcessData(buf, 0, BUF_SIZE, @out, outOff);
					poly1305.BlockUpdate(@out, outOff, BUF_SIZE);
					this.bufPos = 0;
					return BUF_SIZE;
				}
				return 0;
			}
		default:
			throw new System.InvalidOperationException();
		}
	}

	public virtual int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (null == @in) {
			throw new System.ArgumentNullException(null, "'in' cannot be null");
		}
		/*
		 * The BC provider can pass null when it expects no output (e.g. based on a
		 * getUpdateOutputSize call).
		 *
		 * See https://github.com/bcgit/bc-java/issues/674
		 */
		if (null == @out) {
			//            throw new NullPointerException("'out' cannot be null");
		}
		if (inOff < 0) {
			throw new System.ArgumentException("'inOff' cannot be negative");
		}
		if (len < 0) {
			throw new System.ArgumentException("'len' cannot be negative");
		}
		if (inOff > (@in.Length - len)) {
			throw new DataLengthException("Input buffer too short");
		}
		if (outOff < 0) {
			throw new System.ArgumentException("'outOff' cannot be negative");
		}
		if (@in == @out && Arrays.SegmentsOverlap(inOff, len, outOff, GetUpdateOutputSize(len))) {
			@in = new byte[len];
			JavaSystem.Arraycopy(@out, inOff, @in, 0, len);
			inOff = 0;
		}
		CheckData();
		int resultLen = 0;
		switch (state) {
		case ChaCha20Poly1305.State.DEC_DATA:
			{
				// a block is decrypted only once MAC_SIZE more bytes follow it, as until then it may hold the tag
				int pos = inOff;
				int end = inOff + len;
				while (bufPos > 0) {
					int need = BUF_SIZE - bufPos;
					if (need > 0) {
						if (end - pos < need + MAC_SIZE) {
							break;
						}
						JavaSystem.Arraycopy(@in, pos, buf, bufPos, need);
						pos += need;
						bufPos = BUF_SIZE;
					}
					else if (bufPos - BUF_SIZE + (end - pos) < MAC_SIZE) {
						break;
					}
					poly1305.BlockUpdate(buf, 0, BUF_SIZE);
					ProcessData(buf, 0, BUF_SIZE, @out, outOff + resultLen);
					resultLen += BUF_SIZE;
					bufPos -= BUF_SIZE;
					JavaSystem.Arraycopy(buf, BUF_SIZE, buf, 0, bufPos);
				}
				if (bufPos == 0 && end - pos - MAC_SIZE >= BUF_SIZE) {
					int run = WholeBlockRun(JavaMath.Min(end - pos - MAC_SIZE, @out.Length - (outOff + resultLen)));
					if (run > 0) {
						poly1305.BlockUpdate(@in, pos, run);
						ProcessData(@in, pos, run, @out, outOff + resultLen);
						pos += run;
						resultLen += run;
					}
				}
				// the tag lookahead, a partial block and any blocks wholeBlockRun held back go through the buffer
				while (pos < end) {
					int n = JavaMath.Min(end - pos, buf.Length - bufPos);
					JavaSystem.Arraycopy(@in, pos, buf, bufPos, n);
					pos += n;
					bufPos += n;
					if (bufPos == buf.Length) {
						poly1305.BlockUpdate(buf, 0, BUF_SIZE);
						ProcessData(buf, 0, BUF_SIZE, @out, outOff + resultLen);
						JavaSystem.Arraycopy(buf, BUF_SIZE, buf, 0, MAC_SIZE);
						this.bufPos = MAC_SIZE;
						resultLen += BUF_SIZE;
					}
				}
				break;
			}
		case ChaCha20Poly1305.State.ENC_DATA:
			{
				if (bufPos != 0) {
					while (len > 0) {
						--len;
						buf[bufPos] = @in[inOff++];
						if (++bufPos == BUF_SIZE) {
							ProcessData(buf, 0, BUF_SIZE, @out, outOff);
							poly1305.BlockUpdate(@out, outOff, BUF_SIZE);
							this.bufPos = 0;
							resultLen = BUF_SIZE;
							break;
						}
					}
				}
				// From two blocks: a single block is cheaper through the loop below
				if (len >= 2 * BUF_SIZE) {
					int run = WholeBlockRun(JavaMath.Min(len, @out.Length - (outOff + resultLen)));
					if (run > 0) {
						ProcessData(@in, inOff, run, @out, outOff + resultLen);
						poly1305.BlockUpdate(@out, outOff + resultLen, run);
						inOff += run;
						len -= run;
						resultLen += run;
					}
				}
				while (len >= BUF_SIZE) {
					ProcessData(@in, inOff, BUF_SIZE, @out, outOff + resultLen);
					poly1305.BlockUpdate(@out, outOff + resultLen, BUF_SIZE);
					inOff += BUF_SIZE;
					len -= BUF_SIZE;
					resultLen += BUF_SIZE;
				}
				if (len > 0) {
					JavaSystem.Arraycopy(@in, inOff, buf, 0, len);
					this.bufPos = len;
				}
				break;
			}
		default:
			throw new System.InvalidOperationException();
		}
		return resultLen;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (null == @out) {
			throw new System.ArgumentNullException(null, "'out' cannot be null");
		}
		if (outOff < 0) {
			throw new System.ArgumentException("'outOff' cannot be negative");
		}
		CheckData();
		Arrays.Clear(mac);
		int resultLen = 0;
		switch (state) {
		case ChaCha20Poly1305.State.DEC_DATA:
			{
				if (bufPos < MAC_SIZE) {
					throw new InvalidCipherTextException("data too short");
				}
				resultLen = bufPos - MAC_SIZE;
				if (outOff > (@out.Length - resultLen)) {
					throw new OutputLengthException("Output buffer too short");
				}
				if (resultLen > 0) {
					poly1305.BlockUpdate(buf, 0, resultLen);
					ProcessData(buf, 0, resultLen, @out, outOff);
				}
				FinishData(ChaCha20Poly1305.State.DEC_FINAL);
				if (!Arrays.ConstantTimeAreEqual(MAC_SIZE, mac, 0, buf, resultLen)) {
					// getMac() must not return the expected tag: it is a valid tag for the rejected input
					Arrays.Clear(mac);
					throw new InvalidCipherTextException("mac check in " + AlgorithmName + " failed");
				}
				break;
			}
		case ChaCha20Poly1305.State.ENC_DATA:
			{
				resultLen = bufPos + MAC_SIZE;
				if (outOff > (@out.Length - resultLen)) {
					throw new OutputLengthException("Output buffer too short");
				}
				if (bufPos > 0) {
					ProcessData(buf, 0, bufPos, @out, outOff);
					poly1305.BlockUpdate(@out, outOff, bufPos);
				}
				FinishData(ChaCha20Poly1305.State.ENC_FINAL);
				JavaSystem.Arraycopy(mac, 0, @out, outOff + bufPos, MAC_SIZE);
				break;
			}
		default:
			throw new System.InvalidOperationException();
		}
		Reset(false, true);
		return resultLen;
	}

	public virtual byte[] Mac {
		get {
			return Arrays.Clone(mac);
		}
	}

	public virtual void Reset() {
		Reset(true, true);
	}

	private void CheckAAD() {
		switch (state) {
		case ChaCha20Poly1305.State.DEC_INIT:
			this.state = ChaCha20Poly1305.State.DEC_AAD;
			break;
		case ChaCha20Poly1305.State.ENC_INIT:
			this.state = ChaCha20Poly1305.State.ENC_AAD;
			break;
		case ChaCha20Poly1305.State.DEC_AAD:
		case ChaCha20Poly1305.State.ENC_AAD:
			break;
		case ChaCha20Poly1305.State.ENC_FINAL:
			throw new System.InvalidOperationException(AlgorithmName + " cannot be reused for encryption");
		default:
			throw new System.InvalidOperationException(AlgorithmName + " needs to be initialized");
		}
	}

	private void CheckData() {
		switch (state) {
		case ChaCha20Poly1305.State.DEC_INIT:
		case ChaCha20Poly1305.State.DEC_AAD:
			FinishAAD(ChaCha20Poly1305.State.DEC_DATA);
			break;
		case ChaCha20Poly1305.State.ENC_INIT:
		case ChaCha20Poly1305.State.ENC_AAD:
			FinishAAD(ChaCha20Poly1305.State.ENC_DATA);
			break;
		case ChaCha20Poly1305.State.DEC_DATA:
		case ChaCha20Poly1305.State.ENC_DATA:
			break;
		case ChaCha20Poly1305.State.ENC_FINAL:
			throw new System.InvalidOperationException(AlgorithmName + " cannot be reused for encryption");
		default:
			throw new System.InvalidOperationException(AlgorithmName + " needs to be initialized");
		}
	}

	private void FinishAAD(int nextState) {
		PadMAC(aadCount);
		this.state = nextState;
	}

	private void FinishData(int nextState) {
		PadMAC(dataCount);
		byte[] lengths = new byte[16];
		Pack.LongToLittleEndian(aadCount, lengths, 0);
		Pack.LongToLittleEndian(dataCount, lengths, 8);
		poly1305.BlockUpdate(lengths, 0, 16);
		poly1305.DoFinal(mac, 0);
		this.state = nextState;
	}

	/// <summary>
	/// Return the length, a multiple of BUF_SIZE and at most maxLen, of a run of whole blocks that may go to the
	/// cipher and to Poly1305 in one call each. When decrypting, blocks that start in the buffer are first completed
	/// from the input one at a time, after which the input is block-aligned and every block followed by at least
	/// MAC_SIZE more bytes can go as one run. The last block before DATA_LIMIT is left to the one-block path, and
	/// maxLen is capped by the caller at the room left in the output, so what happens at either limit is unchanged.
	/// </summary>
	private int WholeBlockRun(int maxLen) {
		long headroom = DATA_LIMIT - BUF_SIZE - dataCount;
		if (maxLen < BUF_SIZE || headroom < BUF_SIZE) {
			return 0;
		}
		return (int)JavaMath.Min(maxLen, headroom) & -BUF_SIZE;
	}

	private long IncrementCount(long count, int increment, long limit) {
		if (Longs.CompareUnsigned(count, limit - increment) > 0) {
			throw new System.InvalidOperationException("Limit exceeded");
		}
		return count + increment;
	}

	private void InitMAC() {
		byte[] firstBlock = new byte[64];
		try {
			chacha20.ProcessBytes(firstBlock, 0, 64, firstBlock, 0);
			poly1305.Init(new KeyParameter(firstBlock, 0, 32));
		}
		finally {
			Arrays.Clear(firstBlock);
		}
	}

	private void PadMAC(long count) {
		int partial = (int)count & (MAC_SIZE - 1);
		if (0 != partial) {
			poly1305.BlockUpdate(ZEROES, 0, MAC_SIZE - partial);
		}
	}

	private void ProcessData(byte[] @in, int inOff, int inLen, byte[] @out, int outOff) {
		if (outOff > (@out.Length - inLen)) {
			throw new OutputLengthException("Output buffer too short");
		}
		chacha20.ProcessBytes(@in, inOff, inLen, @out, outOff);
		this.dataCount = IncrementCount(dataCount, inLen, DATA_LIMIT);
	}

	private void Reset(bool clearMac, bool resetCipher) {
		Arrays.Clear(buf);
		if (clearMac) {
			Arrays.Clear(mac);
		}
		this.aadCount = 0L;
		this.dataCount = 0L;
		this.bufPos = 0;
		switch (state) {
		case ChaCha20Poly1305.State.DEC_INIT:
		case ChaCha20Poly1305.State.ENC_INIT:
			break;
		case ChaCha20Poly1305.State.DEC_AAD:
		case ChaCha20Poly1305.State.DEC_DATA:
		case ChaCha20Poly1305.State.DEC_FINAL:
			this.state = ChaCha20Poly1305.State.DEC_INIT;
			break;
		case ChaCha20Poly1305.State.ENC_AAD:
		case ChaCha20Poly1305.State.ENC_DATA:
		case ChaCha20Poly1305.State.ENC_FINAL:
			this.state = ChaCha20Poly1305.State.ENC_FINAL;
			return;
		default:
			throw new System.InvalidOperationException(AlgorithmName + " needs to be initialized");
		}
		if (resetCipher) {
			chacha20.Reset();
		}
		InitMAC();
		if (null != initialAAD) {
			ProcessAadBytes(initialAAD, 0, initialAAD.Length);
		}
	}
}
