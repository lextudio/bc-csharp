namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISkippingStreamCipher = Org.BouncyCastle.Crypto.ISkippingStreamCipher;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using MaxBytesExceededException = Org.BouncyCastle.Crypto.MaxBytesExceededException;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>Implementation of Daniel J. Bernstein's Salsa20 stream cipher, Snuffle 2005</summary>
public partial class Salsa20Engine : ISkippingStreamCipher {
	public static readonly int DefaultRounds = 20;

	/// <summary>Constants</summary>
	private const int STATE_SIZE = 16;

	// 16, 32 bit ints = 64 bytes
	private static readonly int[] TAU_SIGMA = Pack.LittleEndianToInt(global::Org.BouncyCastle.Utilities.Strings.ToByteArray("expand 16-byte k" + "expand 32-byte k"), 0, 8);

	protected virtual void PackTauOrSigma(int keyLength, int[] state, int stateOffset) {
		int tsOff = (keyLength - 16) / 4;
		state[stateOffset] = TAU_SIGMA[tsOff];
		state[stateOffset + 1] = TAU_SIGMA[tsOff + 1];
		state[stateOffset + 2] = TAU_SIGMA[tsOff + 2];
		state[stateOffset + 3] = TAU_SIGMA[tsOff + 3];
	}

	/// <remarks>Deprecated.</remarks>
	protected static readonly byte[] sigma = global::Org.BouncyCastle.Utilities.Strings.ToByteArray("expand 32-byte k");

	protected static readonly byte[] tau = global::Org.BouncyCastle.Utilities.Strings.ToByteArray("expand 16-byte k");

	protected int rounds;

	/*
	 * variables to hold the state of the engine
	 * during encryption and decryption
	 */
	private int index = 0;

	protected int[] engineState = new int[STATE_SIZE];

	// state
	protected int[] x = new int[STATE_SIZE];

	// internal buffer
	private byte[] keyStream = new byte[STATE_SIZE * 4];

	// expanded state, 64 bytes
	private bool initialised = false;

	/*
	 * internal counter
	 */
	private int cW0;

	private int cW1;

	private int cW2;

	/// <summary>Creates a 20 round Salsa20 engine.</summary>
	public Salsa20Engine() : this(DefaultRounds) {
	}

	/// <summary>Creates a Salsa20 engine with a specific number of rounds.</summary>
	/// <param name="rounds">the number of rounds (must be an even number).</param>
	public Salsa20Engine(int rounds) {
		if (rounds <= 0 || (rounds & 1) != 0) {
			throw new System.ArgumentException("'rounds' must be a positive, even number");
		}
		this.rounds = rounds;
	}

	/// <summary>initialise a Salsa20 cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		/*
		 * Salsa20 encryption and decryption is completely symmetrical, so the 'forEncryption' is
		 * irrelevant for implementation purposes. (Like 90% of stream ciphers)
		 */
		if (!(@params is ParametersWithIV)) {
			throw new System.ArgumentException(AlgorithmName + " Init parameters must include an IV");
		}
		ParametersWithIV ivParams = (ParametersWithIV)@params;
		byte[] iv = ivParams.IV;
		if (iv == null || iv.Length != NonceSize) {
			throw new System.ArgumentException(AlgorithmName + " requires exactly " + NonceSize + " bytes of IV");
		}
		ICipherParameters keyParam = ivParams.Parameters;
		if (keyParam == null) {
			if (!initialised) {
				throw new System.InvalidOperationException(AlgorithmName + " KeyParameter can not be null for first initialisation");
			}
			SetKey(null, iv);
		}
		else if (keyParam is KeyParameter) {
			byte[] key = ((KeyParameter)keyParam).Key;
			SetKey(key, iv);
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, key.Length * 8, @params, Utils.GetPurpose(forEncryption)));
		}
		else {
			throw new System.ArgumentException(AlgorithmName + " Init parameters must contain a KeyParameter (or null for re-init)");
		}
		Reset();
		initialised = true;
	}

	protected virtual int NonceSize {
		get {
			return 8;
		}
	}

	public virtual string AlgorithmName {
		get {
			string name = "Salsa20";
			if (rounds != DefaultRounds) {
				name += "/" + rounds;
			}
			return name;
		}
	}

	public virtual byte ReturnByte(byte @in) {
		if (LimitExceeded()) {
			throw new MaxBytesExceededException("2^70 byte limit per IV; Change IV");
		}
		byte @out = (byte)((sbyte)keyStream[index] ^ (sbyte)@in);
		index = (index + 1) & 63;
		if (index == 0) {
			AdvanceCounter();
			GenerateKeyStream(keyStream);
		}
		return @out;
	}

	protected virtual void AdvanceCounter(long diff) {
		int hi = (int)(diff >>> 32);
		int lo = (int)diff;
		if (hi > 0) {
			engineState[9] += hi;
		}
		int oldState = engineState[8];
		engineState[8] += lo;
		// unsigned carry: the low counter word wrapped past 2^32 iff its unsigned value decreased
		if ((engineState[8] & 0xffffffffL) < (oldState & 0xffffffffL)) {
			engineState[9]++;
		}
	}

	protected virtual void AdvanceCounter() {
		if (++engineState[8] == 0) {
			++engineState[9];
		}
	}

	protected virtual void RetreatCounter(long diff) {
		int hi = (int)(diff >>> 32);
		int lo = (int)diff;
		if (hi != 0) {
			if ((engineState[9] & 0xffffffffL) >= (hi & 0xffffffffL)) {
				engineState[9] -= hi;
			}
			else {
				throw new System.InvalidOperationException("attempt to reduce counter past zero.");
			}
		}
		if ((engineState[8] & 0xffffffffL) >= (lo & 0xffffffffL)) {
			engineState[8] -= lo;
		}
		else {
			if (engineState[9] != 0) {
				--engineState[9];
				engineState[8] -= lo;
			}
			else {
				throw new System.InvalidOperationException("attempt to reduce counter past zero.");
			}
		}
	}

	protected virtual void RetreatCounter() {
		if (engineState[8] == 0 && engineState[9] == 0) {
			throw new System.InvalidOperationException("attempt to reduce counter past zero.");
		}
		if (--engineState[8] == -1) {
			--engineState[9];
		}
	}

	public virtual void ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (!initialised) {
			throw new System.InvalidOperationException(AlgorithmName + " not initialised");
		}
		if ((inOff + len) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + len) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (LimitExceeded(len)) {
			throw new MaxBytesExceededException("2^70 byte limit per IV would be exceeded; Change IV");
		}
		// output overlapping the input from ahead of it would overwrite input not yet read, so the input is first moved to where the output goes
		if (@in == @out && inOff < outOff && outOff - inOff < len) {
			JavaSystem.Arraycopy(@in, inOff, @out, outOff, len);
			inOff = outOff;
		}
		int i = 0;
		/* The rest of a partly used block */
		for (; i < len && index != 0; i++) {
			@out[i + outOff] = (byte)((sbyte)keyStream[index] ^ (sbyte)@in[i + inOff]);
			index = (index + 1) & 63;
			if (index == 0) {
				AdvanceCounter();
				GenerateKeyStream(keyStream);
			}
		}
		/*
		 * Whole blocks, from the block boundary that leaves - or from i == len, where this does nothing - with no
		 * per-byte index arithmetic. Byte by byte and in order, as the other loops, so in and out may still overlap
		 * (output ahead of the input having been dealt with above); and like them, the next block's keystream is generated as soon as one block is used up.
		 */
		for (; len - i >= 64; i += 64) {
			int inPos = inOff + i;
			int outPos = outOff + i;
			for (int j = 0; j < 64; ++j) {
				@out[outPos + j] = (byte)((sbyte)keyStream[j] ^ (sbyte)@in[inPos + j]);
			}
			AdvanceCounter();
			GenerateKeyStream(keyStream);
		}
		/* The start of the next block */
		for (; i < len; i++) {
			@out[i + outOff] = (byte)((sbyte)keyStream[index] ^ (sbyte)@in[i + inOff]);
			index = (index + 1) & 63;
			if (index == 0) {
				AdvanceCounter();
				GenerateKeyStream(keyStream);
			}
		}
	}

	public virtual long Skip(long numberOfBytes) {
		// split Long.MIN_VALUE in two: its negation below overflows back to itself
		if (numberOfBytes == Long.MIN_VALUE) {
			Skip(numberOfBytes / 2);
			Skip(numberOfBytes / 2);
			return numberOfBytes;
		}
		if (numberOfBytes >= 0) {
			long remaining = numberOfBytes;
			if (remaining >= 64) {
				long count = remaining / 64;
				AdvanceCounter(count);
				remaining -= count * 64;
			}
			int oldIndex = index;
			index = (index + (int)remaining) & 63;
			if (index < oldIndex) {
				AdvanceCounter();
			}
		}
		else {
			long remaining = -numberOfBytes;
			if (remaining >= 64) {
				long count = remaining / 64;
				RetreatCounter(count);
				remaining -= count * 64;
			}
			for (long i = 0; i < remaining; i++) {
				if (index == 0) {
					RetreatCounter();
				}
				index = (index - 1) & 63;
			}
		}
		GenerateKeyStream(keyStream);
		return numberOfBytes;
	}

	public virtual long SeekTo(long position) {
		Reset();
		return Skip(position);
	}

	public virtual long Position {
		get {
			return Counter * 64 + index;
		}
	}

	public virtual void Reset() {
		index = 0;
		ResetLimitCounter();
		ResetCounter();
		GenerateKeyStream(keyStream);
	}

	protected virtual long Counter {
		get {
			return ((long)engineState[9] << 32) | (engineState[8] & 0xffffffffL);
		}
	}

	protected virtual void ResetCounter() {
		engineState[8] = engineState[9] = 0;
	}

	protected virtual void SetKey(byte[] keyBytes, byte[] ivBytes) {
		if (keyBytes != null) {
			if ((keyBytes.Length != 16) && (keyBytes.Length != 32)) {
				throw new System.ArgumentException(AlgorithmName + " requires 128 bit or 256 bit key");
			}
			int tsOff = (keyBytes.Length - 16) / 4;
			engineState[0] = TAU_SIGMA[tsOff];
			engineState[5] = TAU_SIGMA[tsOff + 1];
			engineState[10] = TAU_SIGMA[tsOff + 2];
			engineState[15] = TAU_SIGMA[tsOff + 3];
			// Key
			Pack.LittleEndianToInt(keyBytes, 0, engineState, 1, 4);
			Pack.LittleEndianToInt(keyBytes, keyBytes.Length - 16, engineState, 11, 4);
		}
		// IV
		Pack.LittleEndianToInt(ivBytes, 0, engineState, 6, 2);
	}

	protected virtual void GenerateKeyStream(byte[] output) {
		SalsaCore(rounds, engineState, x);
		Pack.IntToLittleEndian(x, output, 0);
	}

	/// <summary>Salsa20 function</summary>
	/// <param name="input">input data</param>
	public static void SalsaCore(int rounds, int[] input, int[] x) {
		if (input.Length != 16) {
			throw new System.ArgumentException();
		}
		if (x.Length != 16) {
			throw new System.ArgumentException();
		}
		if (rounds % 2 != 0) {
			throw new System.ArgumentException("Number of rounds must be even");
		}
		int x00 = input[0];
		int x01 = input[1];
		int x02 = input[2];
		int x03 = input[3];
		int x04 = input[4];
		int x05 = input[5];
		int x06 = input[6];
		int x07 = input[7];
		int x08 = input[8];
		int x09 = input[9];
		int x10 = input[10];
		int x11 = input[11];
		int x12 = input[12];
		int x13 = input[13];
		int x14 = input[14];
		int x15 = input[15];
		for (int i = rounds; i > 0; i -= 2) {
			x04 ^= Integers.RotateLeft(x00 + x12, 7);
			x08 ^= Integers.RotateLeft(x04 + x00, 9);
			x12 ^= Integers.RotateLeft(x08 + x04, 13);
			x00 ^= Integers.RotateLeft(x12 + x08, 18);
			x09 ^= Integers.RotateLeft(x05 + x01, 7);
			x13 ^= Integers.RotateLeft(x09 + x05, 9);
			x01 ^= Integers.RotateLeft(x13 + x09, 13);
			x05 ^= Integers.RotateLeft(x01 + x13, 18);
			x14 ^= Integers.RotateLeft(x10 + x06, 7);
			x02 ^= Integers.RotateLeft(x14 + x10, 9);
			x06 ^= Integers.RotateLeft(x02 + x14, 13);
			x10 ^= Integers.RotateLeft(x06 + x02, 18);
			x03 ^= Integers.RotateLeft(x15 + x11, 7);
			x07 ^= Integers.RotateLeft(x03 + x15, 9);
			x11 ^= Integers.RotateLeft(x07 + x03, 13);
			x15 ^= Integers.RotateLeft(x11 + x07, 18);
			x01 ^= Integers.RotateLeft(x00 + x03, 7);
			x02 ^= Integers.RotateLeft(x01 + x00, 9);
			x03 ^= Integers.RotateLeft(x02 + x01, 13);
			x00 ^= Integers.RotateLeft(x03 + x02, 18);
			x06 ^= Integers.RotateLeft(x05 + x04, 7);
			x07 ^= Integers.RotateLeft(x06 + x05, 9);
			x04 ^= Integers.RotateLeft(x07 + x06, 13);
			x05 ^= Integers.RotateLeft(x04 + x07, 18);
			x11 ^= Integers.RotateLeft(x10 + x09, 7);
			x08 ^= Integers.RotateLeft(x11 + x10, 9);
			x09 ^= Integers.RotateLeft(x08 + x11, 13);
			x10 ^= Integers.RotateLeft(x09 + x08, 18);
			x12 ^= Integers.RotateLeft(x15 + x14, 7);
			x13 ^= Integers.RotateLeft(x12 + x15, 9);
			x14 ^= Integers.RotateLeft(x13 + x12, 13);
			x15 ^= Integers.RotateLeft(x14 + x13, 18);
		}
		x[0] = x00 + input[0];
		x[1] = x01 + input[1];
		x[2] = x02 + input[2];
		x[3] = x03 + input[3];
		x[4] = x04 + input[4];
		x[5] = x05 + input[5];
		x[6] = x06 + input[6];
		x[7] = x07 + input[7];
		x[8] = x08 + input[8];
		x[9] = x09 + input[9];
		x[10] = x10 + input[10];
		x[11] = x11 + input[11];
		x[12] = x12 + input[12];
		x[13] = x13 + input[13];
		x[14] = x14 + input[14];
		x[15] = x15 + input[15];
	}

	private void ResetLimitCounter() {
		cW0 = 0;
		cW1 = 0;
		cW2 = 0;
	}

	private bool LimitExceeded() {
		if (++cW0 == 0) {
			if (++cW1 == 0) {
				return (++cW2 & 0x20) != 0;
				// 2^(32 + 32 + 6)
			}
		}
		return false;
	}

	/*
	 * this relies on the fact len will always be positive.
	 */
	private bool LimitExceeded(int len) {
		cW0 += len;
		if (cW0 < len && cW0 >= 0) {
			if (++cW1 == 0) {
				return (++cW2 & 0x20) != 0;
				// 2^(32 + 32 + 6)
			}
		}
		return false;
	}
}
