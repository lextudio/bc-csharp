namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Implementation of Bob Jenkin's ISAAC (Indirection Shift Accumulate Add and Count).
/// see: https://www.burtleburtle.net/bob/rand/isaacafa.html
/// </summary>
public partial class IsaacEngine : IStreamCipher {
	// Constants
	private readonly int sizeL = 8;

	private int stateArraySize;

	// 256
	// Cipher's internal state
	private int[] engineState = null;

	private int[] results = null;

	// randrsl
	private int a = 0;

	private int b = 0;

	private int c = 0;

	// Engine state
	private int index = 0;

	private byte[] workingKey = null;

	private bool initialised = false;

	/// <summary>initialise an ISAAC cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (!(@params is KeyParameter)) {
			throw new System.ArgumentException("invalid parameter passed to ISAAC init - " + @params.GetType().GetName());
		}
		/*
		 * ISAAC encryption and decryption is completely
		 * symmetrical, so the 'forEncryption' is
		 * irrelevant.
		 */
		KeyParameter p = (KeyParameter)@params;
		byte[] key = p.Key;
		SetKey(key);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, key.Length < 32 ? key.Length * 8 : 256, @params, Utils.GetPurpose(forEncryption)));
	}

	public virtual byte ReturnByte(byte @in) {
		if (index == 0) {
			Isaac();
		}
		byte @out = (byte)((sbyte)KeyStreamByte(index) ^ (sbyte)@in);
		index = (index + 1) & 1023;
		return @out;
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
		// output overlapping the input from ahead of it would overwrite input not yet read, so the input is first moved to where the output goes
		if (@in == @out && inOff < outOff && outOff - inOff < len) {
			JavaSystem.Arraycopy(@in, inOff, @out, outOff, len);
			inOff = outOff;
		}
		for (int i = 0; i < len; i++) {
			if (index == 0) {
				Isaac();
			}
			@out[i + outOff] = (byte)((sbyte)KeyStreamByte(index) ^ (sbyte)@in[i + inOff]);
			index = (index + 1) & 1023;
		}
	}

	public virtual string AlgorithmName {
		get {
			return "ISAAC";
		}
	}

	public virtual void Reset() {
		SetKey(workingKey);
	}

	// Private implementation
	private void SetKey(byte[] keyBytes) {
		workingKey = keyBytes;
		if (engineState == null) {
			engineState = new int[stateArraySize];
		}
		if (results == null) {
			results = new int[stateArraySize];
		}
		int i;
		int j;
		int k;
		// Reset state
		for (i = 0; i < stateArraySize; i++) {
			engineState[i] = results[i] = 0;
		}
		a = b = c = 0;
		// Reset index counter for output
		index = 0;
		// Convert the key bytes to ints and put them into results[] for initialization
		byte[] t = new byte[keyBytes.Length + (keyBytes.Length & 3)];
		JavaSystem.Arraycopy(keyBytes, 0, t, 0, keyBytes.Length);
		for (i = 0; i < t.Length; i += 4) {
			results[i >>> 2] = Pack.LittleEndianToInt(t, i);
		}
		// It has begun?
		int[] abcdefgh = new int[sizeL];
		for (i = 0; i < sizeL; i++) {
			abcdefgh[i] = unchecked((int)0x9e3779b9);
			// Phi (golden ratio)
		}
		for (i = 0; i < 4; i++) {
			Mix(abcdefgh);
		}
		for (i = 0; i < 2; i++) {
			for (j = 0; j < stateArraySize; j += sizeL) {
				for (k = 0; k < sizeL; k++) {
					abcdefgh[k] += (i < 1) ? results[j + k] : engineState[j + k];
				}
				Mix(abcdefgh);
				for (k = 0; k < sizeL; k++) {
					engineState[j + k] = abcdefgh[k];
				}
			}
		}
		Isaac();
		initialised = true;
	}

	/*
	 * Extract byte idx (0..1023) of the current keystream block directly from the
	 * generated words, in the same big-endian order Pack.intToBigEndian produces:
	 * byte j of results[w] is results[w] >>> (24 - 8*j).
	 */
	private byte KeyStreamByte(int idx) {
		return (byte)(results[idx >>> 2] >>> (24 - ((idx & 3) << 3)));
	}

	private void Isaac() {
		int i;
		int x;
		int y;
		b += ++c;
		for (i = 0; i < stateArraySize; i++) {
			x = engineState[i];
			switch (i & 3) {
			case 0:
				a ^= (a << 13);
				break;
			case 1:
				a ^= (a >>> 6);
				break;
			case 2:
				a ^= (a << 2);
				break;
			case 3:
				a ^= (a >>> 16);
				break;
			}
			a += engineState[(i + 128) & 0xFF];
			engineState[i] = y = engineState[(x >>> 2) & 0xFF] + a + b;
			results[i] = b = engineState[(y >>> 10) & 0xFF] + x;
		}
	}

	private void Mix(int[] x) {
		x[0] ^= x[1] << 11;
		x[3] += x[0];
		x[1] += x[2];
		x[1] ^= x[2] >>> 2;
		x[4] += x[1];
		x[2] += x[3];
		x[2] ^= x[3] << 8;
		x[5] += x[2];
		x[3] += x[4];
		x[3] ^= x[4] >>> 16;
		x[6] += x[3];
		x[4] += x[5];
		x[4] ^= x[5] << 10;
		x[7] += x[4];
		x[5] += x[6];
		x[5] ^= x[6] >>> 4;
		x[0] += x[5];
		x[6] += x[7];
		x[6] ^= x[7] << 8;
		x[1] += x[6];
		x[7] += x[0];
		x[7] ^= x[0] >>> 9;
		x[2] += x[7];
		x[0] += x[1];
	}

	public IsaacEngine() {
		Init_();
	}

	private void Init_() {
		stateArraySize = sizeL << 5;
	}
}
