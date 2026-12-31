namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// Implementation of Martin Hell's, Thomas Johansson's and Willi Meier's stream
/// cipher, Grain v1.
/// </summary>
public partial class Grainv1Engine : IStreamCipher {
	/// <summary>Constants</summary>
	private const int STATE_SIZE = 5;

	/// <summary>
	/// Variables to hold the state of the engine during encryption and
	/// decryption
	/// </summary>
	private byte[] workingKey;

	private byte[] workingIV;

	private byte[] @out;

	private int[] lfsr;

	private int[] nfsr;

	private int output;

	private int index = 2;

	private bool initialised = false;

	public virtual string AlgorithmName {
		get {
			return "Grain v1";
		}
	}

	/// <summary>Initialize a Grain v1 cipher.</summary>
	/// <param name="forEncryption">Whether or not we are for encryption.</param>
	/// <param name="params">The parameters required to set up the cipher.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> If the params argument is inappropriate.</remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		/*
		 * Grain encryption and decryption is completely symmetrical, so the
		 * 'forEncryption' is irrelevant.
		 */
		if (!(@params is ParametersWithIV)) {
			throw new System.ArgumentException("Grain v1 init parameters must include an IV");
		}
		ParametersWithIV ivParams = (ParametersWithIV)@params;
		byte[] iv = ivParams.IV;
		if (iv == null || iv.Length != 8) {
			throw new System.ArgumentException("Grain v1 requires exactly 8 bytes of IV");
		}
		if (!(ivParams.Parameters is KeyParameter)) {
			throw new System.ArgumentException("Grain v1 init parameters must include a key");
		}
		KeyParameter key = (KeyParameter)ivParams.Parameters;
		byte[] keyBytes = key.Key;
		if (keyBytes.Length != 10) {
			throw new System.ArgumentException("Grain v1 key must be 80 bits long");
		}
		/*
		 * Initialize variables.
		 */
		workingIV = new byte[keyBytes.Length];
		workingKey = new byte[keyBytes.Length];
		lfsr = new int[STATE_SIZE];
		nfsr = new int[STATE_SIZE];
		@out = new byte[2];
		JavaSystem.Arraycopy(iv, 0, workingIV, 0, iv.Length);
		JavaSystem.Arraycopy(keyBytes, 0, workingKey, 0, keyBytes.Length);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 80, @params, Utils.GetPurpose(forEncryption)));
		Reset();
	}

	/// <summary>160 clocks initialization phase.</summary>
	private void InitGrain() {
		for (int i = 0; i < 10; i++) {
			output = GetOutput();
			nfsr = Shift(nfsr, GetOutputNFSR() ^ lfsr[0] ^ output);
			lfsr = Shift(lfsr, GetOutputLFSR() ^ output);
		}
		initialised = true;
	}

	/// <summary>Get output from non-linear function g(x).</summary>
	/// <returns>Output from NFSR.</returns>
	private int GetOutputNFSR() {
		int b0 = nfsr[0];
		int b9 = nfsr[0] >>> 9 | nfsr[1] << 7;
		int b14 = nfsr[0] >>> 14 | nfsr[1] << 2;
		int b15 = nfsr[0] >>> 15 | nfsr[1] << 1;
		int b21 = nfsr[1] >>> 5 | nfsr[2] << 11;
		int b28 = nfsr[1] >>> 12 | nfsr[2] << 4;
		int b33 = nfsr[2] >>> 1 | nfsr[3] << 15;
		int b37 = nfsr[2] >>> 5 | nfsr[3] << 11;
		int b45 = nfsr[2] >>> 13 | nfsr[3] << 3;
		int b52 = nfsr[3] >>> 4 | nfsr[4] << 12;
		int b60 = nfsr[3] >>> 12 | nfsr[4] << 4;
		int b62 = nfsr[3] >>> 14 | nfsr[4] << 2;
		int b63 = nfsr[3] >>> 15 | nfsr[4] << 1;
		return (b62 ^ b60 ^ b52 ^ b45 ^ b37 ^ b33 ^ b28 ^ b21 ^ b14 ^ b9 ^ b0 ^ b63 & b60 ^ b37 & b33 ^ b15 & b9 ^ b60 & b52 & b45 ^ b33 & b28 & b21 ^ b63 & b45 & b28 & b9 ^ b60 & b52 & b37 & b33 ^ b63 & b60 & b21 & b15 ^ b63 & b60 & b52 & b45 & b37 ^ b33 & b28 & b21 & b15 & b9 ^ b52 & b45 & b37 & b33 & b28 & b21) & 0x0000FFFF;
	}

	/// <summary>Get output from linear function f(x).</summary>
	/// <returns>Output from LFSR.</returns>
	private int GetOutputLFSR() {
		int s0 = lfsr[0];
		int s13 = lfsr[0] >>> 13 | lfsr[1] << 3;
		int s23 = lfsr[1] >>> 7 | lfsr[2] << 9;
		int s38 = lfsr[2] >>> 6 | lfsr[3] << 10;
		int s51 = lfsr[3] >>> 3 | lfsr[4] << 13;
		int s62 = lfsr[3] >>> 14 | lfsr[4] << 2;
		return (s0 ^ s13 ^ s23 ^ s38 ^ s51 ^ s62) & 0x0000FFFF;
	}

	/// <summary>Get output from output function h(x).</summary>
	/// <returns>Output from h(x).</returns>
	private int GetOutput() {
		int b1 = nfsr[0] >>> 1 | nfsr[1] << 15;
		int b2 = nfsr[0] >>> 2 | nfsr[1] << 14;
		int b4 = nfsr[0] >>> 4 | nfsr[1] << 12;
		int b10 = nfsr[0] >>> 10 | nfsr[1] << 6;
		int b31 = nfsr[1] >>> 15 | nfsr[2] << 1;
		int b43 = nfsr[2] >>> 11 | nfsr[3] << 5;
		int b56 = nfsr[3] >>> 8 | nfsr[4] << 8;
		int b63 = nfsr[3] >>> 15 | nfsr[4] << 1;
		int s3 = lfsr[0] >>> 3 | lfsr[1] << 13;
		int s25 = lfsr[1] >>> 9 | lfsr[2] << 7;
		int s46 = lfsr[2] >>> 14 | lfsr[3] << 2;
		int s64 = lfsr[4];
		return (s25 ^ b63 ^ s3 & s64 ^ s46 & s64 ^ s64 & b63 ^ s3 & s25 & s46 ^ s3 & s46 & s64 ^ s3 & s46 & b63 ^ s25 & s46 & b63 ^ s46 & s64 & b63 ^ b1 ^ b2 ^ b4 ^ b10 ^ b31 ^ b43 ^ b56) & 0x0000FFFF;
	}

	/// <summary>Shift array 16 bits and add val to index.length - 1.</summary>
	/// <param name="array">The array to shift.</param>
	/// <param name="val">The value to shift in.</param>
	/// <returns>The shifted array with val added to index.length - 1.</returns>
	private int[] Shift(int[] array, int val) {
		array[0] = array[1];
		array[1] = array[2];
		array[2] = array[3];
		array[3] = array[4];
		array[4] = val;
		return array;
	}

	/// <summary>Set keys, reset cipher.</summary>
	/// <param name="keyBytes">The key.</param>
	/// <param name="ivBytes">The IV.</param>
	private void SetKey(byte[] keyBytes, byte[] ivBytes) {
		ivBytes[8] = unchecked((byte)(0xFF));
		ivBytes[9] = unchecked((byte)(0xFF));
		workingKey = keyBytes;
		workingIV = ivBytes;
		/*
		 * Load NFSR and LFSR
		 */
		int j = 0;
		for (int i = 0; i < nfsr.Length; i++) {
			nfsr[i] = ((sbyte)workingKey[j + 1] << 8 | workingKey[j] & 0xFF) & 0x0000FFFF;
			lfsr[i] = ((sbyte)workingIV[j + 1] << 8 | workingIV[j] & 0xFF) & 0x0000FFFF;
			j += 2;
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
		// output overlapping the input from ahead of it would overwrite input not yet read, so the input is first moved to where the output goes
		if (@in == @out && inOff < outOff && outOff - inOff < len) {
			JavaSystem.Arraycopy(@in, inOff, @out, outOff, len);
			inOff = outOff;
		}
		for (int i = 0; i < len; i++) {
			@out[outOff + i] = (byte)((sbyte)@in[inOff + i] ^ (sbyte)GetKeyStream());
		}
	}

	public virtual void Reset() {
		index = 2;
		SetKey(workingKey, workingIV);
		InitGrain();
	}

	/// <summary>Run Grain one round(i.e. 16 bits).</summary>
	private void OneRound() {
		output = GetOutput();
		@out[0] = (byte)output;
		@out[1] = (byte)(output >> 8);
		nfsr = Shift(nfsr, GetOutputNFSR() ^ lfsr[0]);
		lfsr = Shift(lfsr, GetOutputLFSR());
	}

	public virtual byte ReturnByte(byte @in) {
		if (!initialised) {
			throw new System.InvalidOperationException(AlgorithmName + " not initialised");
		}
		return (byte)((sbyte)@in ^ (sbyte)GetKeyStream());
	}

	private byte GetKeyStream() {
		if (index > 1) {
			OneRound();
			index = 0;
		}
		return @out[index++];
	}
}
