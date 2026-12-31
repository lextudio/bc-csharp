namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Grain-128 AEAD, based on the current round 3 submission, https://grain-128aead.github.io/</summary>
public partial class Grain128AeadEngine : AeadBaseEngine {
	/// <summary>Constants</summary>
	private const int STATE_SIZE = 4;

	/// <summary>
	/// Variables to hold the state of the engine during encryption and
	/// decryption
	/// </summary>
	private byte[] workingKey;

	private byte[] workingIV;

	private readonly int[] lfsr;

	private readonly int[] nfsr;

	private readonly int[] authAcc;

	private readonly int[] authSr;

	public Grain128AeadEngine() {
		algorithmName = "Grain-128AEAD";
		KEY_SIZE = 16;
		IV_SIZE = 12;
		MAC_SIZE = 8;
		lfsr = new int[STATE_SIZE];
		nfsr = new int[STATE_SIZE];
		authAcc = new int[2];
		authSr = new int[2];
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Immediate, AeadBaseEngine.AadOperatorType.Stream, AeadBaseEngine.DataOperatorType.StreamCipher);
	}

	/// <summary>Initialize a Grain-128AEAD cipher.</summary>
	protected override void Init(byte[] key, byte[] iv) {
		/*
		 * Initialize variables.
		 */
		workingIV = new byte[16];
		workingKey = key;
		JavaSystem.Arraycopy(iv, 0, workingIV, 0, IV_SIZE);
		workingIV[12] = unchecked((byte)(0xFF));
		workingIV[13] = unchecked((byte)(0xFF));
		workingIV[14] = unchecked((byte)(0xFF));
		workingIV[15] = unchecked((byte)(0x7F));
	}

	private void InitGrain(int[] auth) {
		for (int quotient = 0; quotient < 2; ++quotient) {
			for (int remainder = 0; remainder < 32; ++remainder) {
				auth[quotient] |= GetByteKeyStream() << remainder;
			}
		}
	}

	/// <summary>Get output from non-linear function g(x).</summary>
	/// <returns>Output from NFSR.</returns>
	private int GetOutputNFSR() {
		int b0 = nfsr[0];
		int b3 = nfsr[0] >>> 3;
		int b11 = nfsr[0] >>> 11;
		int b13 = nfsr[0] >>> 13;
		int b17 = nfsr[0] >>> 17;
		int b18 = nfsr[0] >>> 18;
		int b22 = nfsr[0] >>> 22;
		int b24 = nfsr[0] >>> 24;
		int b25 = nfsr[0] >>> 25;
		int b26 = nfsr[0] >>> 26;
		int b27 = nfsr[0] >>> 27;
		int b40 = nfsr[1] >>> 8;
		int b48 = nfsr[1] >>> 16;
		int b56 = nfsr[1] >>> 24;
		int b59 = nfsr[1] >>> 27;
		int b61 = nfsr[1] >>> 29;
		int b65 = nfsr[2] >>> 1;
		int b67 = nfsr[2] >>> 3;
		int b68 = nfsr[2] >>> 4;
		int b70 = nfsr[2] >>> 6;
		int b78 = nfsr[2] >>> 14;
		int b82 = nfsr[2] >>> 18;
		int b84 = nfsr[2] >>> 20;
		int b88 = nfsr[2] >>> 24;
		int b91 = nfsr[2] >>> 27;
		int b92 = nfsr[2] >>> 28;
		int b93 = nfsr[2] >>> 29;
		int b95 = nfsr[2] >>> 31;
		int b96 = nfsr[3];
		return (b0 ^ b26 ^ b56 ^ b91 ^ b96 ^ b3 & b67 ^ b11 & b13 ^ b17 & b18 ^ b27 & b59 ^ b40 & b48 ^ b61 & b65 ^ b68 & b84 ^ b22 & b24 & b25 ^ b70 & b78 & b82 ^ b88 & b92 & b93 & b95) & 1;
	}

	/// <summary>Get output from linear function f(x).</summary>
	/// <returns>Output from LFSR.</returns>
	private int GetOutputLFSR() {
		int s0 = lfsr[0];
		int s7 = lfsr[0] >>> 7;
		int s38 = lfsr[1] >>> 6;
		int s70 = lfsr[2] >>> 6;
		int s81 = lfsr[2] >>> 17;
		int s96 = lfsr[3];
		return (s0 ^ s7 ^ s38 ^ s70 ^ s81 ^ s96) & 1;
	}

	/// <summary>Get output from output function h(x).</summary>
	/// <returns>y_t.</returns>
	private int GetOutput() {
		int b2 = nfsr[0] >>> 2;
		int b12 = nfsr[0] >>> 12;
		int b15 = nfsr[0] >>> 15;
		int b36 = nfsr[1] >>> 4;
		int b45 = nfsr[1] >>> 13;
		int b64 = nfsr[2];
		int b73 = nfsr[2] >>> 9;
		int b89 = nfsr[2] >>> 25;
		int b95 = nfsr[2] >>> 31;
		int s8 = lfsr[0] >>> 8;
		int s13 = lfsr[0] >>> 13;
		int s20 = lfsr[0] >>> 20;
		int s42 = lfsr[1] >>> 10;
		int s60 = lfsr[1] >>> 28;
		int s79 = lfsr[2] >>> 15;
		int s93 = lfsr[2] >>> 29;
		int s94 = lfsr[2] >>> 30;
		return ((b12 & s8) ^ (s13 & s20) ^ (b95 & s42) ^ (s60 & s79) ^ (b12 & b95 & s94) ^ s93 ^ b2 ^ b15 ^ b36 ^ b45 ^ b64 ^ b73 ^ b89) & 1;
	}

	/// <summary>Shift array 1 bit and add val to index - 1.</summary>
	/// <param name="array">The array to shift.</param>
	/// <param name="val">The value to shift in.</param>
	private void Shift(int[] array, int val) {
		array[0] = (array[0] >>> 1) | (array[1] << 31);
		array[1] = (array[1] >>> 1) | (array[2] << 31);
		array[2] = (array[2] >>> 1) | (array[3] << 31);
		array[3] = (array[3] >>> 1) | (val << 31);
	}

	private void Shift() {
		Shift(nfsr, (GetOutputNFSR() ^ lfsr[0]) & 1);
		Shift(lfsr, (GetOutputLFSR()) & 1);
	}

	protected override void Reset(bool clearMac) {
		base.Reset(clearMac);
		Pack.LittleEndianToInt(workingKey, 0, nfsr);
		Pack.LittleEndianToInt(workingIV, 0, lfsr);
		Arrays.Clear(authAcc);
		Arrays.Clear(authSr);
		int output;
		// 320 clocks initialization phase.
		for (int i = 0; i < 320; ++i) {
			output = GetOutput();
			Shift(nfsr, (GetOutputNFSR() ^ lfsr[0] ^ output) & 1);
			Shift(lfsr, (GetOutputLFSR() ^ output) & 1);
		}
		for (int quotient = 0; quotient < 8; ++quotient) {
			for (int remainder = 0; remainder < 8; ++remainder) {
				output = GetOutput();
				Shift(nfsr, (GetOutputNFSR() ^ lfsr[0] ^ output ^ ((sbyte)(workingKey[quotient]) >> remainder)) & 1);
				Shift(lfsr, (GetOutputLFSR() ^ output ^ ((sbyte)(workingKey[quotient + 8]) >> remainder)) & 1);
			}
		}
		InitGrain(authAcc);
		InitGrain(authSr);
	}

	private void UpdateInternalState(int mask) {
		mask = -mask;
		authAcc[0] ^= authSr[0] & mask;
		authAcc[1] ^= authSr[1] & mask;
		mask = GetByteKeyStream();
		authSr[0] = (authSr[0] >>> 1) | (authSr[1] << 31);
		authSr[1] = (authSr[1] >>> 1) | (mask << 31);
	}

	public override int GetUpdateOutputSize(int len) {
		return GetTotalBytesForUpdate(len);
	}

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal) {
		FinishAAD1(nextState);
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		authAcc[0] ^= authSr[0];
		authAcc[1] ^= authSr[1];
		Pack.IntToLittleEndian(authAcc, mac, 0);
	}

	protected override void ProcessBufferAAD(byte[] input, int inOff) {
	}

	protected override void ProcessFinalAAD() {
		// Encode(ad length) denotes the message length encoded in the DER format.
		int len = aadOperator.Len;
		byte[] input = ((AeadBaseEngine.StreamAadOperator)aadOperator).Bytes;
		// Need up to 5 bytes for the DER length as an 'int'
		byte[] ader = new byte[5];
		int pos;
		if (len < 128) {
			pos = ader.Length - 1;
			ader[pos] = (byte)len;
		}
		else {
			pos = ader.Length;
			int dl = len;
			do {
				ader[--pos] = (byte)dl;
				dl >>>= 8;
			} while (dl != 0);
			int count = ader.Length - pos;
			ader[--pos] = (byte)(0x80 | count);
		}
		AbsorbAadData(ader, pos, ader.Length - pos);
		AbsorbAadData(input, 0, len);
	}

	private void AbsorbAadData(byte[] buf, int off, int len) {
		for (int i = 0; i < len; ++i) {
			byte b = buf[off + i];
			for (int j = 0; j < 8; ++j) {
				Shift();
				UpdateInternalState(((sbyte)b >> j) & 1);
			}
		}
	}

	private int GetByteKeyStream() {
		int rlt = GetOutput();
		Shift();
		return rlt;
	}

	protected override void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
		int len = dataOperator.Len;
		for (int i = 0; i < len; ++i) {
			byte cc = 0;
			byte input_i = input[inOff + i];
			for (int j = 0; j < 8; ++j) {
				int input_i_j = ((sbyte)input_i >> j) & 1;
				cc = unchecked((byte)(cc | ((input_i_j ^ GetByteKeyStream()) << j)));
				UpdateInternalState(input_i_j);
			}
			output[outOff + i] = cc;
		}
	}

	protected override void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
		int len = dataOperator.Len;
		for (int i = 0; i < len; ++i) {
			byte cc = 0;
			byte input_i = input[inOff + i];
			for (int j = 0; j < 8; ++j) {
				cc = unchecked((byte)(cc | (((((sbyte)input_i >> j) & 1) ^ GetByteKeyStream()) << j)));
				UpdateInternalState(((sbyte)cc >> j) & 1);
			}
			output[outOff + i] = cc;
		}
	}
}
