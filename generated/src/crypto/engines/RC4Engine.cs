namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

public partial class RC4Engine : IStreamCipher {
	private const int STATE_LENGTH = 256;

	/*
	 * variables to hold the state of the RC4 engine
	 * during encryption and decryption
	 */
	private byte[] engineState = null;

	private int x = 0;

	private int y = 0;

	private byte[] workingKey = null;

	private bool forEncryption;

	public RC4Engine() {
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, 20));
	}

	/// <summary>initialise a RC4 cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is KeyParameter) {
			/*
			 * RC4 encryption and decryption is completely
			 * symmetrical, so the 'forEncryption' is
			 * irrelevant.
			 */
			this.workingKey = ((KeyParameter)@params).Key;
			this.forEncryption = forEncryption;
			SetKey(workingKey);
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, 20, @params, Utils.GetPurpose(forEncryption)));
			return;
		}
		throw new System.ArgumentException("invalid parameter passed to RC4 init - " + @params.GetType().GetName());
	}

	public virtual string AlgorithmName {
		get {
			return "RC4";
		}
	}

	public virtual byte ReturnByte(byte @in) {
		x = (x + 1) & 0xff;
		y = ((sbyte)engineState[x] + y) & 0xff;
		// swap
		byte tmp = engineState[x];
		engineState[x] = engineState[y];
		engineState[y] = tmp;
		// xor
		return (byte)((sbyte)@in ^ (sbyte)engineState[((sbyte)engineState[x] + (sbyte)engineState[y]) & 0xff]);
	}

	public virtual void ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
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
			x = (x + 1) & 0xff;
			y = ((sbyte)engineState[x] + y) & 0xff;
			// swap
			byte tmp = engineState[x];
			engineState[x] = engineState[y];
			engineState[y] = tmp;
			// xor
			@out[i + outOff] = (byte)((sbyte)@in[i + inOff] ^ (sbyte)engineState[((sbyte)engineState[x] + (sbyte)engineState[y]) & 0xff]);
		}
	}

	public virtual void Reset() {
		SetKey(workingKey);
	}

	// Private implementation
	private void SetKey(byte[] keyBytes) {
		workingKey = keyBytes;
		// System.out.println("the key length is ; "+ workingKey.length);
		x = 0;
		y = 0;
		if (engineState == null) {
			engineState = new byte[STATE_LENGTH];
		}
		// reset the state of the engine
		for (int i = 0; i < STATE_LENGTH; i++) {
			engineState[i] = (byte)i;
		}
		int i1 = 0;
		int i2 = 0;
		for (int i = 0; i < STATE_LENGTH; i++) {
			i2 = ((keyBytes[i1] & 0xff) + (sbyte)engineState[i] + i2) & 0xff;
			// do the byte-swap inline
			byte tmp = engineState[i];
			engineState[i] = engineState[i2];
			engineState[i2] = tmp;
			i1 = (i1 + 1) % keyBytes.Length;
		}
	}
}
