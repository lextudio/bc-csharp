namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// Zuc128Engine implementation.
/// Based on https://www.gsma.com/aboutus/wp-content/uploads/2014/12/eea3eia3zucv16.pdf
/// </summary>
public partial class Zuc128CoreEngine : IStreamCipher, IMemoable {
	/* the s-boxes */
	private static readonly byte[] S0 = new byte[] { unchecked((byte)(0x3e)), unchecked((byte)(0x72)), unchecked((byte)(0x5b)), unchecked((byte)(0x47)), unchecked((byte)(0xca)), unchecked((byte)(0xe0)), unchecked((byte)(0x00)), unchecked((byte)(0x33)), unchecked((byte)(0x04)), unchecked((byte)(0xd1)), unchecked((byte)(0x54)), unchecked((byte)(0x98)), unchecked((byte)(0x09)), unchecked((byte)(0xb9)), unchecked((byte)(0x6d)), unchecked((byte)(0xcb)), unchecked((byte)(0x7b)), unchecked((byte)(0x1b)), unchecked((byte)(0xf9)), unchecked((byte)(0x32)), unchecked((byte)(0xaf)), unchecked((byte)(0x9d)), unchecked((byte)(0x6a)), unchecked((byte)(0xa5)), unchecked((byte)(0xb8)), unchecked((byte)(0x2d)), unchecked((byte)(0xfc)), unchecked((byte)(0x1d)), unchecked((byte)(0x08)), unchecked((byte)(0x53)), unchecked((byte)(0x03)), unchecked((byte)(0x90)), unchecked((byte)(0x4d)), unchecked((byte)(0x4e)), unchecked((byte)(0x84)), unchecked((byte)(0x99)), unchecked((byte)(0xe4)), unchecked((byte)(0xce)), unchecked((byte)(0xd9)), unchecked((byte)(0x91)), unchecked((byte)(0xdd)), unchecked((byte)(0xb6)), unchecked((byte)(0x85)), unchecked((byte)(0x48)), unchecked((byte)(0x8b)), unchecked((byte)(0x29)), unchecked((byte)(0x6e)), unchecked((byte)(0xac)), unchecked((byte)(0xcd)), unchecked((byte)(0xc1)), unchecked((byte)(0xf8)), unchecked((byte)(0x1e)), unchecked((byte)(0x73)), unchecked((byte)(0x43)), unchecked((byte)(0x69)), unchecked((byte)(0xc6)), unchecked((byte)(0xb5)), unchecked((byte)(0xbd)), unchecked((byte)(0xfd)), unchecked((byte)(0x39)), unchecked((byte)(0x63)), unchecked((byte)(0x20)), unchecked((byte)(0xd4)), unchecked((byte)(0x38)), unchecked((byte)(0x76)), unchecked((byte)(0x7d)), unchecked((byte)(0xb2)), unchecked((byte)(0xa7)), unchecked((byte)(0xcf)), unchecked((byte)(0xed)), unchecked((byte)(0x57)), unchecked((byte)(0xc5)), unchecked((byte)(0xf3)), unchecked((byte)(0x2c)), unchecked((byte)(0xbb)), unchecked((byte)(0x14)), unchecked((byte)(0x21)), unchecked((byte)(0x06)), unchecked((byte)(0x55)), unchecked((byte)(0x9b)), unchecked((byte)(0xe3)), unchecked((byte)(0xef)), unchecked((byte)(0x5e)), unchecked((byte)(0x31)), unchecked((byte)(0x4f)), unchecked((byte)(0x7f)), unchecked((byte)(0x5a)), unchecked((byte)(0xa4)), unchecked((byte)(0x0d)), unchecked((byte)(0x82)), unchecked((byte)(0x51)), unchecked((byte)(0x49)), unchecked((byte)(0x5f)), unchecked((byte)(0xba)), unchecked((byte)(0x58)), unchecked((byte)(0x1c)), unchecked((byte)(0x4a)), unchecked((byte)(0x16)), unchecked((byte)(0xd5)), unchecked((byte)(0x17)), unchecked((byte)(0xa8)), unchecked((byte)(0x92)), unchecked((byte)(0x24)), unchecked((byte)(0x1f)), unchecked((byte)(0x8c)), unchecked((byte)(0xff)), unchecked((byte)(0xd8)), unchecked((byte)(0xae)), unchecked((byte)(0x2e)), unchecked((byte)(0x01)), unchecked((byte)(0xd3)), unchecked((byte)(0xad)), unchecked((byte)(0x3b)), unchecked((byte)(0x4b)), unchecked((byte)(0xda)), unchecked((byte)(0x46)), unchecked((byte)(0xeb)), unchecked((byte)(0xc9)), unchecked((byte)(0xde)), unchecked((byte)(0x9a)), unchecked((byte)(0x8f)), unchecked((byte)(0x87)), unchecked((byte)(0xd7)), unchecked((byte)(0x3a)), unchecked((byte)(0x80)), unchecked((byte)(0x6f)), unchecked((byte)(0x2f)), unchecked((byte)(0xc8)), unchecked((byte)(0xb1)), unchecked((byte)(0xb4)), unchecked((byte)(0x37)), unchecked((byte)(0xf7)), unchecked((byte)(0x0a)), unchecked((byte)(0x22)), unchecked((byte)(0x13)), unchecked((byte)(0x28)), unchecked((byte)(0x7c)), unchecked((byte)(0xcc)), unchecked((byte)(0x3c)), unchecked((byte)(0x89)), unchecked((byte)(0xc7)), unchecked((byte)(0xc3)), unchecked((byte)(0x96)), unchecked((byte)(0x56)), unchecked((byte)(0x07)), unchecked((byte)(0xbf)), unchecked((byte)(0x7e)), unchecked((byte)(0xf0)), unchecked((byte)(0x0b)), unchecked((byte)(0x2b)), unchecked((byte)(0x97)), unchecked((byte)(0x52)), unchecked((byte)(0x35)), unchecked((byte)(0x41)), unchecked((byte)(0x79)), unchecked((byte)(0x61)), unchecked((byte)(0xa6)), unchecked((byte)(0x4c)), unchecked((byte)(0x10)), unchecked((byte)(0xfe)), unchecked((byte)(0xbc)), unchecked((byte)(0x26)), unchecked((byte)(0x95)), unchecked((byte)(0x88)), unchecked((byte)(0x8a)), unchecked((byte)(0xb0)), unchecked((byte)(0xa3)), unchecked((byte)(0xfb)), unchecked((byte)(0xc0)), unchecked((byte)(0x18)), unchecked((byte)(0x94)), unchecked((byte)(0xf2)), unchecked((byte)(0xe1)), unchecked((byte)(0xe5)), unchecked((byte)(0xe9)), unchecked((byte)(0x5d)), unchecked((byte)(0xd0)), unchecked((byte)(0xdc)), unchecked((byte)(0x11)), unchecked((byte)(0x66)), unchecked((byte)(0x64)), unchecked((byte)(0x5c)), unchecked((byte)(0xec)), unchecked((byte)(0x59)), unchecked((byte)(0x42)), unchecked((byte)(0x75)), unchecked((byte)(0x12)), unchecked((byte)(0xf5)), unchecked((byte)(0x74)), unchecked((byte)(0x9c)), unchecked((byte)(0xaa)), unchecked((byte)(0x23)), unchecked((byte)(0x0e)), unchecked((byte)(0x86)), unchecked((byte)(0xab)), unchecked((byte)(0xbe)), unchecked((byte)(0x2a)), unchecked((byte)(0x02)), unchecked((byte)(0xe7)), unchecked((byte)(0x67)), unchecked((byte)(0xe6)), unchecked((byte)(0x44)), unchecked((byte)(0xa2)), unchecked((byte)(0x6c)), unchecked((byte)(0xc2)), unchecked((byte)(0x93)), unchecked((byte)(0x9f)), unchecked((byte)(0xf1)), unchecked((byte)(0xf6)), unchecked((byte)(0xfa)), unchecked((byte)(0x36)), unchecked((byte)(0xd2)), unchecked((byte)(0x50)), unchecked((byte)(0x68)), unchecked((byte)(0x9e)), unchecked((byte)(0x62)), unchecked((byte)(0x71)), unchecked((byte)(0x15)), unchecked((byte)(0x3d)), unchecked((byte)(0xd6)), unchecked((byte)(0x40)), unchecked((byte)(0xc4)), unchecked((byte)(0xe2)), unchecked((byte)(0x0f)), unchecked((byte)(0x8e)), unchecked((byte)(0x83)), unchecked((byte)(0x77)), unchecked((byte)(0x6b)), unchecked((byte)(0x25)), unchecked((byte)(0x05)), unchecked((byte)(0x3f)), unchecked((byte)(0x0c)), unchecked((byte)(0x30)), unchecked((byte)(0xea)), unchecked((byte)(0x70)), unchecked((byte)(0xb7)), unchecked((byte)(0xa1)), unchecked((byte)(0xe8)), unchecked((byte)(0xa9)), unchecked((byte)(0x65)), unchecked((byte)(0x8d)), unchecked((byte)(0x27)), unchecked((byte)(0x1a)), unchecked((byte)(0xdb)), unchecked((byte)(0x81)), unchecked((byte)(0xb3)), unchecked((byte)(0xa0)), unchecked((byte)(0xf4)), unchecked((byte)(0x45)), unchecked((byte)(0x7a)), unchecked((byte)(0x19)), unchecked((byte)(0xdf)), unchecked((byte)(0xee)), unchecked((byte)(0x78)), unchecked((byte)(0x34)), unchecked((byte)(0x60)) };

	private static readonly byte[] S1 = new byte[] { unchecked((byte)(0x55)), unchecked((byte)(0xc2)), unchecked((byte)(0x63)), unchecked((byte)(0x71)), unchecked((byte)(0x3b)), unchecked((byte)(0xc8)), unchecked((byte)(0x47)), unchecked((byte)(0x86)), unchecked((byte)(0x9f)), unchecked((byte)(0x3c)), unchecked((byte)(0xda)), unchecked((byte)(0x5b)), unchecked((byte)(0x29)), unchecked((byte)(0xaa)), unchecked((byte)(0xfd)), unchecked((byte)(0x77)), unchecked((byte)(0x8c)), unchecked((byte)(0xc5)), unchecked((byte)(0x94)), unchecked((byte)(0x0c)), unchecked((byte)(0xa6)), unchecked((byte)(0x1a)), unchecked((byte)(0x13)), unchecked((byte)(0x00)), unchecked((byte)(0xe3)), unchecked((byte)(0xa8)), unchecked((byte)(0x16)), unchecked((byte)(0x72)), unchecked((byte)(0x40)), unchecked((byte)(0xf9)), unchecked((byte)(0xf8)), unchecked((byte)(0x42)), unchecked((byte)(0x44)), unchecked((byte)(0x26)), unchecked((byte)(0x68)), unchecked((byte)(0x96)), unchecked((byte)(0x81)), unchecked((byte)(0xd9)), unchecked((byte)(0x45)), unchecked((byte)(0x3e)), unchecked((byte)(0x10)), unchecked((byte)(0x76)), unchecked((byte)(0xc6)), unchecked((byte)(0xa7)), unchecked((byte)(0x8b)), unchecked((byte)(0x39)), unchecked((byte)(0x43)), unchecked((byte)(0xe1)), unchecked((byte)(0x3a)), unchecked((byte)(0xb5)), unchecked((byte)(0x56)), unchecked((byte)(0x2a)), unchecked((byte)(0xc0)), unchecked((byte)(0x6d)), unchecked((byte)(0xb3)), unchecked((byte)(0x05)), unchecked((byte)(0x22)), unchecked((byte)(0x66)), unchecked((byte)(0xbf)), unchecked((byte)(0xdc)), unchecked((byte)(0x0b)), unchecked((byte)(0xfa)), unchecked((byte)(0x62)), unchecked((byte)(0x48)), unchecked((byte)(0xdd)), unchecked((byte)(0x20)), unchecked((byte)(0x11)), unchecked((byte)(0x06)), unchecked((byte)(0x36)), unchecked((byte)(0xc9)), unchecked((byte)(0xc1)), unchecked((byte)(0xcf)), unchecked((byte)(0xf6)), unchecked((byte)(0x27)), unchecked((byte)(0x52)), unchecked((byte)(0xbb)), unchecked((byte)(0x69)), unchecked((byte)(0xf5)), unchecked((byte)(0xd4)), unchecked((byte)(0x87)), unchecked((byte)(0x7f)), unchecked((byte)(0x84)), unchecked((byte)(0x4c)), unchecked((byte)(0xd2)), unchecked((byte)(0x9c)), unchecked((byte)(0x57)), unchecked((byte)(0xa4)), unchecked((byte)(0xbc)), unchecked((byte)(0x4f)), unchecked((byte)(0x9a)), unchecked((byte)(0xdf)), unchecked((byte)(0xfe)), unchecked((byte)(0xd6)), unchecked((byte)(0x8d)), unchecked((byte)(0x7a)), unchecked((byte)(0xeb)), unchecked((byte)(0x2b)), unchecked((byte)(0x53)), unchecked((byte)(0xd8)), unchecked((byte)(0x5c)), unchecked((byte)(0xa1)), unchecked((byte)(0x14)), unchecked((byte)(0x17)), unchecked((byte)(0xfb)), unchecked((byte)(0x23)), unchecked((byte)(0xd5)), unchecked((byte)(0x7d)), unchecked((byte)(0x30)), unchecked((byte)(0x67)), unchecked((byte)(0x73)), unchecked((byte)(0x08)), unchecked((byte)(0x09)), unchecked((byte)(0xee)), unchecked((byte)(0xb7)), unchecked((byte)(0x70)), unchecked((byte)(0x3f)), unchecked((byte)(0x61)), unchecked((byte)(0xb2)), unchecked((byte)(0x19)), unchecked((byte)(0x8e)), unchecked((byte)(0x4e)), unchecked((byte)(0xe5)), unchecked((byte)(0x4b)), unchecked((byte)(0x93)), unchecked((byte)(0x8f)), unchecked((byte)(0x5d)), unchecked((byte)(0xdb)), unchecked((byte)(0xa9)), unchecked((byte)(0xad)), unchecked((byte)(0xf1)), unchecked((byte)(0xae)), unchecked((byte)(0x2e)), unchecked((byte)(0xcb)), unchecked((byte)(0x0d)), unchecked((byte)(0xfc)), unchecked((byte)(0xf4)), unchecked((byte)(0x2d)), unchecked((byte)(0x46)), unchecked((byte)(0x6e)), unchecked((byte)(0x1d)), unchecked((byte)(0x97)), unchecked((byte)(0xe8)), unchecked((byte)(0xd1)), unchecked((byte)(0xe9)), unchecked((byte)(0x4d)), unchecked((byte)(0x37)), unchecked((byte)(0xa5)), unchecked((byte)(0x75)), unchecked((byte)(0x5e)), unchecked((byte)(0x83)), unchecked((byte)(0x9e)), unchecked((byte)(0xab)), unchecked((byte)(0x82)), unchecked((byte)(0x9d)), unchecked((byte)(0xb9)), unchecked((byte)(0x1c)), unchecked((byte)(0xe0)), unchecked((byte)(0xcd)), unchecked((byte)(0x49)), unchecked((byte)(0x89)), unchecked((byte)(0x01)), unchecked((byte)(0xb6)), unchecked((byte)(0xbd)), unchecked((byte)(0x58)), unchecked((byte)(0x24)), unchecked((byte)(0xa2)), unchecked((byte)(0x5f)), unchecked((byte)(0x38)), unchecked((byte)(0x78)), unchecked((byte)(0x99)), unchecked((byte)(0x15)), unchecked((byte)(0x90)), unchecked((byte)(0x50)), unchecked((byte)(0xb8)), unchecked((byte)(0x95)), unchecked((byte)(0xe4)), unchecked((byte)(0xd0)), unchecked((byte)(0x91)), unchecked((byte)(0xc7)), unchecked((byte)(0xce)), unchecked((byte)(0xed)), unchecked((byte)(0x0f)), unchecked((byte)(0xb4)), unchecked((byte)(0x6f)), unchecked((byte)(0xa0)), unchecked((byte)(0xcc)), unchecked((byte)(0xf0)), unchecked((byte)(0x02)), unchecked((byte)(0x4a)), unchecked((byte)(0x79)), unchecked((byte)(0xc3)), unchecked((byte)(0xde)), unchecked((byte)(0xa3)), unchecked((byte)(0xef)), unchecked((byte)(0xea)), unchecked((byte)(0x51)), unchecked((byte)(0xe6)), unchecked((byte)(0x6b)), unchecked((byte)(0x18)), unchecked((byte)(0xec)), unchecked((byte)(0x1b)), unchecked((byte)(0x2c)), unchecked((byte)(0x80)), unchecked((byte)(0xf7)), unchecked((byte)(0x74)), unchecked((byte)(0xe7)), unchecked((byte)(0xff)), unchecked((byte)(0x21)), unchecked((byte)(0x5a)), unchecked((byte)(0x6a)), unchecked((byte)(0x54)), unchecked((byte)(0x1e)), unchecked((byte)(0x41)), unchecked((byte)(0x31)), unchecked((byte)(0x92)), unchecked((byte)(0x35)), unchecked((byte)(0xc4)), unchecked((byte)(0x33)), unchecked((byte)(0x07)), unchecked((byte)(0x0a)), unchecked((byte)(0xba)), unchecked((byte)(0x7e)), unchecked((byte)(0x0e)), unchecked((byte)(0x34)), unchecked((byte)(0x88)), unchecked((byte)(0xb1)), unchecked((byte)(0x98)), unchecked((byte)(0x7c)), unchecked((byte)(0xf3)), unchecked((byte)(0x3d)), unchecked((byte)(0x60)), unchecked((byte)(0x6c)), unchecked((byte)(0x7b)), unchecked((byte)(0xca)), unchecked((byte)(0xd3)), unchecked((byte)(0x1f)), unchecked((byte)(0x32)), unchecked((byte)(0x65)), unchecked((byte)(0x04)), unchecked((byte)(0x28)), unchecked((byte)(0x64)), unchecked((byte)(0xbe)), unchecked((byte)(0x85)), unchecked((byte)(0x9b)), unchecked((byte)(0x2f)), unchecked((byte)(0x59)), unchecked((byte)(0x8a)), unchecked((byte)(0xd7)), unchecked((byte)(0xb0)), unchecked((byte)(0x25)), unchecked((byte)(0xac)), unchecked((byte)(0xaf)), unchecked((byte)(0x12)), unchecked((byte)(0x03)), unchecked((byte)(0xe2)), unchecked((byte)(0xf2)) };

	/* the constants D */
	private static readonly short[] EK_d = new short[] { 0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF, 0x4D78, 0x2F13, 0x6BC4, 0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC };

	/// <summary>State.</summary>
	private readonly int[] LFSR = new int[16];

	private readonly int[] F = new int[2];

	private readonly int[] BRC = new int[4];

	/// <summary>index of next byte in keyStream.</summary>
	private int theIndex;

	/// <summary>Advanced stream.</summary>
	private readonly byte[] keyStream = new byte[4];

	// Integer.BYTES
	/// <summary>The iterations.</summary>
	private int theIterations;

	/// <summary>Reset state.</summary>
	private Zuc128CoreEngine theResetState;

	/// <summary>Constructor.</summary>
	protected Zuc128CoreEngine() {
	}

	/// <summary>Constructor.</summary>
	/// <param name="pSource">the source engine</param>
	protected Zuc128CoreEngine(Zuc128CoreEngine pSource) {
		Reset(pSource);
	}

	/// <summary>initialise a Snow3G cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the params argument is inappropriate.</remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		/*
		 * encryption and decryption is completely symmetrical.
		 */
		/* Determine parameters */
		ICipherParameters myParams = @params;
		byte[] newKey = null;
		byte[] newIV = null;
		if ((myParams is ParametersWithIV)) {
			ParametersWithIV ivParams = (ParametersWithIV)myParams;
			newIV = ivParams.IV;
			myParams = ivParams.Parameters;
		}
		if (myParams is KeyParameter) {
			KeyParameter keyParam = (KeyParameter)myParams;
			newKey = keyParam.Key;
		}
		/* Initialise engine and mark as initialised */
		theIndex = 0;
		theIterations = 0;
		SetKeyAndIV(newKey, newIV);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, newKey.Length * 8, @params, forEncryption ? CryptoServicePurpose.Encryption : CryptoServicePurpose.Decryption));
		/* Save reset state */
		theResetState = (Zuc128CoreEngine)Copy();
	}

	/// <summary>Obtain Max iterations.</summary>
	/// <value>the maximum iterations</value>
	protected virtual int MaxIterations {
		get {
			return 2047;
		}
	}

	/// <summary>Obtain Algorithm Name.</summary>
	/// <returns>the name</returns>
	public virtual string AlgorithmName {
		get {
			return "Zuc-128";
		}
	}

	/// <summary>Process bytes.</summary>
	/// <param name="in">the input buffer</param>
	/// <param name="inOff">the starting offset in the input buffer</param>
	/// <param name="len">the length of data in the input buffer</param>
	/// <param name="out">the output buffer</param>
	/// <param name="outOff">the starting offset in the output buffer</param>
	/// <returns>the number of bytes returned in the output buffer</returns>
	public virtual void ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		/* Check for errors */
		if (theResetState == null) {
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
		/* Loop through the input bytes */
		for (int i = 0; i < len; i++) {
			@out[i + outOff] = ReturnByte(@in[i + inOff]);
		}
	}

	/// <summary>Reset the engine.</summary>
	public virtual void Reset() {
		if (theResetState != null) {
			Reset(theResetState);
		}
	}

	/// <summary>Process single byte.</summary>
	/// <param name="in">the input byte</param>
	/// <returns>the output byte</returns>
	public virtual byte ReturnByte(byte @in) {
		/* Make the keyStream if required */
		if (theIndex == 0) {
			MakeKeyStream();
		}
		/* Map the next byte and adjust index */
		byte @out = (byte)((sbyte)keyStream[theIndex] ^ (sbyte)@in);
		theIndex = (theIndex + 1) % 4;
		// Integer.BYTES
		/* Return the mapped character */
		return @out;
	}

	/// <summary>Encode a 32-bit value into a buffer (little-endian).</summary>
	/// <param name="val">the value to encode</param>
	/// <param name="buf">the output buffer</param>
	/// <param name="off">the output offset</param>
	public static void Encode32be(int val, byte[] buf, int off) {
		buf[off] = (byte)(val >> 24);
		buf[off + 1] = (byte)(val >> 16);
		buf[off + 2] = (byte)(val >> 8);
		buf[off + 3] = (byte)val;
	}

	/* ����������������������- */
	/// <summary>Modular add c = a + b mod (2^31 � 1).</summary>
	/// <param name="a">value A</param>
	/// <param name="b">value B</param>
	/// <returns>the result</returns>
	private int AddM(int a, int b) {
		int c = a + b;
		return (c & 0x7FFFFFFF) + (c >>> 31);
	}

	/// <summary>Multiply by power of two.</summary>
	/// <param name="x">input value</param>
	/// <param name="k">the power of two</param>
	/// <returns>the result</returns>
	private static int MulByPow2(int x, int k) {
		return ((((x) << k) | ((x) >>> (31 - k))) & 0x7FFFFFFF);
	}

	/// <summary>LFSR with initialisation mode.</summary>
	private void LFSRWithInitialisationMode(int u) {
		int f = LFSR[0];
		int v = MulByPow2(LFSR[0], 8);
		f = AddM(f, v);
		v = MulByPow2(LFSR[4], 20);
		f = AddM(f, v);
		v = MulByPow2(LFSR[10], 21);
		f = AddM(f, v);
		v = MulByPow2(LFSR[13], 17);
		f = AddM(f, v);
		v = MulByPow2(LFSR[15], 15);
		f = AddM(f, v);
		f = AddM(f, u);
		/* update the state */
		LFSR[0] = LFSR[1];
		LFSR[1] = LFSR[2];
		LFSR[2] = LFSR[3];
		LFSR[3] = LFSR[4];
		LFSR[4] = LFSR[5];
		LFSR[5] = LFSR[6];
		LFSR[6] = LFSR[7];
		LFSR[7] = LFSR[8];
		LFSR[8] = LFSR[9];
		LFSR[9] = LFSR[10];
		LFSR[10] = LFSR[11];
		LFSR[11] = LFSR[12];
		LFSR[12] = LFSR[13];
		LFSR[13] = LFSR[14];
		LFSR[14] = LFSR[15];
		LFSR[15] = f;
	}

	/// <summary>LFSR with work mode.</summary>
	private void LFSRWithWorkMode() {
		int f;
		int v;
		f = LFSR[0];
		v = MulByPow2(LFSR[0], 8);
		f = AddM(f, v);
		v = MulByPow2(LFSR[4], 20);
		f = AddM(f, v);
		v = MulByPow2(LFSR[10], 21);
		f = AddM(f, v);
		v = MulByPow2(LFSR[13], 17);
		f = AddM(f, v);
		v = MulByPow2(LFSR[15], 15);
		f = AddM(f, v);
		/* update the state */
		LFSR[0] = LFSR[1];
		LFSR[1] = LFSR[2];
		LFSR[2] = LFSR[3];
		LFSR[3] = LFSR[4];
		LFSR[4] = LFSR[5];
		LFSR[5] = LFSR[6];
		LFSR[6] = LFSR[7];
		LFSR[7] = LFSR[8];
		LFSR[8] = LFSR[9];
		LFSR[9] = LFSR[10];
		LFSR[10] = LFSR[11];
		LFSR[11] = LFSR[12];
		LFSR[12] = LFSR[13];
		LFSR[13] = LFSR[14];
		LFSR[14] = LFSR[15];
		LFSR[15] = f;
	}

	/// <summary>BitReorganization.</summary>
	private void BitReorganization() {
		BRC[0] = ((LFSR[15] & 0x7FFF8000) << 1) | (LFSR[14] & 0xFFFF);
		BRC[1] = ((LFSR[11] & 0xFFFF) << 16) | (LFSR[9] >>> 15);
		BRC[2] = ((LFSR[7] & 0xFFFF) << 16) | (LFSR[5] >>> 15);
		BRC[3] = ((LFSR[2] & 0xFFFF) << 16) | (LFSR[0] >>> 15);
	}

	/// <summary>Rotate integer.</summary>
	/// <param name="a">the integer</param>
	/// <param name="k">the shift</param>
	/// <returns>the result</returns>
	internal static int ROT(int a, int k) {
		return (((a) << k) | ((a) >>> (32 - k)));
	}

	/// <summary>L1.</summary>
	/// <param name="X">the input integer.</param>
	/// <returns>the result</returns>
	private static int L1(int X) {
		return (X ^ ROT(X, 2) ^ ROT(X, 10) ^ ROT(X, 18) ^ ROT(X, 24));
	}

	/// <summary>L2.</summary>
	/// <param name="X">the input integer.</param>
	/// <returns>the result</returns>
	private static int L2(int X) {
		return (X ^ ROT(X, 8) ^ ROT(X, 14) ^ ROT(X, 22) ^ ROT(X, 30));
	}

	/// <summary>Build a 32-bit integer from constituent parts.</summary>
	/// <param name="a">part A</param>
	/// <param name="b">part B</param>
	/// <param name="c">part C</param>
	/// <param name="d">part D</param>
	/// <returns>the built integer</returns>
	private static int MAKEU32(byte a, byte b, byte c, byte d) {
		return (((a & 0xFF) << 24) | ((b & 0xFF) << 16) | ((c & 0xFF) << 8) | ((d & 0xFF)));
	}

	/// <summary>F.</summary>
	internal virtual int DoF() {
		int W;
		int W1;
		int W2;
		int u;
		int v;
		W = (BRC[0] ^ F[0]) + F[1];
		W1 = F[0] + BRC[1];
		W2 = F[1] ^ BRC[2];
		u = L1((W1 << 16) | (W2 >>> 16));
		v = L2((W2 << 16) | (W1 >>> 16));
		F[0] = MAKEU32(S0[u >>> 24], S1[(u >>> 16) & 0xFF], S0[(u >>> 8) & 0xFF], S1[u & 0xFF]);
		F[1] = MAKEU32(S0[v >>> 24], S1[(v >>> 16) & 0xFF], S0[(v >>> 8) & 0xFF], S1[v & 0xFF]);
		return W;
	}

	/// <summary>Build a 31-bit integer from constituent parts.</summary>
	/// <param name="a">part A</param>
	/// <param name="b">part B</param>
	/// <param name="c">part C</param>
	/// <returns>the built integer</returns>
	private static int MAKEU31(byte a, short b, byte c) {
		return (((a & 0xFF) << 23) | ((b & 0xFFFF) << 8) | (c & 0xFF));
	}

	/// <summary>Process key and IV into LFSR.</summary>
	/// <param name="pLFSR">the LFSR</param>
	/// <param name="k">the key</param>
	/// <param name="iv">the iv</param>
	protected virtual void SetKeyAndIV(int[] pLFSR, byte[] k, byte[] iv) {
		/* Check lengths */
		if (k == null || k.Length != 16) {
			throw new System.ArgumentException("A key of 16 bytes is needed");
		}
		if (iv == null || iv.Length != 16) {
			throw new System.ArgumentException("An IV of 16 bytes is needed");
		}
		/* expand key */
		LFSR[0] = MAKEU31(k[0], EK_d[0], iv[0]);
		LFSR[1] = MAKEU31(k[1], EK_d[1], iv[1]);
		LFSR[2] = MAKEU31(k[2], EK_d[2], iv[2]);
		LFSR[3] = MAKEU31(k[3], EK_d[3], iv[3]);
		LFSR[4] = MAKEU31(k[4], EK_d[4], iv[4]);
		LFSR[5] = MAKEU31(k[5], EK_d[5], iv[5]);
		LFSR[6] = MAKEU31(k[6], EK_d[6], iv[6]);
		LFSR[7] = MAKEU31(k[7], EK_d[7], iv[7]);
		LFSR[8] = MAKEU31(k[8], EK_d[8], iv[8]);
		LFSR[9] = MAKEU31(k[9], EK_d[9], iv[9]);
		LFSR[10] = MAKEU31(k[10], EK_d[10], iv[10]);
		LFSR[11] = MAKEU31(k[11], EK_d[11], iv[11]);
		LFSR[12] = MAKEU31(k[12], EK_d[12], iv[12]);
		LFSR[13] = MAKEU31(k[13], EK_d[13], iv[13]);
		LFSR[14] = MAKEU31(k[14], EK_d[14], iv[14]);
		LFSR[15] = MAKEU31(k[15], EK_d[15], iv[15]);
	}

	/// <summary>Process key and IV.</summary>
	/// <param name="k">the key</param>
	/// <param name="iv">the IV</param>
	private void SetKeyAndIV(byte[] k, byte[] iv) {
		/* Initialise LFSR */
		SetKeyAndIV(LFSR, k, iv);
		/* set F_R1 and F_R2 to zero */
		F[0] = 0;
		F[1] = 0;
		int nCount = 32;
		while (nCount > 0) {
			BitReorganization();
			int w = DoF();
			LFSRWithInitialisationMode(w >>> 1);
			nCount--;
		}
		BitReorganization();
		DoF();
		/* discard the output of F */
		LFSRWithWorkMode();
	}

	/// <summary>Create the next byte keyStream.</summary>
	private void MakeKeyStream() {
		Encode32be(MakeKeyStreamWord(), keyStream, 0);
	}

	/// <summary>Create the next keyStream word.</summary>
	/// <returns>the next word</returns>
	protected virtual int MakeKeyStreamWord() {
		if (theIterations++ >= MaxIterations) {
			throw new System.InvalidOperationException("Too much data processed by singleKey/IV");
		}
		BitReorganization();
		int result = DoF() ^ BRC[3];
		LFSRWithWorkMode();
		return result;
	}

	/// <summary>Create a copy of the engine.</summary>
	/// <returns>the copy</returns>
	public virtual IMemoable Copy() {
		return new Zuc128CoreEngine(this);
	}

	/// <summary>Reset from saved engine state.</summary>
	/// <param name="pState">the state to restore</param>
	public virtual void Reset(IMemoable pState) {
		Zuc128CoreEngine e = (Zuc128CoreEngine)pState;
		JavaSystem.Arraycopy(e.LFSR, 0, LFSR, 0, LFSR.Length);
		JavaSystem.Arraycopy(e.F, 0, F, 0, F.Length);
		JavaSystem.Arraycopy(e.BRC, 0, BRC, 0, BRC.Length);
		JavaSystem.Arraycopy(e.keyStream, 0, keyStream, 0, keyStream.Length);
		theIndex = e.theIndex;
		theIterations = e.theIterations;
		theResetState = e;
	}
}
