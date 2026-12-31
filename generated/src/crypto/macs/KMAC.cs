namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CShakeDigest = Org.BouncyCastle.Crypto.Digests.CShakeDigest;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IEncodableDigest = Org.BouncyCastle.Crypto.Digests.IEncodableDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using IXof = Org.BouncyCastle.Crypto.IXof;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using XofUtilities = Org.BouncyCastle.Crypto.Digests.XofUtilities;

/// <summary>KMAC - MAC with optional XOF mode.</summary>
/// <remarks>
/// From NIST Special Publication 800-185 - SHA-3 Derived Functions:cSHAKE, KMAC, TupleHash and ParallelHash
/// </remarks>
public partial class KMac : IMac, IXof, IMemoable, IEncodableDigest {
	private static readonly byte[] padding = new byte[100];

	private readonly CShakeDigest cshake;

	private int bitLength;

	private int outputLength;

	private byte[] key;

	private bool initialised;

	private bool firstOutput;

	/// <summary>Base constructor.</summary>
	/// <param name="bitLength">bit length of the underlying SHAKE function, 128 or 256.</param>
	/// <param name="S">the customization string - available for local use.</param>
	public KMac(int bitLength, byte[] S) {
		this.cshake = new CShakeDigest(bitLength, global::Org.BouncyCastle.Utilities.Strings.ToByteArray("KMAC"), S);
		this.bitLength = bitLength;
		this.outputLength = bitLength * 2 / 8;
	}

	public KMac(KMac original) {
		this.cshake = new CShakeDigest(original.cshake);
		this.bitLength = original.bitLength;
		this.outputLength = original.outputLength;
		this.key = original.key;
		this.initialised = original.initialised;
		this.firstOutput = original.firstOutput;
	}

	public KMac(byte[] state) {
		this.key = new byte[state[0] & 0xff];
		JavaSystem.Arraycopy(state, 1, key, 0, key.Length);
		this.cshake = new CShakeDigest(Arrays.CopyOfRange(state, 1 + key.Length, state.Length - 10));
		this.bitLength = Pack.BigEndianToInt(state, state.Length - 10);
		this.outputLength = Pack.BigEndianToInt(state, state.Length - 6);
		this.initialised = state[state.Length - 2] != 0;
		this.firstOutput = state[state.Length - 1] != 0;
	}

	private void CopyIn(KMac original) {
		this.cshake.Reset(original.cshake);
		this.bitLength = original.bitLength;
		this.outputLength = original.outputLength;
		this.key = original.key;
		this.initialised = original.initialised;
		this.firstOutput = original.firstOutput;
	}

	public virtual void Init(ICipherParameters @params) {
		KeyParameter kParam = (KeyParameter)@params;
		this.key = Arrays.Clone(kParam.Key);
		if (this.key.Length > 255) {
			throw new System.ArgumentException("key length must be between 0 and 2040 bits");
		}
		this.initialised = true;
		Reset();
	}

	public virtual string AlgorithmName {
		get {
			return "KMAC" + cshake.AlgorithmName.Substring(6);
		}
	}

	public virtual int ByteLength {
		get {
			return cshake.ByteLength;
		}
	}

	public virtual int GetMacSize() {
		return outputLength;
	}

	public virtual int GetDigestSize() {
		return outputLength;
	}

	public virtual void Update(byte @in) {
		if (!initialised) {
			throw new System.InvalidOperationException("KMAC not initialized");
		}
		cshake.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (!initialised) {
			throw new System.InvalidOperationException("KMAC not initialized");
		}
		cshake.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (firstOutput) {
			if (!initialised) {
				throw new System.InvalidOperationException("KMAC not initialized");
			}
			byte[] encOut = XofUtilities.RightEncode(GetMacSize() * 8L);
			cshake.BlockUpdate(encOut, 0, encOut.Length);
		}
		int rv = cshake.OutputFinal(@out, outOff, GetMacSize());
		Reset();
		return rv;
	}

	public virtual int OutputFinal(byte[] @out, int outOff, int outLen) {
		if (firstOutput) {
			if (!initialised) {
				throw new System.InvalidOperationException("KMAC not initialized");
			}
			byte[] encOut = XofUtilities.RightEncode(outLen * 8L);
			cshake.BlockUpdate(encOut, 0, encOut.Length);
		}
		int rv = cshake.OutputFinal(@out, outOff, outLen);
		Reset();
		return rv;
	}

	public virtual int Output(byte[] @out, int outOff, int outLen) {
		if (firstOutput) {
			if (!initialised) {
				throw new System.InvalidOperationException("KMAC not initialized");
			}
			byte[] encOut = XofUtilities.RightEncode(0);
			cshake.BlockUpdate(encOut, 0, encOut.Length);
			firstOutput = false;
		}
		return cshake.Output(@out, outOff, outLen);
	}

	public virtual void Reset() {
		cshake.Reset();
		if (key != null) {
			if (bitLength == 128) {
				BytePad(key, 168);
			}
			else {
				BytePad(key, 136);
			}
		}
		firstOutput = true;
	}

	private void BytePad(byte[] X, int w) {
		byte[] bytes = XofUtilities.LeftEncode(w);
		BlockUpdate(bytes, 0, bytes.Length);
		byte[] encX = Encode(X);
		BlockUpdate(encX, 0, encX.Length);
		int required = w - ((bytes.Length + encX.Length) % w);
		if (required > 0 && required != w) {
			while (required > padding.Length) {
				BlockUpdate(padding, 0, padding.Length);
				required -= padding.Length;
			}
			BlockUpdate(padding, 0, required);
		}
	}

	private static byte[] Encode(byte[] X) {
		return Arrays.Concatenate(XofUtilities.LeftEncode(X.Length * 8L), X);
	}

	public virtual byte[] EncodedState {
		get {
			if (!this.initialised) {
				throw new System.InvalidOperationException("KMAC not initialised");
			}
			byte[] cshakeState = this.cshake.EncodedState;
			byte[] extraState = new byte[4 + 4 + 2];
			Pack.IntToBigEndian(this.bitLength, extraState, 0);
			Pack.IntToBigEndian(this.outputLength, extraState, 4);
			extraState[8] = this.initialised ? unchecked((byte)(1)) : unchecked((byte)(0));
			extraState[9] = this.firstOutput ? unchecked((byte)(1)) : unchecked((byte)(0));
			byte[] enc = new byte[1 + key.Length + cshakeState.Length + extraState.Length];
			enc[0] = (byte)key.Length;
			// key capped at 255 bytes.
			JavaSystem.Arraycopy(key, 0, enc, 1, key.Length);
			JavaSystem.Arraycopy(cshakeState, 0, enc, 1 + key.Length, cshakeState.Length);
			JavaSystem.Arraycopy(extraState, 0, enc, 1 + key.Length + cshakeState.Length, extraState.Length);
			return enc;
		}
	}

	public virtual IMemoable Copy() {
		return new KMac(this);
	}

	public virtual void Reset(IMemoable other) {
		CopyIn((KMac)other);
	}
}
