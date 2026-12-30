namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using Dstu7564Digest = Org.BouncyCastle.Crypto.Digests.Dstu7564Digest;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/*
 * Implementation of DSTU7564 MAC mode
 */
public partial class Dstu7564Mac : IMac {
	private const int BITS_IN_BYTE = 8;

	private Dstu7564Digest engine;

	private int macSize;

	private byte[] paddedKey;

	private byte[] invertedKey;

	private long inputLength;

	public Dstu7564Mac(int macBitSize) {
		/* Mac size can be only 256 / 384 / 512. Same as hash size for DSTU7654Digest */
		this.engine = new Dstu7564Digest(macBitSize);
		this.macSize = macBitSize / BITS_IN_BYTE;
		this.paddedKey = null;
		this.invertedKey = null;
	}

	public virtual void Init(ICipherParameters @params) {
		paddedKey = null;
		Reset();
		if (@params is KeyParameter) {
			byte[] key = ((KeyParameter)@params).GetKey();
			invertedKey = new byte[key.Length];
			paddedKey = PadKey(key);
			for (int byteIndex = 0; byteIndex < invertedKey.Length; byteIndex++) {
				invertedKey[byteIndex] = (byte)((sbyte)key[byteIndex] ^ unchecked((sbyte)(unchecked((byte)(0xFF)))));
			}
		}
		else {
			throw new System.ArgumentException("Bad parameter passed");
		}
		engine.BlockUpdate(paddedKey, 0, paddedKey.Length);
	}

	public virtual string AlgorithmName {
		get {
			return "DSTU7564Mac";
		}
	}

	public virtual int GetMacSize() {
		return macSize;
	}

	public virtual void Update(byte @in) {
		engine.Update(@in);
		inputLength++;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (@in.Length - inOff < len) {
			throw new DataLengthException("Input buffer too short");
		}
		if (paddedKey == null) {
			throw new System.InvalidOperationException(AlgorithmName + " not initialised");
		}
		engine.BlockUpdate(@in, inOff, len);
		inputLength += len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (paddedKey == null) {
			throw new System.InvalidOperationException(AlgorithmName + " not initialised");
		}
		if (@out.Length - outOff < macSize) {
			throw new OutputLengthException("Output buffer too short");
		}
		Pad();
		engine.BlockUpdate(invertedKey, 0, invertedKey.Length);
		inputLength = 0;
		int res = engine.DoFinal(@out, outOff);
		Reset();
		return res;
	}

	public virtual void Reset() {
		inputLength = 0;
		engine.Reset();
		if (paddedKey != null) {
			engine.BlockUpdate(paddedKey, 0, paddedKey.Length);
		}
	}

	private void Pad() {
		int extra = engine.GetByteLength() - (int)(inputLength % engine.GetByteLength());
		if (extra < 13) {
			extra += engine.GetByteLength();
		}
		byte[] padded = new byte[extra];
		padded[0] = unchecked((byte)(0x80));
		// Defined in standard;
		// Defined in standard;
		Pack.LongToLittleEndian(inputLength * BITS_IN_BYTE, padded, padded.Length - 12);
		engine.BlockUpdate(padded, 0, padded.Length);
	}

	private byte[] PadKey(byte[] @in) {
		int paddedLen = ((@in.Length + engine.GetByteLength() - 1) / engine.GetByteLength()) * engine.GetByteLength();
		int extra = paddedLen - @in.Length;
		if (extra < 13) {
			paddedLen += engine.GetByteLength();
		}
		byte[] padded = new byte[paddedLen];
		JavaSystem.Arraycopy(@in, 0, padded, 0, @in.Length);
		padded[@in.Length] = unchecked((byte)(0x80));
		// Defined in standard;
		Pack.IntToLittleEndian(@in.Length * BITS_IN_BYTE, padded, padded.Length - 12);
		// Defined in standard;
		return padded;
	}
}
