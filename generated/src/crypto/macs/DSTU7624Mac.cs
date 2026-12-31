namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using Dstu7624Engine = Org.BouncyCastle.Crypto.Engines.Dstu7624Engine;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>Implementation of DSTU7624 MAC mode.</summary>
/// <remarks>
/// <para>
/// This is a CBC-MAC variant (a CBC chain whose final block is masked with kDelta = E(0) before the
/// last encryption) and, like raw CBC-MAC, it is defined only for input that is a whole number of
/// blocks: <see cref="Dstu7624Mac.DoFinal"/> rejects a trailing partial block with "input must be a multiple of
/// blocksize". The restriction is deliberate and is not relaxed by zero-padding the final
/// block. The MAC binds no message length, so zero-padding a partial block would make the tag of an
/// N-byte message collide with that of a longer message sharing the same final block once padded
/// (the documented ambiguity of ISO/IEC 9797-1 padding method 1). DSTU 7624:2014 specifies no
/// partial-block padding for this MAC and publishes no vector for one, so any padding scheme BC chose
/// (zero-pad, or the unambiguous 10* / ISO 9797-1 method 2 that CMAC uses) would be non-conformant
/// and non-interoperable. Callers needing to authenticate arbitrary-length input should pad to a
/// block boundary with an agreed scheme before calling update, or use a length-binding MAC such as
/// KGMac. See github #287.
/// </para>
/// <para>
/// An empty message is outside the domain of DSTU 7624:2014 sec. 9.1 (at least one block) and is
/// rejected by <see cref="Dstu7624Mac.DoFinal"/>; it would otherwise have the same tag as a single all-zero block.
/// </para>
/// </remarks>
public partial class Dstu7624Mac : IMac {
	private const int BITS_IN_BYTE = 8;

	private byte[] buf;

	private int bufOff;

	private int macSize;

	private int blockSize;

	private Dstu7624Engine engine;

	private byte[] c;

	private byte[] cTemp;

	private byte[] kDelta;

	private bool initCalled = false;

	public Dstu7624Mac(int blockBitLength, int q) {
		this.engine = new Dstu7624Engine(blockBitLength);
		if (q <= 0 || q > blockBitLength || (q & 7) != 0) {
			throw new System.ArgumentException("MAC size must be a multiple of 8 bits, at most the block size: " + q);
		}
		this.blockSize = blockBitLength / BITS_IN_BYTE;
		this.macSize = q / BITS_IN_BYTE;
		this.c = new byte[blockSize];
		this.kDelta = new byte[blockSize];
		this.cTemp = new byte[blockSize];
		this.buf = new byte[blockSize];
	}

	public virtual void Init(ICipherParameters @params) {
		if (@params is KeyParameter) {
			engine.Init(true, @params);
			initCalled = true;
			Reset();
		}
		else {
			throw new System.ArgumentException("Invalid parameter passed to DSTU7624Mac");
		}
	}

	public virtual string AlgorithmName {
		get {
			return "DSTU7624Mac";
		}
	}

	public virtual int GetMacSize() {
		return macSize;
	}

	public virtual void Update(byte @in) {
		if (bufOff == buf.Length) {
			ProcessBlock(buf, 0);
			bufOff = 0;
		}
		buf[bufOff++] = @in;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (len < 0) {
			throw new System.ArgumentException("can't have a negative input length!");
		}
		int blockSize = engine.GetBlockSize();
		int gapLen = blockSize - bufOff;
		if (len > gapLen) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
			ProcessBlock(buf, 0);
			bufOff = 0;
			len -= gapLen;
			inOff += gapLen;
			while (len > blockSize) {
				ProcessBlock(@in, inOff);
				len -= blockSize;
				inOff += blockSize;
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
	}

	private void ProcessBlock(byte[] @in, int inOff) {
		Xor(c, 0, @in, inOff, cTemp);
		engine.ProcessBlock(cTemp, 0, c, 0);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		// DSTU 7624:2014 sec. 9.1 defines the MAC for one or more blocks; an empty message would share the tag of 0^n.
		if (bufOff == 0) {
			throw new DataLengthException("DSTU7624Mac requires at least one block of input");
		}
		if (bufOff % buf.Length != 0) {
			// Deliberately strict: see the class javadoc for why partial blocks are not zero-padded
			// here (no DSTU 7624 padding spec, no vector, and this MAC binds no length). github #287.
			throw new DataLengthException("input must be a multiple of blocksize");
		}
		//Last block
		Xor(c, 0, buf, 0, cTemp);
		Xor(cTemp, 0, kDelta, 0, c);
		engine.ProcessBlock(c, 0, c, 0);
		if (macSize + outOff > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		JavaSystem.Arraycopy(c, 0, @out, outOff, macSize);
		Reset();
		return macSize;
	}

	public virtual void Reset() {
		Arrays.Fill(c, unchecked((byte)(0x00)));
		Arrays.Fill(cTemp, unchecked((byte)(0x00)));
		Arrays.Fill(kDelta, unchecked((byte)(0x00)));
		Arrays.Fill(buf, unchecked((byte)(0x00)));
		engine.Reset();
		if (initCalled) {
			engine.ProcessBlock(kDelta, 0, kDelta, 0);
		}
		bufOff = 0;
	}

	private void Xor(byte[] x, int xOff, byte[] y, int yOff, byte[] x_xor_y) {
		if (x.Length - xOff < blockSize || y.Length - yOff < blockSize || x_xor_y.Length < blockSize) {
			throw new System.ArgumentException("some of input buffers too short");
		}
		for (int byteIndex = 0; byteIndex < blockSize; byteIndex++) {
			x_xor_y[byteIndex] = (byte)((sbyte)x[byteIndex + xOff] ^ (sbyte)y[byteIndex + yOff]);
		}
	}
}
