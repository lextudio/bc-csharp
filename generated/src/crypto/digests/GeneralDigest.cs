namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// base implementation of MD4 family style digest as outlined in
/// "Handbook of Applied Cryptography", pages 344 - 347.
/// </summary>
public abstract partial class GeneralDigest : IExtendedDigest, IMemoable {
	private const int BYTE_LENGTH = 64;

	protected internal readonly CryptoServicePurpose purpose;

	private readonly byte[] xBuf = new byte[4];

	private int xBufOff;

	private long byteCount;

	/// <summary>Standard constructor</summary>
	protected GeneralDigest() : this(CryptoServicePurpose.Any) {
	}

	protected GeneralDigest(CryptoServicePurpose purpose) {
		this.purpose = purpose;
		xBufOff = 0;
	}

	/// <summary>
	/// Copy constructor.  We are using copy constructors in place
	/// of the Object.clone() interface as this interface is not
	/// supported by J2ME.
	/// </summary>
	protected GeneralDigest(GeneralDigest t) {
		this.purpose = t.purpose;
		CopyIn(t);
	}

	protected GeneralDigest(byte[] encodedState) {
		this.purpose = CryptoServicePurpose.ForCode((sbyte)encodedState[encodedState.Length - 1]);
		JavaSystem.Arraycopy(encodedState, 0, xBuf, 0, xBuf.Length);
		xBufOff = Pack.BigEndianToInt(encodedState, 4);
		byteCount = Pack.BigEndianToLong(encodedState, 8);
	}

	protected virtual void CopyIn(GeneralDigest t) {
		JavaSystem.Arraycopy(t.xBuf, 0, xBuf, 0, t.xBuf.Length);
		xBufOff = t.xBufOff;
		byteCount = t.byteCount;
	}

	public virtual void Update(byte @in) {
		xBuf[xBufOff++] = @in;
		if (xBufOff == xBuf.Length) {
			ProcessWord(xBuf, 0);
			xBufOff = 0;
		}
		byteCount++;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		len = JavaMath.Max(0, len);
		//
		// fill the current word
		//
		int i = 0;
		if (xBufOff != 0) {
			while (i < len) {
				xBuf[xBufOff++] = @in[inOff + i++];
				if (xBufOff == 4) {
					ProcessWord(xBuf, 0);
					xBufOff = 0;
					break;
				}
			}
		}
		//
		// process whole words.
		//
		int limit = len - 3;
		for (; i < limit; i += 4) {
			ProcessWord(@in, inOff + i);
		}
		//
		// load in the remainder.
		//
		while (i < len) {
			xBuf[xBufOff++] = @in[inOff + i++];
		}
		byteCount += len;
	}

	public virtual void Finish() {
		long bitLength = (byteCount << 3);
		//
		// add the pad bytes.
		//
		Update(unchecked((byte)(128)));
		while (xBufOff != 0) {
			Update(unchecked((byte)(0)));
		}
		ProcessLength(bitLength);
		ProcessBlock();
	}

	public virtual void Reset() {
		byteCount = 0;
		xBufOff = 0;
		for (int i = 0; i < xBuf.Length; i++) {
			xBuf[i] = 0;
		}
	}

	protected virtual void PopulateState(byte[] state) {
		JavaSystem.Arraycopy(xBuf, 0, state, 0, xBufOff);
		Pack.IntToBigEndian(xBufOff, state, 4);
		Pack.LongToBigEndian(byteCount, state, 8);
	}

	public virtual int ByteLength {
		get {
			return BYTE_LENGTH;
		}
	}

	protected abstract void ProcessWord(byte[] @in, int inOff);

	protected abstract void ProcessLength(long bitLength);

	protected abstract void ProcessBlock();

	protected abstract ICryptoServiceProperties CryptoServiceProperties();

	public abstract IMemoable Copy();

	public abstract void Reset(IMemoable a0);

	public abstract int DoFinal(byte[] a0, int a1);

	public abstract string AlgorithmName { get; }

	public abstract int GetDigestSize();
}
