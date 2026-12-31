namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>
/// HMAC implementation based on RFC2104
///
/// H(K XOR opad, H(K XOR ipad, text))
/// </summary>
public partial class HMac : IMac {
	private const byte IPAD = unchecked((byte)(0x36));

	private const byte OPAD = unchecked((byte)(0x5C));

	private IDigest digest;

	private int digestSize;

	private int blockLength;

	private IMemoable ipadState;

	private IMemoable opadState;

	private byte[] inputPad;

	private byte[] outputBuf;

	private static Hashtable<object, object> blockLengths;

	private static int GetByteLength(IDigest digest) {
		if (digest is IExtendedDigest) {
			return ((IExtendedDigest)digest).ByteLength;
		}
		int? b = (int?)blockLengths.Get(digest.AlgorithmName);
		if (b == null) {
			throw new System.ArgumentException("unknown digest passed: " + digest.AlgorithmName);
		}
		return b.IntValue();
	}

	/// <summary>
	/// Base constructor for one of the standard digest algorithms that the byteLength of the algorithm is known for.
	/// </summary>
	/// <param name="digest">the digest.</param>
	/// <remarks>
	/// <para>
	/// HMAC's block length B is taken to be <see cref="IExtendedDigest.ByteLength"/>, the size of the input block the
	/// digest itself processes. That size is not defined as an HMAC parameter; it agrees with the B specified for
	/// the Merkle-Damgard hashes and SHA-3, but other instantiations may specify a different B, and for a
	/// small-rate sponge (e.g. Ascon-Hash256) it is shorter than the digest output, which is rejected here. Use
	/// <see cref="HMac"/> with the B the instantiation specifies.
	/// </para><para>Throws <c>IllegalArgumentException</c> if no block length is known for the digest, or it is less than the digest
	/// output size.</para>
	/// </remarks>
	public HMac(IDigest digest) : this(digest, GetByteLength(digest)) {
	}

	/// <summary>
	/// Constructor with an explicit block length B (in bytes), as specified by the HMAC instantiation in use. B is
	/// an HMAC parameter, chosen by that specification; it need not equal any block size the digest reports.
	/// </summary>
	/// <param name="digest">the digest.</param>
	/// <param name="blockLength">the block length B in bytes.</param>
	/// <remarks>
	/// <para>
	/// RFC 2104 assumes B is at least the digest's output size L: a key longer than B is replaced by its L-byte hash,
	/// which must fit in the B-byte key block. A block length less than L is therefore rejected.
	/// </para>
	/// <para>
	/// This is only a structural check: passing it does not make the pairing of digest and block length a secure or
	/// standardised HMAC. That depends on the analysis of the digest in that role, which the specification defining
	/// the instantiation is relied on to provide.
	/// </para><para>Throws <c>IllegalArgumentException</c> if blockLength is less than the digest's output size.</para>
	/// </remarks>
	public HMac(IDigest digest, int blockLength) {
		int digestSize = digest.GetDigestSize();
		if (blockLength < digestSize) {
			throw new System.ArgumentException("block length " + blockLength + " is less than the digest size of " + digest.AlgorithmName);
		}
		this.digest = digest;
		this.digestSize = digestSize;
		this.blockLength = blockLength;
		this.inputPad = new byte[blockLength];
		this.outputBuf = new byte[blockLength + digestSize];
	}

	public virtual string AlgorithmName {
		get {
			return digest.AlgorithmName + "/HMAC";
		}
	}

	public virtual IDigest UnderlyingDigest {
		get {
			return digest;
		}
	}

	public virtual void Init(ICipherParameters @params) {
		digest.Reset();
		byte[] key = ((KeyParameter)@params).Key;
		int keyLength = key.Length;
		if (keyLength > blockLength) {
			digest.BlockUpdate(key, 0, keyLength);
			digest.DoFinal(inputPad, 0);
			keyLength = digestSize;
		}
		else {
			JavaSystem.Arraycopy(key, 0, inputPad, 0, keyLength);
		}
		for (int i = keyLength; i < inputPad.Length; i++) {
			inputPad[i] = 0;
		}
		JavaSystem.Arraycopy(inputPad, 0, outputBuf, 0, blockLength);
		XorPad(inputPad, blockLength, IPAD);
		XorPad(outputBuf, blockLength, OPAD);
		if (digest is IMemoable) {
			opadState = ((IMemoable)digest).Copy();
			((IDigest)opadState).BlockUpdate(outputBuf, 0, blockLength);
		}
		digest.BlockUpdate(inputPad, 0, inputPad.Length);
		if (digest is IMemoable) {
			ipadState = ((IMemoable)digest).Copy();
		}
	}

	public virtual int GetMacSize() {
		return digestSize;
	}

	public virtual void Update(byte @in) {
		digest.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		digest.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		digest.DoFinal(outputBuf, blockLength);
		if (opadState != null) {
			((IMemoable)digest).Reset(opadState);
			digest.BlockUpdate(outputBuf, blockLength, digestSize);
		}
		else {
			digest.BlockUpdate(outputBuf, 0, outputBuf.Length);
		}
		int len = digest.DoFinal(@out, outOff);
		for (int i = blockLength; i < outputBuf.Length; i++) {
			outputBuf[i] = 0;
		}
		if (ipadState != null) {
			((IMemoable)digest).Reset(ipadState);
		}
		else {
			digest.BlockUpdate(inputPad, 0, inputPad.Length);
		}
		return len;
	}

	/// <summary>Reset the mac generator.</summary>
	public virtual void Reset() {
		if (ipadState != null) {
			((IMemoable)digest).Reset(ipadState);
		}
		else {
			digest.Reset();
			digest.BlockUpdate(inputPad, 0, inputPad.Length);
		}
	}

	private static void XorPad(byte[] pad, int len, byte n) {
		for (int i = 0; i < len; ++i) {
			pad[i] ^= n;
		}
	}

	static HMac() {
		{
			blockLengths = new Hashtable<object, object>();
			blockLengths.Put("GOST3411", Integers.ValueOf(32));
			blockLengths.Put("MD2", Integers.ValueOf(16));
			blockLengths.Put("MD4", Integers.ValueOf(64));
			blockLengths.Put("MD5", Integers.ValueOf(64));
			blockLengths.Put("RIPEMD128", Integers.ValueOf(64));
			blockLengths.Put("RIPEMD160", Integers.ValueOf(64));
			blockLengths.Put("SHA-1", Integers.ValueOf(64));
			blockLengths.Put("SHA-224", Integers.ValueOf(64));
			blockLengths.Put("SHA-256", Integers.ValueOf(64));
			blockLengths.Put("SHA-384", Integers.ValueOf(128));
			blockLengths.Put("SHA-512", Integers.ValueOf(128));
			blockLengths.Put("Tiger", Integers.ValueOf(64));
			blockLengths.Put("Whirlpool", Integers.ValueOf(64));
		}
	}
}
