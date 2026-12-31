namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IKgcmMultiplier = Org.BouncyCastle.Crypto.Modes.Kgcm.IKgcmMultiplier;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Tables16kKgcmMultiplier_512 = Org.BouncyCastle.Crypto.Modes.Kgcm.Tables16kKgcmMultiplier_512;
using Tables4kKgcmMultiplier_128 = Org.BouncyCastle.Crypto.Modes.Kgcm.Tables4kKgcmMultiplier_128;
using Tables8kKgcmMultiplier_256 = Org.BouncyCastle.Crypto.Modes.Kgcm.Tables8kKgcmMultiplier_256;

/// <summary>Implementation of DSTU7624 GCM mode.</summary>
/// <remarks>
/// <para>
/// Partial-block / interop caveat: associated data and payload whose length is not a multiple
/// of the underlying block size are authenticated following the generic GCM/GMAC construction
/// (NIST SP 800-38D): the trailing partial block is zero-padded for the GF(2^n) multiplication, and
/// the true bit-length is bound by the trailing lambda field. DSTU 7624:2014 does not publish a
/// partial-block GCM/GMAC test vector, so this behaviour is verified by round-trip self-consistency
/// only and has not been confirmed against an independent conformant DSTU 7624 implementation.
/// See github #287.
/// </para>
/// <para>
/// As DSTU 7624:2014 sec. 12.1 requires, at least one of the associated text and the data must be
/// non-empty: with both empty the tag would be E_K(0), which is the GHASH key. doFinal rejects that
/// case with a <see cref="DataLengthException"/> when encrypting and an <see cref="InvalidCipherTextException"/>
/// when decrypting.
/// </para>
/// </remarks>
public partial class KgcmBlockCipher : IAeadBlockCipher {
	private const int MIN_MAC_BITS = 64;

	private static IKgcmMultiplier CreateDefaultMultiplier(int blockSize) {
		switch (blockSize) {
		case 16:
			return new Tables4kKgcmMultiplier_128();
		case 32:
			return new Tables8kKgcmMultiplier_256();
		case 64:
			return new Tables16kKgcmMultiplier_512();
		default:
			throw new System.ArgumentException("Only 128, 256, and 512 -bit block sizes supported");
		}
	}

	private IBlockCipher engine;

	private BufferedBlockCipher ctrEngine;

	private int macSize;

	private bool forEncryption;

	private byte[] initialAssociatedText;

	private byte[] macBlock;

	private byte[] nonce;

	private byte[] lastKey;

	// set once an encryption has used the current key and nonce, cleared only by init
	private bool nonceUsed;

	private IKgcmMultiplier multiplier;

	private long[] b;

	private readonly int blockSize;

	private KgcmBlockCipher.ExposedByteArrayOutputStream associatedText = new KgcmBlockCipher.ExposedByteArrayOutputStream();

	private KgcmBlockCipher.ExposedByteArrayOutputStream data = new KgcmBlockCipher.ExposedByteArrayOutputStream();

	public KgcmBlockCipher(IBlockCipher dstu7624Engine) {
		this.engine = dstu7624Engine;
		this.ctrEngine = new BufferedBlockCipher(new KCtrBlockCipher(this.engine));
		this.macSize = -1;
		this.blockSize = engine.GetBlockSize();
		this.initialAssociatedText = new byte[blockSize];
		this.nonce = new byte[blockSize];
		this.multiplier = CreateDefaultMultiplier(blockSize);
		this.b = new long[blockSize >>> 3];
		this.macBlock = null;
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		// A re-init must behave like a fresh cipher: drop any data buffered by an abandoned or failed
		// operation and the GHASH accumulator it may have been folded into.
		data.Reset();
		associatedText.Reset();
		Arrays.Fill((ulong[])(object)(b), unchecked((ulong)(0L)));
		KeyParameter keyParameter = null;
		byte[] newNonce;
		if (@params is AeadParameters) {
			AeadParameters aeadParameters = (AeadParameters)@params;
			int macSizeInBits = aeadParameters.MacSize;
			if (macSizeInBits < MIN_MAC_BITS || macSizeInBits > (blockSize << 3) || (macSizeInBits & 7) != 0) {
				throw new System.ArgumentException("Invalid value for MAC size: " + macSizeInBits);
			}
			newNonce = aeadParameters.Nonce;
			initialAssociatedText = aeadParameters.AssociatedText;
			macSize = macSizeInBits / 8;
			keyParameter = aeadParameters.Key;
			if (initialAssociatedText != null) {
				ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
			}
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV withIV = (ParametersWithIV)@params;
			newNonce = withIV.IV;
			initialAssociatedText = null;
			macSize = blockSize;
			// Set default mac size
			ICipherParameters innerParameters = withIV.Parameters;
			if (innerParameters != null) {
				if (!(innerParameters is KeyParameter)) {
					throw new System.ArgumentException("invalid parameters passed to KGCM");
				}
				keyParameter = (KeyParameter)innerParameters;
			}
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to KGCM");
		}
		// The nonce is zero-extended to one block; a longer one would otherwise be silently truncated.
		if (newNonce.Length > blockSize) {
			throw new System.ArgumentException("KGCM nonce must be at most " + blockSize + " bytes");
		}
		if (newNonce.Length < blockSize) {
			byte[] tmp = new byte[blockSize];
			JavaSystem.Arraycopy(newNonce, 0, tmp, blockSize - newNonce.Length, newNonce.Length);
			newNonce = tmp;
		}
		// Encrypting twice with the same key and nonce is catastrophic for any GCM-family mode
		// (it leaks the authentication key and the XOR of the plaintexts). Reject it on re-init,
		// mirroring GCMBlockCipher. Reuse without a new init is refused separately (nonceUsed).
		if (forEncryption) {
			// NOTE: Nonces compared _after_ zero-extension to blockSize
			if (nonce != null && Arrays.AreEqual(nonce, newNonce)) {
				if (keyParameter == null) {
					throw new System.ArgumentException("cannot reuse nonce for KGCM encryption");
				}
				if (lastKey != null && Arrays.ConstantTimeAreEqual(lastKey, keyParameter.Key)) {
					throw new System.ArgumentException("cannot reuse nonce for KGCM encryption");
				}
			}
		}
		JavaSystem.Arraycopy(newNonce, 0, nonce, 0, blockSize);
		if (keyParameter != null) {
			lastKey = keyParameter.Key;
		}
		this.macBlock = new byte[blockSize];
		// A null key re-uses the key from the previous init; the CTR engine keys the shared block
		// cipher itself, so the second init is only there to reset its state.
		ctrEngine.Init(true, new ParametersWithIV(keyParameter, this.nonce));
		if (keyParameter != null) {
			engine.Init(true, keyParameter);
		}
		nonceUsed = false;
	}

	public virtual string AlgorithmName {
		get {
			return engine.AlgorithmName + "/KGCM";
		}
	}

	public virtual IBlockCipher UnderlyingCipher {
		get {
			return engine;
		}
	}

	public virtual void ProcessAadByte(byte @in) {
		associatedText.Write((sbyte)@in);
	}

	public virtual void ProcessAadBytes(byte[] @in, int inOff, int len) {
		associatedText.Write(@in, inOff, len);
	}

	private void ProcessAAD(byte[] authText, int authOff, int len) {
		int pos = authOff;
		int end = authOff + len;
		while (end - pos >= blockSize) {
			XorWithInput(b, authText, pos);
			multiplier.MultiplyH(b);
			pos += blockSize;
		}
		if (pos < end) {
			// trailing partial block: zero-pad to a full block (the message length is bound by the
			// lambda field in calculateMac, so the padding is unambiguous). See the interop caveat
			// in the class javadoc (github #287).
			XorPartialWithInput(b, authText, pos, end - pos);
			multiplier.MultiplyH(b);
		}
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		data.Write((sbyte)@in);
		return 0;
	}

	public virtual int ProcessBytes(byte[] @in, int inOff, int inLen, byte[] @out, int outOff) {
		if (@in.Length < (inOff + inLen)) {
			throw new DataLengthException("input buffer too short");
		}
		data.Write(@in, inOff, inLen);
		return 0;
	}

	private void CheckNonceUnused() {
		if (forEncryption && nonceUsed) {
			throw new System.InvalidOperationException("KGCM cipher cannot be reused for encryption");
		}
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		CheckNonceUnused();
		int len = data.Size();
		if (!forEncryption && len < macSize) {
			Reset();
			throw new InvalidCipherTextException("data too short");
		}
		// DSTU 7624:2014 sec. 12.1 requires |O| + |M| >= 1: with both empty the tag is E_K(0), the GHASH key.
		if (associatedText.Size() == 0 && len == (forEncryption ? 0 : macSize)) {
			Reset();
			if (forEncryption) {
				throw new DataLengthException("KGCM requires associated text or data, both are empty");
			}
			throw new InvalidCipherTextException("KGCM requires associated text or data, both are empty");
		}
		// Check the output buffer before anything is folded into the GHASH accumulator, so a caller
		// can retry with a large enough buffer and still get the right tag.
		int ctLen = forEncryption ? len : len - macSize;
		if (@out.Length - outOff < ctLen + (forEncryption ? macSize : 0)) {
			throw new OutputLengthException("Output buffer too short");
		}
		if (forEncryption) {
			nonceUsed = true;
		}
		// TODO Total blocks restriction in GCM mode (extend limit naturally for larger block sizes?)
		// Set up the multiplier
		{
			byte[] temp = new byte[blockSize];
			engine.ProcessBlock(temp, 0, temp, 0);
			long[] H = new long[blockSize >>> 3];
			Pack.LittleEndianToLong(temp, 0, H);
			multiplier.Init(H);
			Arrays.Fill(temp, unchecked((byte)(0)));
			Arrays.Fill((ulong[])(object)(H), unchecked((ulong)(0L)));
		}
		int lenAAD = associatedText.Size();
		if (lenAAD > 0) {
			ProcessAAD(associatedText.GetBuffer(), 0, lenAAD);
		}
		//use alternative cipher to produce output
		int resultLen;
		if (forEncryption) {
			resultLen = ctrEngine.ProcessBytes(data.GetBuffer(), 0, len, @out, outOff);
			resultLen += ctrEngine.DoFinal(@out, outOff + resultLen);
			CalculateMac(@out, outOff, len, lenAAD);
			if (macBlock == null) {
				throw new System.InvalidOperationException("mac is not calculated");
			}
			JavaSystem.Arraycopy(macBlock, 0, @out, outOff + resultLen, macSize);
			Reset();
			return resultLen + macSize;
		}
		else {
			// KGCM authenticates the ciphertext, so verify the tag BEFORE decrypting: a forged
			// ciphertext is rejected without ever writing unverified CTR plaintext to the caller's
			// output buffer (matches CCMBlockCipher / GCMSIVBlockCipher).
			CalculateMac(data.GetBuffer(), 0, ctLen, lenAAD);
			if (macBlock == null) {
				throw new System.InvalidOperationException("mac is not calculated");
			}
			byte[] mac = new byte[macSize];
			JavaSystem.Arraycopy(data.GetBuffer(), len - macSize, mac, 0, macSize);
			byte[] calculatedMac = new byte[macSize];
			JavaSystem.Arraycopy(macBlock, 0, calculatedMac, 0, macSize);
			if (!Arrays.ConstantTimeAreEqual(mac, calculatedMac)) {
				// getMac() must not return the expected tag: it is a valid tag for the rejected input
				Arrays.Clear(macBlock);
				Reset();
				throw new InvalidCipherTextException("mac verification failed");
			}
			resultLen = ctrEngine.ProcessBytes(data.GetBuffer(), 0, ctLen, @out, outOff);
			resultLen += ctrEngine.DoFinal(@out, outOff + resultLen);
			Reset();
			return resultLen;
		}
	}

	public virtual byte[] Mac {
		get {
			byte[] mac = new byte[macSize];
			JavaSystem.Arraycopy(macBlock, 0, mac, 0, macSize);
			return mac;
		}
	}

	public virtual int GetUpdateOutputSize(int len) {
		return 0;
	}

	public virtual int GetOutputSize(int len) {
		int totalData = len + data.Size();
		if (forEncryption) {
			return totalData + macSize;
		}
		return totalData < macSize ? 0 : totalData - macSize;
	}

	public virtual void Reset() {
		Arrays.Fill((ulong[])(object)(b), unchecked((ulong)(0L)));
		engine.Reset();
		data.Reset();
		associatedText.Reset();
		if (initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
	}

	private void CalculateMac(byte[] input, int inOff, int len, int lenAAD) {
		int pos = inOff;
		int end = inOff + len;
		while (end - pos >= blockSize) {
			XorWithInput(b, input, pos);
			multiplier.MultiplyH(b);
			pos += blockSize;
		}
		if (pos < end) {
			// trailing partial block: zero-pad to a full block (length bound by lambda_c below).
			// See the interop caveat in the class javadoc (github #287).
			XorPartialWithInput(b, input, pos, end - pos);
			multiplier.MultiplyH(b);
		}
		long lambda_o = (lenAAD & 0xFFFFFFFFL) << 3;
		long lambda_c = (len & 0xFFFFFFFFL) << 3;
		//        byte[] temp = new byte[blockSize];
		//        Pack.longToLittleEndian(lambda_o, temp, 0);
		//        Pack.longToLittleEndian(lambda_c, temp, blockSize / 2);
		//
		//        xorWithInput(b, temp, 0);
		b[0] ^= lambda_o;
		b[blockSize >>> 4] ^= lambda_c;
		macBlock = Pack.LongToLittleEndian(b);
		engine.ProcessBlock(macBlock, 0, macBlock, 0);
	}

	private static void XorWithInput(long[] z, byte[] buf, int off) {
		for (int i = 0; i < z.Length; ++i) {
			z[i] ^= Pack.LittleEndianToLong(buf, off);
			off += 8;
		}
	}

	private void XorPartialWithInput(long[] z, byte[] buf, int off, int len) {
		// copy the trailing len (< blockSize) bytes into a zeroed full block so the read never
		// overruns the supplied buffer (which is not guaranteed zero past its valid length).
		byte[] block = new byte[blockSize];
		JavaSystem.Arraycopy(buf, off, block, 0, len);
		XorWithInput(z, block, 0);
	}

	internal partial class ExposedByteArrayOutputStream : ByteArrayOutputStream {
		internal ExposedByteArrayOutputStream() {
		}

		internal virtual byte[] GetBuffer() {
			return this.buf;
		}
	}
}
