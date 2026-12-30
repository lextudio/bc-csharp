namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using IXof = Org.BouncyCastle.Crypto.IXof;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using Prehash = Org.BouncyCastle.Crypto.Digests.Prehash;
using RsaBlindingParameters = Org.BouncyCastle.Crypto.Parameters.RsaBlindingParameters;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * RSA-PSS as described in PKCS# 1 v 2.1.
 * <p>
 * Note: the usual value for the salt length is the number of
 * bytes in the hash function.
 * <p>
 * The {@link #createRawSigner(AsymmetricBlockCipher, Digest)} family builds a signer that
 * operates on a <b>pre-computed</b> message hash (mHash) rather than the message itself.
 * RFC 8017 (PKCS#1 v2.2) sec. 9.1 EMSA-PSS first hashes the message M to mHash and then
 * salts and re-hashes; these factories replace only that first hash with a
 * {@link org.bouncycastle.crypto.digests.Prehash} pass-through, so the caller supplies
 * mHash via {@code update(...)} and the signer still performs the salt / M' / second-hash /
 * masking steps. The bytes supplied must be exactly the content digest's output length,
 * otherwise signing or verification fails with "Incorrect prehash size". This is the
 * lightweight-API equivalent of a "sign/verify pre-computed hash" entry point
 * (github #1145). See {@code org.bouncycastle.crypto.examples.RSAPSSPreComputedHashExample}.
 */
public partial class PssSigner : ISigner {
	public const byte TrailerImplicit = unchecked((byte)(0xBC));

	/*
	 * Create a PSS signer/verifier that consumes a pre-computed message hash. The caller
	 * feeds exactly {@code digest.getDigestSize()} bytes (the hash of the message under
	 * {@code digest}) through {@code update(...)} before {@code generateSignature()} /
	 * {@code verifySignature(...)}; {@code digest} is also used for the EMSA-PSS second
	 * hash and the MGF1 mask, and the salt length defaults to the digest output length
	 * with the implicit (0xBC) trailer.
	 *
	 * @param cipher the asymmetric cipher to use (e.g. a configured RSAEngine).
	 * @param digest the digest the supplied hash was produced with.
	 */
	public static PssSigner CreateRawSigner(IAsymmetricBlockCipher cipher, IDigest digest) {
		return new PssSigner(cipher, Prehash.ForDigest(digest), digest, digest, digest.GetDigestSize(), TrailerImplicit);
	}

	/*
	 * Create a PSS signer/verifier that consumes a pre-computed message hash, with the MGF
	 * digest, salt length and trailer specified explicitly. The caller feeds exactly
	 * {@code contentDigest.getDigestSize()} bytes (the pre-computed hash) through
	 * {@code update(...)}; {@code contentDigest} performs the EMSA-PSS second hash and
	 * {@code mgfDigest} drives the MGF1 mask.
	 *
	 * @param cipher the asymmetric cipher to use.
	 * @param contentDigest the digest the supplied hash was produced with, also used for the second hash.
	 * @param mgfDigest the digest to use for the MGF1 mask generation function.
	 * @param sLen the length of the salt to use (in bytes).
	 * @param trailer the trailer byte (usually {@link #TRAILER_IMPLICIT}).
	 */
	public static PssSigner CreateRawSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest, IDigest mgfDigest, int sLen, byte trailer) {
		return new PssSigner(cipher, Prehash.ForDigest(contentDigest), contentDigest, mgfDigest, sLen, trailer);
	}

	/*
	 * Create a PSS signer/verifier that consumes a pre-computed message hash, using a fixed
	 * salt (chiefly for known-answer testing where the salt must be reproducible). The caller
	 * feeds exactly {@code contentDigest.getDigestSize()} bytes (the pre-computed hash) through
	 * {@code update(...)}.
	 *
	 * @param cipher the asymmetric cipher to use.
	 * @param contentDigest the digest the supplied hash was produced with, also used for the second hash.
	 * @param mgfDigest the digest to use for the MGF1 mask generation function.
	 * @param salt the fixed salt to use.
	 * @param trailer the trailer byte (usually {@link #TRAILER_IMPLICIT}).
	 */
	public static PssSigner CreateRawSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest, IDigest mgfDigest, byte[] salt, byte trailer) {
		return new PssSigner(cipher, Prehash.ForDigest(contentDigest), contentDigest, mgfDigest, salt, trailer);
	}

	private IDigest contentDigest1;

	private IDigest contentDigest2;

	private IDigest mgfDigest;

	private IAsymmetricBlockCipher cipher;

	private SecureRandom random;

	private int hLen;

	private int mgfhLen;

	private bool sSet;

	private int sLen;

	private int emBits;

	private byte[] salt;

	private byte[] mDash;

	private byte[] block;

	private byte trailer;

	/*
	 * basic constructor
	 *
	 * @param cipher the asymmetric cipher to use.
	 * @param digest the digest to use.
	 * @param sLen the length of the salt to use (in bytes).
	 */
	public PssSigner(IAsymmetricBlockCipher cipher, IDigest digest, int sLen) : this(cipher, digest, sLen, TrailerImplicit) {
	}

	public PssSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest, IDigest mgfDigest, int sLen) : this(cipher, contentDigest, mgfDigest, sLen, TrailerImplicit) {
	}

	public PssSigner(IAsymmetricBlockCipher cipher, IDigest digest, int sLen, byte trailer) : this(cipher, digest, digest, sLen, trailer) {
	}

	public PssSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest, IDigest mgfDigest, int sLen, byte trailer) : this(cipher, contentDigest, contentDigest, mgfDigest, sLen, trailer) {
	}

	private PssSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest1, IDigest contentDigest2, IDigest mgfDigest, int sLen, byte trailer) {
		this.cipher = cipher;
		this.contentDigest1 = contentDigest1;
		this.contentDigest2 = contentDigest2;
		this.mgfDigest = mgfDigest;
		this.hLen = contentDigest2.GetDigestSize();
		this.mgfhLen = mgfDigest.GetDigestSize();
		this.sSet = false;
		this.sLen = sLen;
		this.salt = new byte[sLen];
		this.mDash = new byte[8 + sLen + hLen];
		this.trailer = trailer;
	}

	public PssSigner(IAsymmetricBlockCipher cipher, IDigest digest, byte[] salt) : this(cipher, digest, digest, salt, TrailerImplicit) {
	}

	public PssSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest, IDigest mgfDigest, byte[] salt) : this(cipher, contentDigest, mgfDigest, salt, TrailerImplicit) {
	}

	public PssSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest, IDigest mgfDigest, byte[] salt, byte trailer) : this(cipher, contentDigest, contentDigest, mgfDigest, salt, trailer) {
	}

	private PssSigner(IAsymmetricBlockCipher cipher, IDigest contentDigest1, IDigest contentDigest2, IDigest mgfDigest, byte[] salt, byte trailer) {
		this.cipher = cipher;
		this.contentDigest1 = contentDigest1;
		this.contentDigest2 = contentDigest2;
		this.mgfDigest = mgfDigest;
		this.hLen = contentDigest2.GetDigestSize();
		this.mgfhLen = mgfDigest.GetDigestSize();
		this.sSet = true;
		this.sLen = salt.Length;
		this.salt = salt;
		this.mDash = new byte[8 + sLen + hLen];
		this.trailer = trailer;
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		ICipherParameters @params;
		if (param is ParametersWithRandom) {
			ParametersWithRandom p = (ParametersWithRandom)param;
			@params = p.Parameters;
			random = p.Random;
		}
		else {
			@params = param;
			if (forSigning) {
				random = CryptoServicesRegistrar.GetSecureRandom();
			}
		}
		RsaKeyParameters kParam;
		if (@params is RsaBlindingParameters) {
			kParam = ((RsaBlindingParameters)@params).PublicKey;
			cipher.Init(forSigning, param);
			// pass on random
		}
		else {
			kParam = (RsaKeyParameters)@params;
			cipher.Init(forSigning, @params);
		}
		emBits = kParam.Modulus.BitLength() - 1;
		if (emBits < (8 * hLen + 8 * sLen + 9)) {
			throw new System.ArgumentException("key too small for specified hash and salt lengths");
		}
		block = new byte[(emBits + 7) / 8];
		Reset();
	}

	/*
	 * clear possible sensitive data
	 */
	private void ClearBlock(byte[] block) {
		for (int i = 0; i != block.Length; i++) {
			block[i] = 0;
		}
	}

	/*
	 * update the internal digest with the byte b
	 */
	public virtual void Update(byte b) {
		contentDigest1.Update(b);
	}

	/*
	 * update the internal digest with the byte array in
	 */
	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		contentDigest1.BlockUpdate(@in, off, len);
	}

	/*
	 * reset the internal state
	 */
	public virtual void Reset() {
		contentDigest1.Reset();
	}

	/*
	 * generate a signature for the message we've been loaded with using
	 * the key we were initialised with.
	 */
	public virtual byte[] GenerateSignature() {
		if (contentDigest1.GetDigestSize() != hLen) {
			throw new System.InvalidOperationException();
		}
		contentDigest1.DoFinal(mDash, mDash.Length - hLen - sLen);
		if (sLen != 0) {
			if (!sSet) {
				random.NextBytes(salt);
			}
			JavaSystem.Arraycopy(salt, 0, mDash, mDash.Length - sLen, sLen);
		}
		byte[] h = new byte[hLen];
		contentDigest2.BlockUpdate(mDash, 0, mDash.Length);
		contentDigest2.DoFinal(h, 0);
		block[block.Length - sLen - 1 - hLen - 1] = 0x01;
		JavaSystem.Arraycopy(salt, 0, block, block.Length - sLen - hLen - 1, sLen);
		byte[] dbMask = MaskGenerator(h, 0, h.Length, block.Length - hLen - 1);
		for (int i = 0; i != dbMask.Length; i++) {
			block[i] ^= dbMask[i];
		}
		JavaSystem.Arraycopy(h, 0, block, block.Length - hLen - 1, hLen);
		int firstByteMask = 0xff >>> ((block.Length * 8) - emBits);
		block[0] = unchecked((byte)(block[0] & (firstByteMask)));
		block[block.Length - 1] = trailer;
		byte[] b = cipher.ProcessBlock(block, 0, block.Length);
		ClearBlock(block);
		return b;
	}

	/*
	 * return true if the internal state represents the signature described
	 * in the passed in array.
	 */
	public virtual bool VerifySignature(byte[] signature) {
		if (contentDigest1.GetDigestSize() != hLen) {
			throw new System.InvalidOperationException();
		}
		contentDigest1.DoFinal(mDash, mDash.Length - hLen - sLen);
		try {
			byte[] b = cipher.ProcessBlock(signature, 0, signature.Length);
			Arrays.Fill(block, 0, block.Length - b.Length, unchecked((byte)(0)));
			JavaSystem.Arraycopy(b, 0, block, block.Length - b.Length, b.Length);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			return false;
		}
		int firstByteMask = 0xff >>> ((block.Length * 8) - emBits);
		if ((block[0] & 0xff) != ((sbyte)block[0] & firstByteMask) || block[block.Length - 1] != trailer) {
			ClearBlock(block);
			return false;
		}
		byte[] dbMask = MaskGenerator(block, block.Length - hLen - 1, hLen, block.Length - hLen - 1);
		for (int i = 0; i != dbMask.Length; i++) {
			block[i] ^= dbMask[i];
		}
		block[0] = unchecked((byte)(block[0] & (firstByteMask)));
		for (int i = 0; i != block.Length - hLen - sLen - 2; i++) {
			if (block[i] != 0) {
				ClearBlock(block);
				return false;
			}
		}
		if (block[block.Length - hLen - sLen - 2] != 0x01) {
			ClearBlock(block);
			return false;
		}
		if (sSet) {
			JavaSystem.Arraycopy(salt, 0, mDash, mDash.Length - sLen, sLen);
		}
		else {
			JavaSystem.Arraycopy(block, block.Length - sLen - hLen - 1, mDash, mDash.Length - sLen, sLen);
		}
		contentDigest2.BlockUpdate(mDash, 0, mDash.Length);
		contentDigest2.DoFinal(mDash, mDash.Length - hLen);
		for (int i = block.Length - hLen - 1, j = mDash.Length - hLen; j != mDash.Length; i++, j++) {
			if (((sbyte)block[i] ^ (sbyte)mDash[j]) != 0) {
				ClearBlock(mDash);
				ClearBlock(block);
				return false;
			}
		}
		ClearBlock(mDash);
		ClearBlock(block);
		return true;
	}

	/*
	 * int to octet string.
	 */
	private void ItoOSP(int i, byte[] sp) {
		sp[0] = (byte)(i >>> 24);
		sp[1] = (byte)(i >>> 16);
		sp[2] = (byte)(i >>> 8);
		sp[3] = (byte)(i >>> 0);
	}

	private byte[] MaskGenerator(byte[] Z, int zOff, int zLen, int length) {
		if (mgfDigest is IXof) {
			byte[] mask = new byte[length];
			mgfDigest.BlockUpdate(Z, zOff, zLen);
			((IXof)mgfDigest).OutputFinal(mask, 0, mask.Length);
			return mask;
		}
		else {
			return MaskGeneratorFunction1(Z, zOff, zLen, length);
		}
	}

	/*
	 * mask generator function, as described in PKCS1v2.
	 */
	private byte[] MaskGeneratorFunction1(byte[] Z, int zOff, int zLen, int length) {
		byte[] mask = new byte[length];
		byte[] hashBuf = new byte[mgfhLen];
		byte[] C = new byte[4];
		int counter = 0;
		mgfDigest.Reset();
		while (counter < (length / mgfhLen)) {
			ItoOSP(counter, C);
			mgfDigest.BlockUpdate(Z, zOff, zLen);
			mgfDigest.BlockUpdate(C, 0, C.Length);
			mgfDigest.DoFinal(hashBuf, 0);
			JavaSystem.Arraycopy(hashBuf, 0, mask, counter * mgfhLen, mgfhLen);
			counter++;
		}
		if ((counter * mgfhLen) < length) {
			ItoOSP(counter, C);
			mgfDigest.BlockUpdate(Z, zOff, zLen);
			mgfDigest.BlockUpdate(C, 0, C.Length);
			mgfDigest.DoFinal(hashBuf, 0);
			JavaSystem.Arraycopy(hashBuf, 0, mask, counter * mgfhLen, mask.Length - (counter * mgfhLen));
		}
		return mask;
	}
}
