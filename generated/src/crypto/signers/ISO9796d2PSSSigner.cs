namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISignerWithRecovery = Org.BouncyCastle.Crypto.ISignerWithRecovery;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using ParametersWithSalt = Org.BouncyCastle.Crypto.Parameters.ParametersWithSalt;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * ISO9796-2 - mechanism using a hash function with recovery (scheme 2 and 3).
 * <p>
 * Note: the usual length for the salt is the length of the hash
 * function used in bytes.
 */
public partial class Iso9796d2PssSigner : ISignerWithRecovery {
	/* @deprecated use ISOTrailers */
	public const int TRAILER_IMPLICIT = 0xBC;

	/* @deprecated use ISOTrailers */
	public const int TRAILER_RIPEMD160 = 0x31CC;

	/* @deprecated use ISOTrailers */
	public const int TRAILER_RIPEMD128 = 0x32CC;

	/* @deprecated use ISOTrailers */
	public const int TRAILER_SHA1 = 0x33CC;

	/* @deprecated use ISOTrailers */
	public const int TRAILER_SHA256 = 0x34CC;

	/* @deprecated use ISOTrailers */
	public const int TRAILER_SHA512 = 0x35CC;

	/* @deprecated use ISOTrailers */
	public const int TRAILER_SHA384 = 0x36CC;

	/* @deprecated use ISOTrailers */
	public const int TRAILER_WHIRLPOOL = 0x37CC;

	private IDigest digest;

	private IAsymmetricBlockCipher cipher;

	private SecureRandom random;

	private byte[] standardSalt;

	private int hLen;

	private int trailer;

	private int keyBits;

	private byte[] block;

	private byte[] mBuf;

	private int messageLength;

	private int saltLength;

	private bool fullMessage;

	private byte[] recoveredMessage;

	private byte[] preSig;

	private byte[] preBlock;

	private int preMStart;

	private int preTLength;

	/*
	 * Generate a signer with either implicit or explicit trailers for ISO9796-2, scheme 2 or 3.
	 *
	 * @param cipher     base cipher to use for signature creation/verification
	 * @param digest     digest to use.
	 * @param saltLength length of salt in bytes.
	 * @param implicit   whether or not the trailer is implicit or gives the hash.
	 */
	public Iso9796d2PssSigner(IAsymmetricBlockCipher cipher, IDigest digest, int saltLength, bool @implicit) {
		this.cipher = cipher;
		this.digest = digest;
		this.hLen = digest.GetDigestSize();
		this.saltLength = saltLength;
		if (@implicit) {
			trailer = IsoTrailers.TRAILER_IMPLICIT;
		}
		else {
			int? trailerObj = IsoTrailers.GetTrailer(digest);
			if (trailerObj != null) {
				trailer = trailerObj.IntValue();
			}
			else {
				throw new System.ArgumentException("no valid trailer for digest: " + digest.AlgorithmName);
			}
		}
	}

	/*
	 * Constructor for a signer with an explicit digest trailer.
	 *
	 * @param cipher     cipher to use.
	 * @param digest     digest to sign with.
	 * @param saltLength length of salt in bytes.
	 */
	public Iso9796d2PssSigner(IAsymmetricBlockCipher cipher, IDigest digest, int saltLength) : this(cipher, digest, saltLength, false) {
	}

	/*
	 * Initialise the signer.
	 *
	 * @param forSigning true if for signing, false if for verification.
	 * @param param      parameters for signature generation/verification. If the
	 *                   parameters are for generation they should be a ParametersWithRandom,
	 *                   a ParametersWithSalt, or just an RSAKeyParameters object. If RSAKeyParameters
	 *                   are passed in a SecureRandom will be created.
	 * @throws IllegalArgumentException if wrong parameter type or a fixed
	 * salt is passed in which is the wrong length.
	 */
	public virtual void Init(bool forSigning, ICipherParameters param) {
		RsaKeyParameters kParam;
		int lengthOfSalt = saltLength;
		if (param is ParametersWithRandom) {
			ParametersWithRandom p = (ParametersWithRandom)param;
			kParam = (RsaKeyParameters)p.Parameters;
			random = forSigning ? p.Random : null;
			standardSalt = null;
		}
		else if (param is ParametersWithSalt) {
			ParametersWithSalt p = (ParametersWithSalt)param;
			kParam = (RsaKeyParameters)p.Parameters;
			random = null;
			standardSalt = p.GetSalt();
			lengthOfSalt = standardSalt.Length;
			if (standardSalt.Length != saltLength) {
				throw new System.ArgumentException("Fixed salt is of wrong length");
			}
		}
		else {
			kParam = (RsaKeyParameters)param;
			random = forSigning ? CryptoServicesRegistrar.GetSecureRandom() : null;
			standardSalt = null;
		}
		cipher.Init(forSigning, kParam);
		keyBits = kParam.Modulus.BitLength();
		block = new byte[(keyBits + 7) / 8];
		if (trailer == IsoTrailers.TRAILER_IMPLICIT) {
			mBuf = new byte[block.Length - digest.GetDigestSize() - lengthOfSalt - 1 - 1];
		}
		else {
			mBuf = new byte[block.Length - digest.GetDigestSize() - lengthOfSalt - 1 - 2];
		}
		Reset();
	}

	/*
	 * compare two byte arrays - constant time
	 */
	private bool IsSameAs(byte[] a, byte[] b) {
		bool isOkay = true;
		if (messageLength != b.Length) {
			isOkay = false;
		}
		for (int i = 0; i != b.Length; i++) {
			if (a[i] != b[i]) {
				isOkay = false;
			}
		}
		return isOkay;
	}

	/*
	 * clear possible sensitive data
	 */
	private void ClearBlock(byte[] block) {
		for (int i = 0; i != block.Length; i++) {
			block[i] = 0;
		}
	}

	public virtual void UpdateWithRecoveredMessage(byte[] signature) {
		byte[] block = cipher.ProcessBlock(signature, 0, signature.Length);
		//
		// adjust block size for leading zeroes if necessary
		//
		if (block.Length < (keyBits + 7) / 8) {
			byte[] tmp = new byte[(keyBits + 7) / 8];
			JavaSystem.Arraycopy(block, 0, tmp, tmp.Length - block.Length, block.Length);
			ClearBlock(block);
			block = tmp;
		}
		int tLength;
		if (((block[block.Length - 1] & 0xFF) ^ 0xBC) == 0) {
			tLength = 1;
		}
		else {
			int sigTrail = ((block[block.Length - 2] & 0xFF) << 8) | (block[block.Length - 1] & 0xFF);
			int? trailerObj = IsoTrailers.GetTrailer(digest);
			if (trailerObj != null) {
				int trailer = trailerObj.IntValue();
				if (sigTrail != trailer) {
					if (!(trailer == IsoTrailers.TRAILER_SHA512_256 && sigTrail == 0x40CC)) {
						throw new System.InvalidOperationException("signer initialised with wrong digest for trailer " + sigTrail);
					}
				}
			}
			else {
				throw new System.ArgumentException("unrecognised hash in signature");
			}
			tLength = 2;
		}
		//
		// calculate H(m2)
		//
		byte[] m2Hash = new byte[hLen];
		digest.DoFinal(m2Hash, 0);
		//
		// remove the mask
		//
		byte[] dbMask = MaskGeneratorFunction1(block, block.Length - hLen - tLength, hLen, block.Length - hLen - tLength);
		for (int i = 0; i != dbMask.Length; i++) {
			block[i] ^= dbMask[i];
		}
		block[0] = unchecked((byte)(block[0] & (0x7f)));
		//
		// find out how much padding we've got
		//
		int mStart = 0;
		for (; mStart != block.Length; mStart++) {
			if (block[mStart] == 0x01) {
				break;
			}
		}
		mStart++;
		if (mStart >= block.Length) {
			ClearBlock(block);
		}
		fullMessage = (mStart > 1);
		recoveredMessage = new byte[dbMask.Length - mStart - saltLength];
		JavaSystem.Arraycopy(block, mStart, recoveredMessage, 0, recoveredMessage.Length);
		preSig = signature;
		preBlock = block;
		preMStart = mStart;
		preTLength = tLength;
	}

	/*
	 * update the internal digest with the byte b
	 */
	public virtual void Update(byte b) {
		if (preSig == null && messageLength < mBuf.Length) {
			mBuf[messageLength++] = b;
		}
		else {
			digest.Update(b);
		}
	}

	/*
	 * update the internal digest with the byte array in
	 */
	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		if (preSig == null) {
			while (len > 0 && messageLength < mBuf.Length) {
				this.Update(@in[off]);
				off++;
				len--;
			}
		}
		if (len > 0) {
			digest.BlockUpdate(@in, off, len);
		}
	}

	/*
	 * reset the internal state
	 */
	public virtual void Reset() {
		digest.Reset();
		messageLength = 0;
		if (mBuf != null) {
			ClearBlock(mBuf);
		}
		if (recoveredMessage != null) {
			ClearBlock(recoveredMessage);
			recoveredMessage = null;
		}
		fullMessage = false;
		if (preSig != null) {
			preSig = null;
			ClearBlock(preBlock);
			preBlock = null;
		}
	}

	/*
	 * generate a signature for the loaded message using the key we were
	 * initialised with.
	 */
	public virtual byte[] GenerateSignature() {
		int digSize = digest.GetDigestSize();
		byte[] m2Hash = new byte[digSize];
		digest.DoFinal(m2Hash, 0);
		byte[] C = new byte[8];
		LtoOSP(messageLength * 8L, C);
		digest.BlockUpdate(C, 0, C.Length);
		digest.BlockUpdate(mBuf, 0, messageLength);
		digest.BlockUpdate(m2Hash, 0, m2Hash.Length);
		byte[] salt;
		if (standardSalt != null) {
			salt = standardSalt;
		}
		else {
			salt = new byte[saltLength];
			random.NextBytes(salt);
		}
		digest.BlockUpdate(salt, 0, salt.Length);
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		int tLength = 2;
		if (trailer == IsoTrailers.TRAILER_IMPLICIT) {
			tLength = 1;
		}
		int off = block.Length - messageLength - salt.Length - hLen - tLength - 1;
		block[off] = 0x01;
		JavaSystem.Arraycopy(mBuf, 0, block, off + 1, messageLength);
		JavaSystem.Arraycopy(salt, 0, block, off + 1 + messageLength, salt.Length);
		byte[] dbMask = MaskGeneratorFunction1(hash, 0, hash.Length, block.Length - hLen - tLength);
		for (int i = 0; i != dbMask.Length; i++) {
			block[i] ^= dbMask[i];
		}
		JavaSystem.Arraycopy(hash, 0, block, block.Length - hLen - tLength, hLen);
		if (trailer == IsoTrailers.TRAILER_IMPLICIT) {
			block[block.Length - 1] = unchecked((byte)IsoTrailers.TRAILER_IMPLICIT);
		}
		else {
			block[block.Length - 2] = (byte)(trailer >>> 8);
			block[block.Length - 1] = (byte)trailer;
		}
		block[0] = unchecked((byte)(block[0] & (0x7f)));
		byte[] b = cipher.ProcessBlock(block, 0, block.Length);
		recoveredMessage = new byte[messageLength];
		fullMessage = (messageLength <= mBuf.Length);
		JavaSystem.Arraycopy(mBuf, 0, recoveredMessage, 0, recoveredMessage.Length);
		ClearBlock(mBuf);
		ClearBlock(block);
		messageLength = 0;
		return b;
	}

	/*
	 * return true if the signature represents a ISO9796-2 signature
	 * for the passed in message.
	 */
	public virtual bool VerifySignature(byte[] signature) {
		//
		// calculate H(m2)
		//
		byte[] m2Hash = new byte[hLen];
		digest.DoFinal(m2Hash, 0);
		byte[] block;
		int tLength;
		int mStart = 0;
		if (preSig == null) {
			try {
				UpdateWithRecoveredMessage(signature);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				Reset();
				return false;
			}
		}
		else {
			if (!Arrays.AreEqual(preSig, signature)) {
				throw new System.InvalidOperationException("updateWithRecoveredMessage called on different signature");
			}
		}
		block = preBlock;
		mStart = preMStart;
		tLength = preTLength;
		preSig = null;
		preBlock = null;
		//
		// check the hashes
		//
		byte[] C = new byte[8];
		LtoOSP(recoveredMessage.Length * 8L, C);
		digest.BlockUpdate(C, 0, C.Length);
		if (recoveredMessage.Length != 0) {
			digest.BlockUpdate(recoveredMessage, 0, recoveredMessage.Length);
		}
		digest.BlockUpdate(m2Hash, 0, m2Hash.Length);
		// Update for the salt
		if (standardSalt != null) {
			digest.BlockUpdate(standardSalt, 0, standardSalt.Length);
		}
		else {
			digest.BlockUpdate(block, mStart + recoveredMessage.Length, saltLength);
		}
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		int off = block.Length - tLength - hash.Length;
		bool isOkay = true;
		for (int i = 0; i != hash.Length; i++) {
			if (hash[i] != block[off + i]) {
				isOkay = false;
			}
		}
		ClearBlock(block);
		ClearBlock(hash);
		if (!isOkay) {
			fullMessage = false;
			messageLength = 0;
			ClearBlock(mBuf);
			ClearBlock(recoveredMessage);
			return false;
		}
		//
		// if they've input a message check what we've recovered against
		// what was input.
		//
		if (messageLength != 0) {
			if (!IsSameAs(mBuf, recoveredMessage)) {
				messageLength = 0;
				ClearBlock(mBuf);
				return false;
			}
		}
		messageLength = 0;
		ClearBlock(mBuf);
		return true;
	}

	/*
	 * Return true if the full message was recoveredMessage.
	 *
	 * @return true on full message recovery, false otherwise, or if not sure.
	 * @see org.bouncycastle.crypto.SignerWithRecovery#hasFullMessage()
	 */
	public virtual bool HasFullMessage() {
		return fullMessage;
	}

	/*
	 * Return a reference to the recoveredMessage message, either as it was added
	 * to a just generated signature, or extracted from a verified one.
	 *
	 * @return the full/partial recoveredMessage message.
	 * @see org.bouncycastle.crypto.SignerWithRecovery#getRecoveredMessage()
	 */
	public virtual byte[] GetRecoveredMessage() {
		return recoveredMessage;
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

	/*
	 * long to octet string.
	 */
	private void LtoOSP(long l, byte[] sp) {
		sp[0] = (byte)(l >>> 56);
		sp[1] = (byte)(l >>> 48);
		sp[2] = (byte)(l >>> 40);
		sp[3] = (byte)(l >>> 32);
		sp[4] = (byte)(l >>> 24);
		sp[5] = (byte)(l >>> 16);
		sp[6] = (byte)(l >>> 8);
		sp[7] = (byte)(l >>> 0);
	}

	/*
	 * mask generator function, as described in PKCS1v2.
	 */
	private byte[] MaskGeneratorFunction1(byte[] Z, int zOff, int zLen, int length) {
		byte[] mask = new byte[length];
		byte[] hashBuf = new byte[hLen];
		byte[] C = new byte[4];
		int counter = 0;
		digest.Reset();
		while (counter < (length / hLen)) {
			ItoOSP(counter, C);
			digest.BlockUpdate(Z, zOff, zLen);
			digest.BlockUpdate(C, 0, C.Length);
			digest.DoFinal(hashBuf, 0);
			JavaSystem.Arraycopy(hashBuf, 0, mask, counter * hLen, hLen);
			counter++;
		}
		if ((counter * hLen) < length) {
			ItoOSP(counter, C);
			digest.BlockUpdate(Z, zOff, zLen);
			digest.BlockUpdate(C, 0, C.Length);
			digest.DoFinal(hashBuf, 0);
			JavaSystem.Arraycopy(hashBuf, 0, mask, counter * hLen, mask.Length - (counter * hLen));
		}
		return mask;
	}
}
