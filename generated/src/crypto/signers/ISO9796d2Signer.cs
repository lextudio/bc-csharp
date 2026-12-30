namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISignerWithRecovery = Org.BouncyCastle.Crypto.ISignerWithRecovery;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;

/*
 * ISO9796-2 - mechanism using a hash function with recovery (scheme 1)
 */
public partial class Iso9796d2Signer : ISignerWithRecovery {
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

	private int trailer;

	private int keyBits;

	private byte[] block;

	private byte[] mBuf;

	private int messageLength;

	private bool fullMessage;

	private byte[] recoveredMessage;

	private byte[] preSig;

	private byte[] preBlock;

	/*
	 * Generate a signer with either implicit or explicit trailers for ISO9796-2.
	 *
	 * @param cipher base cipher to use for signature creation/verification
	 * @param digest digest to use.
	 * @param implicit whether or not the trailer is implicit or gives the hash.
	 */
	public Iso9796d2Signer(IAsymmetricBlockCipher cipher, IDigest digest, bool @implicit) {
		this.cipher = cipher;
		this.digest = digest;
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
	 * @param cipher cipher to use.
	 * @param digest digest to sign with.
	 */
	public Iso9796d2Signer(IAsymmetricBlockCipher cipher, IDigest digest) : this(cipher, digest, false) {
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		RsaKeyParameters kParam = (RsaKeyParameters)param;
		cipher.Init(forSigning, kParam);
		keyBits = kParam.Modulus.BitLength();
		block = new byte[(keyBits + 7) / 8];
		if (trailer == IsoTrailers.TRAILER_IMPLICIT) {
			mBuf = new byte[block.Length - digest.GetDigestSize() - 2];
		}
		else {
			mBuf = new byte[block.Length - digest.GetDigestSize() - 3];
		}
		Reset();
	}

	/*
	 * compare two byte arrays - constant time
	 */
	private bool IsSameAs(byte[] a, byte[] b) {
		bool isOkay = true;
		if (messageLength > mBuf.Length) {
			if (mBuf.Length > b.Length) {
				isOkay = false;
			}
			for (int i = 0; i != mBuf.Length; i++) {
				if (a[i] != b[i]) {
					isOkay = false;
				}
			}
		}
		else {
			if (messageLength != b.Length) {
				isOkay = false;
			}
			for (int i = 0; i != b.Length; i++) {
				if (a[i] != b[i]) {
					isOkay = false;
				}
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
		// a recovered block shorter than the header/trailer bytes read below is malformed
		if (block.Length < 2) {
			throw new InvalidCipherTextException("malformed signature");
		}
		if (((block[0] & 0xC0) ^ 0x40) != 0) {
			throw new InvalidCipherTextException("malformed signature");
		}
		if (((block[block.Length - 1] & 0xF) ^ 0xC) != 0) {
			throw new InvalidCipherTextException("malformed signature");
		}
		int delta = 0;
		if (((block[block.Length - 1] & 0xFF) ^ 0xBC) == 0) {
			delta = 1;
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
			delta = 2;
		}
		//
		// find out how much padding we've got
		//
		int mStart = 0;
		for (mStart = 0; mStart != block.Length; mStart++) {
			if (((block[mStart] & 0x0f) ^ 0x0a) == 0) {
				break;
			}
		}
		mStart++;
		int off = block.Length - delta - digest.GetDigestSize();
		//
		// there must be at least one byte of message string
		//
		if ((off - mStart) <= 0) {
			throw new InvalidCipherTextException("malformed block");
		}
		//
		// if we contain the whole message as well, check the hash of that.
		//
		if ((block[0] & 0x20) == 0) {
			fullMessage = true;
			recoveredMessage = new byte[off - mStart];
			JavaSystem.Arraycopy(block, mStart, recoveredMessage, 0, recoveredMessage.Length);
		}
		else {
			fullMessage = false;
			recoveredMessage = new byte[off - mStart];
			JavaSystem.Arraycopy(block, mStart, recoveredMessage, 0, recoveredMessage.Length);
		}
		preSig = signature;
		preBlock = block;
		digest.BlockUpdate(recoveredMessage, 0, recoveredMessage.Length);
		messageLength = recoveredMessage.Length;
		JavaSystem.Arraycopy(recoveredMessage, 0, mBuf, 0, recoveredMessage.Length);
	}

	/*
	 * update the internal digest with the byte b
	 */
	public virtual void Update(byte b) {
		digest.Update(b);
		if (messageLength < mBuf.Length) {
			mBuf[messageLength] = b;
		}
		messageLength++;
	}

	/*
	 * update the internal digest with the byte array in
	 */
	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		while (len > 0 && messageLength < mBuf.Length) {
			this.Update(@in[off]);
			off++;
			len--;
		}
		digest.BlockUpdate(@in, off, len);
		messageLength += len;
	}

	/*
	 * reset the internal state
	 */
	public virtual void Reset() {
		digest.Reset();
		messageLength = 0;
		ClearBlock(mBuf);
		if (recoveredMessage != null) {
			ClearBlock(recoveredMessage);
		}
		recoveredMessage = null;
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
		int t = 0;
		int delta = 0;
		if (trailer == IsoTrailers.TRAILER_IMPLICIT) {
			t = 8;
			delta = block.Length - digSize - 1;
			digest.DoFinal(block, delta);
			block[block.Length - 1] = unchecked((byte)IsoTrailers.TRAILER_IMPLICIT);
		}
		else {
			t = 16;
			delta = block.Length - digSize - 2;
			digest.DoFinal(block, delta);
			block[block.Length - 2] = (byte)(trailer >>> 8);
			block[block.Length - 1] = (byte)trailer;
		}
		byte header = 0;
		int x = (digSize + messageLength) * 8 + t + 4 - keyBits;
		if (x > 0) {
			int mR = messageLength - ((x + 7) / 8);
			header = 0x60;
			delta -= mR;
			JavaSystem.Arraycopy(mBuf, 0, block, delta, mR);
			recoveredMessage = new byte[mR];
		}
		else {
			header = 0x40;
			delta -= messageLength;
			JavaSystem.Arraycopy(mBuf, 0, block, delta, messageLength);
			recoveredMessage = new byte[messageLength];
		}
		if ((delta - 1) > 0) {
			for (int i = delta - 1; i != 0; i--) {
				block[i] = unchecked((byte)(0xbb));
			}
			block[delta - 1] ^= unchecked((byte)(0x01));
			block[0] = unchecked((byte)(0x0b));
			block[0] |= header;
		}
		else {
			block[0] = unchecked((byte)(0x0a));
			block[0] |= header;
		}
		byte[] b = cipher.ProcessBlock(block, 0, block.Length);
		fullMessage = (header & 0x20) == 0;
		JavaSystem.Arraycopy(mBuf, 0, recoveredMessage, 0, recoveredMessage.Length);
		messageLength = 0;
		ClearBlock(mBuf);
		ClearBlock(block);
		return b;
	}

	/*
	 * return true if the signature represents a ISO9796-2 signature
	 * for the passed in message.
	 */
	public virtual bool VerifySignature(byte[] signature) {
		byte[] block = null;
		if (preSig == null) {
			try {
				block = cipher.ProcessBlock(signature, 0, signature.Length);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				return ReturnFalse(null);
			}
		}
		else {
			if (!Arrays.AreEqual(preSig, signature)) {
				throw new System.InvalidOperationException("updateWithRecoveredMessage called on different signature");
			}
			block = preBlock;
			preSig = null;
			preBlock = null;
		}
		// a recovered block shorter than the header/trailer bytes read below is malformed
		if (block.Length < 2) {
			return ReturnFalse(block);
		}
		if (((block[0] & 0xC0) ^ 0x40) != 0) {
			return ReturnFalse(block);
		}
		if (((block[block.Length - 1] & 0xF) ^ 0xC) != 0) {
			return ReturnFalse(block);
		}
		int delta = 0;
		if (((block[block.Length - 1] & 0xFF) ^ 0xBC) == 0) {
			delta = 1;
		}
		else {
			int sigTrail = ((block[block.Length - 2] & 0xFF) << 8) | (block[block.Length - 1] & 0xFF);
			int? trailerObj = IsoTrailers.GetTrailer(digest);
			if (trailerObj != null) {
				int trailer = trailerObj.IntValue();
				if (sigTrail != trailer) {
					if (!(trailer == IsoTrailers.TRAILER_SHA512_256 && sigTrail == 0x40CC)) {
						ReturnFalse(block);
						throw new System.InvalidOperationException("signer initialised with wrong digest for trailer " + sigTrail);
					}
				}
			}
			else {
				ReturnFalse(block);
				throw new System.ArgumentException("unrecognised hash in signature");
			}
			delta = 2;
		}
		//
		// find out how much padding we've got
		//
		int mStart = 0;
		for (mStart = 0; mStart != block.Length; mStart++) {
			if (((block[mStart] & 0x0f) ^ 0x0a) == 0) {
				break;
			}
		}
		mStart++;
		//
		// check the hashes
		//
		byte[] hash = new byte[digest.GetDigestSize()];
		int off = block.Length - delta - hash.Length;
		//
		// there must be at least one byte of message string
		//
		if ((off - mStart) <= 0) {
			return ReturnFalse(block);
		}
		//
		// if we contain the whole message as well, check the hash of that.
		//
		if ((block[0] & 0x20) == 0) {
			fullMessage = true;
			// check right number of bytes passed in.
			if (messageLength > off - mStart) {
				return ReturnFalse(block);
			}
			digest.Reset();
			digest.BlockUpdate(block, mStart, off - mStart);
			digest.DoFinal(hash, 0);
			bool isOkay = true;
			for (int i = 0; i != hash.Length; i++) {
				block[off + i] ^= hash[i];
				if (block[off + i] != 0) {
					isOkay = false;
				}
			}
			if (!isOkay) {
				return ReturnFalse(block);
			}
			recoveredMessage = new byte[off - mStart];
			JavaSystem.Arraycopy(block, mStart, recoveredMessage, 0, recoveredMessage.Length);
		}
		else {
			fullMessage = false;
			digest.DoFinal(hash, 0);
			bool isOkay = true;
			for (int i = 0; i != hash.Length; i++) {
				block[off + i] ^= hash[i];
				if (block[off + i] != 0) {
					isOkay = false;
				}
			}
			if (!isOkay) {
				return ReturnFalse(block);
			}
			recoveredMessage = new byte[off - mStart];
			JavaSystem.Arraycopy(block, mStart, recoveredMessage, 0, recoveredMessage.Length);
		}
		//
		// if they've input a message check what we've recovered against
		// what was input.
		//
		if (messageLength != 0) {
			if (!IsSameAs(mBuf, recoveredMessage)) {
				return ReturnFalse(block);
			}
		}
		ClearBlock(mBuf);
		ClearBlock(block);
		messageLength = 0;
		return true;
	}

	private bool ReturnFalse(byte[] block) {
		digest.Reset();
		messageLength = 0;
		ClearBlock(mBuf);
		if (block != null) {
			ClearBlock(block);
		}
		return false;
	}

	/*
	 * Return true if the full message was recoveredMessage.
	 *
	 * @return true on full message recovery, false otherwise.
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
}
