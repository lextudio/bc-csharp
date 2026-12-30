namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;

/*
 * X9.31-1998 - signing using a hash.
 * <p>
 * The message digest hash, H, is encapsulated to form a byte string as follows
 * <pre>
 * EB = 06 || PS || 0xBA || H || TRAILER
 * </pre>
 * where PS is a string of bytes all of value 0xBB of length such that |EB|=|n|, and TRAILER is the ISO/IEC 10118 part number† for the digest. The byte string, EB, is converted to an integer value, the message representative, f.
 */
public partial class X931Signer : ISigner {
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

	/* @deprecated use ISOTrailers */
	public const int TRAILER_SHA224 = 0x38CC;

	private IDigest digest;

	private IAsymmetricBlockCipher cipher;

	private RsaKeyParameters kParam;

	private int trailer;

	private int keyBits;

	private byte[] block;

	/*
	 * Generate a signer with either implicit or explicit trailers for X9.31
	 *
	 * @param cipher base cipher to use for signature creation/verification
	 * @param digest digest to use.
	 * @param implicit whether or not the trailer is implicit or gives the hash.
	 */
	public X931Signer(IAsymmetricBlockCipher cipher, IDigest digest, bool @implicit) {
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
	public X931Signer(IAsymmetricBlockCipher cipher, IDigest digest) : this(cipher, digest, false) {
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		kParam = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<RsaKeyParameters>(param);
		cipher.Init(forSigning, kParam);
		keyBits = kParam.Modulus.BitLength();
		block = new byte[(keyBits + 7) / 8];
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
		digest.Update(b);
	}

	/*
	 * update the internal digest with the byte array in
	 */
	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		digest.BlockUpdate(@in, off, len);
	}

	/*
	 * reset the internal state
	 */
	public virtual void Reset() {
		digest.Reset();
	}

	/*
	 * generate a signature for the loaded message using the key we were
	 * initialised with.
	 */
	public virtual byte[] GenerateSignature() {
		CreateSignatureBlock(trailer);
		BigInteger t = new BigInteger(1, cipher.ProcessBlock(block, 0, block.Length));
		ClearBlock(block);
		t = t.Min(kParam.Modulus.Subtract(t));
		int size = BigIntegers.GetUnsignedByteLength(kParam.Modulus);
		return BigIntegers.AsUnsignedByteArray(size, t);
	}

	private void CreateSignatureBlock(int trailer) {
		int digSize = digest.GetDigestSize();
		int delta;
		if (trailer == IsoTrailers.TRAILER_IMPLICIT) {
			delta = block.Length - digSize - 1;
			digest.DoFinal(block, delta);
			block[block.Length - 1] = unchecked((byte)IsoTrailers.TRAILER_IMPLICIT);
		}
		else {
			delta = block.Length - digSize - 2;
			digest.DoFinal(block, delta);
			block[block.Length - 2] = (byte)(trailer >>> 8);
			block[block.Length - 1] = (byte)trailer;
		}
		block[0] = 0x6b;
		for (int i = delta - 2; i != 0; i--) {
			block[i] = unchecked((byte)(0xbb));
		}
		block[delta - 1] = unchecked((byte)(0xba));
	}

	/*
	 * return true if the signature represents a X9.31 signature
	 * for the passed in message.
	 */
	public virtual bool VerifySignature(byte[] signature) {
		try {
			block = cipher.ProcessBlock(signature, 0, signature.Length);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			Reset();
			return false;
		}
		BigInteger t = new BigInteger(1, block);
		BigInteger f;
		if ((t.IntValue() & 15) == 12) {
			f = t;
		}
		else {
			t = kParam.Modulus.Subtract(t);
			if ((t.IntValue() & 15) == 12) {
				f = t;
			}
			else {
				Reset();
				return false;
			}
		}
		CreateSignatureBlock(trailer);
		byte[] fBlock = BigIntegers.AsUnsignedByteArray(block.Length, f);
		bool rv = Arrays.ConstantTimeAreEqual(block, fBlock);
		// check for old NIST tool value
		if (trailer == IsoTrailers.TRAILER_SHA512_256 && !rv) {
			block[block.Length - 2] = unchecked((byte)(0x40));
			// old NIST CAVP tool value
			rv = Arrays.ConstantTimeAreEqual(block, fBlock);
		}
		ClearBlock(block);
		ClearBlock(fBlock);
		return rv;
	}
}
