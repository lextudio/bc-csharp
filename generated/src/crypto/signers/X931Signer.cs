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

/// <summary>X9.31-1998 - signing using a hash.</summary>
/// <remarks>
/// The message digest hash, H, is encapsulated to form a byte string as follows
/// <code>
/// EB = 06 || PS || 0xBA || H || TRAILER
/// </code>
/// where PS is a string of bytes all of value 0xBB of length such that |EB|=|n|, and TRAILER is the ISO/IEC 10118 part number† for the digest. The byte string, EB, is converted to an integer value, the message representative, f.
/// </remarks>
public partial class X931Signer : ISigner {
	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_IMPLICIT = 0xBC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_RIPEMD160 = 0x31CC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_RIPEMD128 = 0x32CC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_SHA1 = 0x33CC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_SHA256 = 0x34CC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_SHA512 = 0x35CC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_SHA384 = 0x36CC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TRAILER_WHIRLPOOL = 0x37CC;

	/// <remarks>Deprecated. use ISOTrailers</remarks>
	public const int TrailerSha224 = 0x38CC;

	private IDigest digest;

	private IAsymmetricBlockCipher cipher;

	private RsaKeyParameters kParam;

	private int trailer;

	private int keyBits;

	private byte[] block;

	/// <summary>Generate a signer with either implicit or explicit trailers for X9.31</summary>
	/// <param name="cipher">base cipher to use for signature creation/verification</param>
	/// <param name="digest">digest to use.</param>
	/// <param name="implicit">whether or not the trailer is implicit or gives the hash.</param>
	public X931Signer(IAsymmetricBlockCipher cipher, IDigest digest, bool @implicit) {
		this.cipher = cipher;
		this.digest = digest;
		if (@implicit) {
			trailer = IsoTrailers.TrailerImplicit;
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

	/// <summary>Constructor for a signer with an explicit digest trailer.</summary>
	/// <param name="cipher">cipher to use.</param>
	/// <param name="digest">digest to sign with.</param>
	public X931Signer(IAsymmetricBlockCipher cipher, IDigest digest) : this(cipher, digest, false) {
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		kParam = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<RsaKeyParameters>(param);
		cipher.Init(forSigning, kParam);
		keyBits = kParam.Modulus.BitLength();
		block = new byte[(keyBits + 7) / 8];
		Reset();
	}

	/// <summary>clear possible sensitive data</summary>
	private void ClearBlock(byte[] block) {
		for (int i = 0; i != block.Length; i++) {
			block[i] = 0;
		}
	}

	/// <summary>update the internal digest with the byte b</summary>
	public virtual void Update(byte b) {
		digest.Update(b);
	}

	/// <summary>update the internal digest with the byte array in</summary>
	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		digest.BlockUpdate(@in, off, len);
	}

	/// <summary>reset the internal state</summary>
	public virtual void Reset() {
		digest.Reset();
	}

	/// <summary>
	/// generate a signature for the loaded message using the key we were
	/// initialised with.
	/// </summary>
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
		if (trailer == IsoTrailers.TrailerImplicit) {
			delta = block.Length - digSize - 1;
			digest.DoFinal(block, delta);
			block[block.Length - 1] = unchecked((byte)IsoTrailers.TrailerImplicit);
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

	/// <summary>
	/// return true if the signature represents a X9.31 signature
	/// for the passed in message.
	/// </summary>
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
		if (trailer == IsoTrailers.TrailerSha512_256 && !rv) {
			block[block.Length - 2] = unchecked((byte)(0x40));
			// old NIST CAVP tool value
			rv = Arrays.ConstantTimeAreEqual(block, fBlock);
		}
		ClearBlock(block);
		ClearBlock(fBlock);
		return rv;
	}
}
