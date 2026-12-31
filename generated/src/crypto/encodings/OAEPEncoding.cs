namespace Org.BouncyCastle.Crypto.Encodings;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DigestFactory = Org.BouncyCastle.Crypto.Utilities.DigestFactory;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Optimal Asymmetric Encryption Padding (OAEP) - see PKCS 1 V 2.</summary>
public partial class OaepEncoding : IAsymmetricBlockCipher {
	private static int GetMGF1NoMemoLimit(IDigest d) {
		if (d is IMemoable && d is IExtendedDigest) {
			return ((IExtendedDigest)d).ByteLength - 1;
		}
		return Integer.MAX_VALUE;
	}

	private readonly IAsymmetricBlockCipher engine;

	private readonly IDigest mgf1Hash;

	private readonly int mgf1NoMemoLimit;

	private readonly byte[] defHash;

	private SecureRandom random;

	private bool forEncryption;

	public OaepEncoding(IAsymmetricBlockCipher cipher) : this(cipher, DigestFactory.CreateSHA1(), null) {
	}

	public OaepEncoding(IAsymmetricBlockCipher cipher, IDigest hash) : this(cipher, hash, null) {
	}

	public OaepEncoding(IAsymmetricBlockCipher cipher, IDigest hash, byte[] encodingParams) : this(cipher, hash, hash, encodingParams) {
	}

	public OaepEncoding(IAsymmetricBlockCipher cipher, IDigest hash, IDigest mgf1Hash, byte[] encodingParams) {
		this.engine = cipher;
		this.mgf1Hash = mgf1Hash;
		this.mgf1NoMemoLimit = GetMGF1NoMemoLimit(mgf1Hash);
		this.defHash = new byte[hash.GetDigestSize()];
		hash.Reset();
		if (encodingParams != null) {
			hash.BlockUpdate(encodingParams, 0, encodingParams.Length);
		}
		hash.DoFinal(defHash, 0);
	}

	public virtual IAsymmetricBlockCipher UnderlyingCipher {
		get {
			return engine;
		}
	}

	public virtual void Init(bool forEncryption, ICipherParameters param) {
		SecureRandom initRandom = null;
		if (param is ParametersWithRandom) {
			ParametersWithRandom rParam = (ParametersWithRandom)param;
			initRandom = rParam.Random;
		}
		this.random = forEncryption ? CryptoServicesRegistrar.GetSecureRandom(initRandom) : null;
		this.forEncryption = forEncryption;
		engine.Init(forEncryption, param);
	}

	public virtual int InputBlockSize {
		get {
			int baseBlockSize = engine.InputBlockSize;
			if (forEncryption) {
				return baseBlockSize - 1 - 2 * defHash.Length;
			}
			else {
				return baseBlockSize;
			}
		}
	}

	public virtual int OutputBlockSize {
		get {
			int baseBlockSize = engine.OutputBlockSize;
			if (forEncryption) {
				return baseBlockSize;
			}
			else {
				return baseBlockSize - 1 - 2 * defHash.Length;
			}
		}
	}

	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		if (forEncryption) {
			return EncodeBlock(@in, inOff, inLen);
		}
		else {
			return DecodeBlock(@in, inOff, inLen);
		}
	}

	public virtual byte[] EncodeBlock(byte[] @in, int inOff, int inLen) {
		int inputBlockSize = InputBlockSize;
		if (inLen > inputBlockSize) {
			throw new DataLengthException("input data too long");
		}
		byte[] block = new byte[inputBlockSize + 1 + 2 * defHash.Length];
		//
		// copy in the message
		//
		JavaSystem.Arraycopy(@in, inOff, block, block.Length - inLen, inLen);
		//
		// add sentinel
		//
		block[block.Length - inLen - 1] = 0x01;
		//
		// as the block is already zeroed - there's no need to add PS (the >= 0 pad of 0)
		//
		//
		// add the hash of the encoding params.
		//
		JavaSystem.Arraycopy(defHash, 0, block, defHash.Length, defHash.Length);
		//
		// generate the seed.
		//
		byte[] seed = new byte[defHash.Length];
		random.NextBytes(seed);
		JavaSystem.Arraycopy(seed, 0, block, 0, defHash.Length);
		mgf1Hash.Reset();
		//
		// mask the message block.
		//
		MaskGeneratorFunction1(seed, 0, seed.Length, block, defHash.Length, block.Length - defHash.Length);
		//
		// mask the seed.
		//
		MaskGeneratorFunction1(block, defHash.Length, block.Length - defHash.Length, block, 0, defHash.Length);
		return engine.ProcessBlock(block, 0, block.Length);
	}

	/// <exception cref="InvalidCipherTextException">
	/// if the decrypted block turns out to
	/// be badly formatted.
	/// </exception>
	public virtual byte[] DecodeBlock(byte[] @in, int inOff, int inLen) {
		// i.e. wrong when block.length < (2 * defHash.length) + 1
		int wrongMask = OutputBlockSize >> 31;
		//
		// as we may have zeros in our leading bytes for the block we produced
		// on encryption, we need to make sure our decrypted block comes back
		// the same size.
		//
		byte[] block = new byte[engine.OutputBlockSize];
		{
			byte[] data = engine.ProcessBlock(@in, inOff, inLen);
			wrongMask |= (block.Length - data.Length) >> 31;
			int copyLen = JavaMath.Min(block.Length, data.Length);
			JavaSystem.Arraycopy(data, 0, block, block.Length - copyLen, copyLen);
			Arrays.Fill(data, unchecked((byte)(0)));
		}
		mgf1Hash.Reset();
		//
		// unmask the seed.
		//
		MaskGeneratorFunction1(block, defHash.Length, block.Length - defHash.Length, block, 0, defHash.Length);
		//
		// unmask the message block.
		//
		MaskGeneratorFunction1(block, 0, defHash.Length, block, defHash.Length, block.Length - defHash.Length);
		//
		// check the hash of the encoding params.
		// long check to try to avoid this been a source of a timing attack.
		//
		for (int i = 0; i != defHash.Length; i++) {
			wrongMask |= (sbyte)defHash[i] ^ (sbyte)block[defHash.Length + i];
		}
		//
		// find the data block
		//
		int start = -1;
		for (int index = 2 * defHash.Length; index != block.Length; index++) {
			int octet = block[index] & 0xFF;
			// i.e. mask will be 0xFFFFFFFF if octet is non-zero and start is (still) negative, else 0.
			int shouldSetMask = (-octet & start) >> 31;
			start += index & shouldSetMask;
		}
		wrongMask |= start >> 31;
		++start;
		wrongMask |= (sbyte)block[start] ^ 1;
		if (wrongMask != 0) {
			Arrays.Fill(block, unchecked((byte)(0)));
			throw new InvalidCipherTextException("data wrong");
		}
		++start;
		//
		// extract the data block
		//
		byte[] output = new byte[block.Length - start];
		JavaSystem.Arraycopy(block, start, output, 0, output.Length);
		Arrays.Fill(block, unchecked((byte)(0)));
		return output;
	}

	/// <summary>mask generator function, as described in PKCS1v2.</summary>
	private void MaskGeneratorFunction1(byte[] z, int zOff, int zLen, byte[] mask, int maskOff, int maskLen) {
		int digestSize = mgf1Hash.GetDigestSize();
		byte[] hash = new byte[digestSize];
		byte[] C = new byte[4];
		int counter = 0;
		int maskEnd = maskOff + maskLen;
		int maskLimit = maskEnd - digestSize;
		int maskPos = maskOff;
		mgf1Hash.BlockUpdate(z, zOff, zLen);
		if (zLen > mgf1NoMemoLimit) {
			IMemoable memoable = (IMemoable)mgf1Hash;
			IMemoable memo = memoable.Copy();
			while (maskPos < maskLimit) {
				Pack.IntToBigEndian(counter++, C, 0);
				mgf1Hash.BlockUpdate(C, 0, C.Length);
				mgf1Hash.DoFinal(hash, 0);
				memoable.Reset(memo);
				Bytes.XorTo(digestSize, hash, 0, mask, maskPos);
				maskPos += digestSize;
			}
		}
		else {
			while (maskPos < maskLimit) {
				Pack.IntToBigEndian(counter++, C, 0);
				mgf1Hash.BlockUpdate(C, 0, C.Length);
				mgf1Hash.DoFinal(hash, 0);
				mgf1Hash.BlockUpdate(z, zOff, zLen);
				Bytes.XorTo(digestSize, hash, 0, mask, maskPos);
				maskPos += digestSize;
			}
		}
		Pack.IntToBigEndian(counter, C, 0);
		mgf1Hash.BlockUpdate(C, 0, C.Length);
		mgf1Hash.DoFinal(hash, 0);
		Bytes.XorTo(maskEnd - maskPos, hash, 0, mask, maskPos);
	}
}
