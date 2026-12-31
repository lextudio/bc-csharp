namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using HkdfParameters = Org.BouncyCastle.Crypto.Parameters.HkdfParameters;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>
/// HMAC-based Extract-and-Expand Key Derivation Function (HKDF) implemented
/// according to IETF RFC 5869, May 2010 as specified by H. Krawczyk, IBM
/// Research &amp; P. Eronen, Nokia. It uses a HMac internally to compute de OKM
/// (output keying material) and is likely to have better security properties
/// than KDF's based on just a hash function.
/// </summary>
public partial class HkdfBytesGenerator : IDerivationFunction {
	private HMac hMacHash;

	private int hashLen;

	private byte[] info;

	private byte[] currentT;

	private int generatedBytes;

	/// <summary>Creates a HKDFBytesGenerator based on the given hash function.</summary>
	/// <param name="hash">the digest to be used as the source of generatedBytes bytes</param>
	public HkdfBytesGenerator(IDigest hash) {
		this.hMacHash = new HMac(hash);
		this.hashLen = hash.GetDigestSize();
	}

	public virtual void Init(IDerivationParameters param) {
		if (!(param is HkdfParameters)) {
			throw new System.ArgumentException("HKDF parameters required for HKDFBytesGenerator");
		}
		HkdfParameters @params = (HkdfParameters)param;
		if (@params.SkipExtract) {
			// use IKM directly as PRK
			hMacHash.Init(new KeyParameter(@params.Ikm));
		}
		else {
			hMacHash.Init(new KeyParameter(ExtractPRK(@params.Salt, @params.Ikm)));
		}
		info = @params.Info;
		generatedBytes = 0;
		currentT = new byte[hashLen];
	}

	/// <summary>Performs the extract part of the key derivation function.</summary>
	/// <param name="salt">the salt to use</param>
	/// <param name="ikm">the input keying material</param>
	/// <returns>the PRK as KeyParameter</returns>
	public virtual byte[] ExtractPRK(byte[] salt, byte[] ikm) {
		if (salt == null) {
			// RFC 5869 sec. 2.2: when no salt is provided it defaults to HashLen zero octets,
			// where HashLen is the hash output length. hashLen is exactly that length
			// (hash.getDigestSize()), which for an HMac also equals its getMacSize().
			hMacHash.Init(new KeyParameter(new byte[hashLen]));
		}
		else {
			hMacHash.Init(new KeyParameter(salt));
		}
		hMacHash.BlockUpdate(ikm, 0, ikm.Length);
		byte[] prk = new byte[hashLen];
		hMacHash.DoFinal(prk, 0);
		return prk;
	}

	/// <summary>
	/// Performs the expand part of the key derivation function, using currentT
	/// as input and output buffer.
	/// </summary>
	/// <exception cref="DataLengthException">
	/// if the total number of bytes generated is larger than the one
	/// specified by RFC 5869 (255 * HashLen)
	/// </exception>
	private void ExpandNext() {
		int n = generatedBytes / hashLen + 1;
		if (n >= 256) {
			throw new DataLengthException("HKDF cannot generate more than 255 blocks of HashLen size");
		}
		// special case for T(0): T(0) is empty, so no update
		if (generatedBytes != 0) {
			hMacHash.BlockUpdate(currentT, 0, hashLen);
		}
		hMacHash.BlockUpdate(info, 0, info.Length);
		hMacHash.Update((byte)n);
		hMacHash.DoFinal(currentT, 0);
	}

	public virtual IDigest Digest {
		get {
			return hMacHash.UnderlyingDigest;
		}
	}

	public virtual int GenerateBytes(byte[] @out, int outOff, int len) {
		if (generatedBytes + len > 255 * hashLen) {
			throw new DataLengthException("HKDF may only be used for 255 * HashLen bytes of output");
		}
		if (generatedBytes % hashLen == 0) {
			ExpandNext();
		}
		// copy what is left in the currentT (1..hash
		int toGenerate = len;
		int posInT = generatedBytes % hashLen;
		int leftInT = hashLen - generatedBytes % hashLen;
		int toCopy = JavaMath.Min(leftInT, toGenerate);
		JavaSystem.Arraycopy(currentT, posInT, @out, outOff, toCopy);
		generatedBytes += toCopy;
		toGenerate -= toCopy;
		outOff += toCopy;
		while (toGenerate > 0) {
			ExpandNext();
			toCopy = JavaMath.Min(hashLen, toGenerate);
			JavaSystem.Arraycopy(currentT, 0, @out, outOff, toCopy);
			generatedBytes += toCopy;
			toGenerate -= toCopy;
			outOff += toCopy;
		}
		return len;
	}
}
