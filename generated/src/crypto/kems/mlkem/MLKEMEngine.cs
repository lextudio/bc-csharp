namespace Org.BouncyCastle.Crypto.Kems.MLKem;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

public partial class MLKemEngine {
	public const int SymBytes = 32;

	// Number of bytes for Hashes and Seeds
	public const int SeedBytes = SymBytes * 2;

	private readonly MLKemIndCpa m_indCpa;

	// constant parameters
	internal const int N = 256;

	internal const int Q = 3329;

	internal const int SharedSecretBytes = 32;

	// Number of Bytes for Shared Secret
	internal const int PolyBytes = 384;

	internal const int Eta2 = 2;

	private readonly int K_;

	private readonly int PolyVecBytes_;

	private readonly int PolyCompressedBytes_;

	private readonly int PolyVecCompressedBytes_;

	private readonly int Eta1_;

	private readonly int IndCpaPublicKeyBytes_;

	private readonly int IndCpaSecretKeyBytes_;

	private readonly int SecretKeyBytes_;

	private readonly int CipherTextBytes_;

	private static readonly MLKemEngine[] engines = new MLKemEngine[] { new MLKemEngine(MLKemParameters.ml_kem_512.GetK()), new MLKemEngine(MLKemParameters.ml_kem_768.GetK()), new MLKemEngine(MLKemParameters.ml_kem_1024.GetK()) };

	public static MLKemEngine GetInstance(MLKemParameters mlkemParameters) {
		return engines[mlkemParameters.GetK() - 2];
	}

	private MLKemEngine(int k) {
		this.K_ = k;
		switch (k) {
		case 2:
			Eta1_ = 3;
			PolyCompressedBytes_ = 128;
			PolyVecCompressedBytes_ = k * 320;
			break;
		case 3:
			Eta1_ = 2;
			PolyCompressedBytes_ = 128;
			PolyVecCompressedBytes_ = k * 320;
			break;
		case 4:
			Eta1_ = 2;
			PolyCompressedBytes_ = 160;
			PolyVecCompressedBytes_ = k * 352;
			break;
		default:
			throw new System.ArgumentException("K: " + k + " is not supported for ML-KEM");
		}
		this.PolyVecBytes_ = k * PolyBytes;
		this.IndCpaPublicKeyBytes_ = PolyVecBytes_ + SymBytes;
		this.IndCpaSecretKeyBytes_ = PolyVecBytes_;
		this.CipherTextBytes_ = PolyVecCompressedBytes_ + PolyCompressedBytes_;
		this.SecretKeyBytes_ = IndCpaSecretKeyBytes_ + IndCpaPublicKeyBytes_ + 2 * SymBytes;
		this.m_indCpa = new MLKemIndCpa(this);
	}

	public virtual int CipherTextBytes {
		get {
			return CipherTextBytes_;
		}
	}

	internal virtual int SecretKeyBytes {
		get {
			return SecretKeyBytes_;
		}
	}

	public virtual int IndCpaPublicKeyBytes {
		get {
			return IndCpaPublicKeyBytes_;
		}
	}

	public virtual int IndCpaSecretKeyBytes {
		get {
			return IndCpaSecretKeyBytes_;
		}
	}

	internal virtual int PublicKeyBytes {
		get {
			return IndCpaPublicKeyBytes;
		}
	}

	internal virtual int PolyCompressedBytes {
		get {
			return PolyCompressedBytes_;
		}
	}

	internal virtual int K {
		get {
			return K_;
		}
	}

	public virtual int PolyVecBytes {
		get {
			return PolyVecBytes_;
		}
	}

	internal virtual int PolyVecCompressedBytes {
		get {
			return PolyVecCompressedBytes_;
		}
	}

	internal virtual int Eta1 {
		get {
			return Eta1_;
		}
	}

	public virtual bool CheckModulus(byte[] t) {
		return PolyVec.CheckModulus(this, t) < 0;
	}

	public virtual bool CheckPrivateKey(byte[] encoding) {
		int k = K;
		int k384 = k * 384;
		int k768 = k * 768;
		if ((k768 + 96) != encoding.Length) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		byte[] kH = new byte[SymBytes];
		Hash_H(encoding, k384, k384 + 32, kH, 0);
		return Arrays.ConstantTimeAreEqual(SymBytes, kH, 0, encoding, k768 + 32);
	}

	public virtual byte[][] GenerateKemKeyPair(SecureRandom random) {
		byte[] d = new byte[SymBytes];
		byte[] z = new byte[SymBytes];
		random.NextBytes(d);
		random.NextBytes(z);
		byte[][] keyPair = GenerateKemKeyPairInternal(d, z);
		// the key pair holds z, but only a copy of d
		Arrays.Clear(d);
		return keyPair;
	}

	//Internal functions are deterministic. No randomness is sampled inside them
	public virtual byte[][] GenerateKemKeyPairInternal(byte[] d, byte[] z) {
		byte[][] indCpaKeyPair = m_indCpa.GenerateKeyPair(d);
		byte[] s = new byte[IndCpaSecretKeyBytes_];
		JavaSystem.Arraycopy(indCpaKeyPair[1], 0, s, 0, IndCpaSecretKeyBytes_);
		Arrays.Clear(indCpaKeyPair[1]);
		byte[] hashedPublicKey = new byte[32];
		Hash_H(indCpaKeyPair[0], 0, indCpaKeyPair[0].Length, hashedPublicKey, 0);
		byte[] outputPublicKey = new byte[IndCpaPublicKeyBytes_];
		JavaSystem.Arraycopy(indCpaKeyPair[0], 0, outputPublicKey, 0, IndCpaPublicKeyBytes_);
		return new byte[][] { Arrays.CopyOfRange(outputPublicKey, 0, outputPublicKey.Length - 32), Arrays.CopyOfRange(outputPublicKey, outputPublicKey.Length - 32, outputPublicKey.Length), s, hashedPublicKey, z, Arrays.Concatenate(d, z) };
	}

	internal static void Hash_G(byte[] input, byte[] output) {
		ImplDigest(new Sha3Digest(512, CryptoServicePurpose.INTERNAL), input, 0, input.Length, output, 0);
	}

	private static void Hash_H(byte[] inBuf, int inOff, int inLen, byte[] outBuf, int outOff) {
		ImplDigest(new Sha3Digest(256, CryptoServicePurpose.INTERNAL), inBuf, inOff, inLen, outBuf, outOff);
	}

	private static void ImplDigest(Sha3Digest digest, byte[] inBuf, int inOff, int inLen, byte[] outBuf, int outOff) {
		digest.BlockUpdate(inBuf, inOff, inLen);
		digest.DoFinal(outBuf, outOff);
	}

	public virtual byte[][] KemEncrypt(MLKemPublicKeyParameters publicKey, byte[] randBytes) {
		byte[] encapKey = publicKey.GetEncoded();
		byte[] buf = new byte[2 * SymBytes];
		byte[] kr = new byte[2 * SymBytes];
		JavaSystem.Arraycopy(randBytes, 0, buf, 0, SymBytes);
		// SHA3-256 Public Key
		Hash_H(encapKey, 0, encapKey.Length, buf, SymBytes);
		// SHA3-512( RandBytes || SHA3-256(PublicKey) ) (FIPS 203 Algorithm 17)
		Hash_G(buf, kr);
		// IndCpa Encryption
		byte[] outputCipherText = m_indCpa.Encrypt(encapKey, 0, buf, 0, kr, SymBytes);
		byte[] outputSharedSecret = new byte[SharedSecretBytes];
		JavaSystem.Arraycopy(kr, 0, outputSharedSecret, 0, outputSharedSecret.Length);
		// buf holds the message and kr the randomness of the encryption
		Arrays.Clear(buf);
		Arrays.Clear(kr);
		byte[][] outBuf = new byte[2][];
		outBuf[0] = outputSharedSecret;
		outBuf[1] = outputCipherText;
		return outBuf;
	}

	public virtual byte[] KemDecrypt(MLKemPrivateKeyParameters privateKey, byte[] cipherText) {
		byte[] decapKey = privateKey.GetEncoded();
		byte[] buf = new byte[2 * SymBytes];
		m_indCpa.Decrypt(decapKey, cipherText, buf);
		JavaSystem.Arraycopy(decapKey, SecretKeyBytes_ - 2 * SymBytes, buf, SymBytes, SymBytes);
		byte[] kr = new byte[2 * SymBytes];
		Hash_G(buf, kr);
		int pkOff = IndCpaSecretKeyBytes_;
		byte[] cmp = m_indCpa.Encrypt(decapKey, pkOff, buf, 0, kr, SymBytes);
		int fail = ConstantTimeZeroOnEqual(cipherText, cmp);
		// if ciphertexts do not match, "implicitly reject"
		{
			byte[] implicit_rejection = new byte[SharedSecretBytes];
			// J(z||c)
			ShakeDigest xof = new ShakeDigest(256, CryptoServicePurpose.INTERNAL);
			xof.BlockUpdate(decapKey, SecretKeyBytes_ - SymBytes, SymBytes);
			xof.BlockUpdate(cipherText, 0, CipherTextBytes_);
			xof.OutputFinal(implicit_rejection, 0, SharedSecretBytes);
			CMov(kr, implicit_rejection, SharedSecretBytes, fail);
			Arrays.Clear(implicit_rejection);
		}
		byte[] sharedSecret = Arrays.CopyOfRange(kr, 0, SharedSecretBytes);
		// decapKey is a copy of the private key, buf holds the decrypted message, kr the shared secret and the
		// randomness of the encryption, and cmp the encryption of the decrypted message, which differs from the
		// cipher text when it is rejected
		Arrays.Clear(decapKey);
		Arrays.Clear(buf);
		Arrays.Clear(kr);
		Arrays.Clear(cmp);
		return sharedSecret;
	}

	private void CMov(byte[] r, byte[] x, int xlen, int fail) {
		int mask = (0 - fail) >> 24;
		for (int i = 0; i != xlen; i++) {
			r[i] = (byte)(((sbyte)x[i] & mask) | ((sbyte)r[i] & ~mask));
		}
	}

	private int ConstantTimeZeroOnEqual(byte[] input, byte[] expected) {
		int result = expected.Length ^ input.Length;
		for (int i = 0; i != expected.Length; i++) {
			result |= (sbyte)input[i] ^ (sbyte)expected[i];
		}
		return result & 0xff;
	}
}
