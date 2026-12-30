namespace Org.BouncyCastle.Crypto.Kems.MLKem;

using Sharpen;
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

	private readonly int K;

	private readonly int PolyVecBytes;

	private readonly int PolyCompressedBytes;

	private readonly int PolyVecCompressedBytes;

	private readonly int Eta1;

	private readonly int IndCpaPublicKeyBytes;

	private readonly int IndCpaSecretKeyBytes;

	private readonly int SecretKeyBytes;

	private readonly int CipherTextBytes;

	private static readonly MLKemEngine[] engines = new MLKemEngine[] { new MLKemEngine(MLKemParameters.ml_kem_512.GetK()), new MLKemEngine(MLKemParameters.ml_kem_768.GetK()), new MLKemEngine(MLKemParameters.ml_kem_1024.GetK()) };

	public static MLKemEngine GetInstance(MLKemParameters mlkemParameters) {
		return engines[mlkemParameters.GetK() - 2];
	}

	private MLKemEngine(int k) {
		this.K = k;
		switch (k) {
		case 2:
			Eta1 = 3;
			PolyCompressedBytes = 128;
			PolyVecCompressedBytes = k * 320;
			break;
		case 3:
			Eta1 = 2;
			PolyCompressedBytes = 128;
			PolyVecCompressedBytes = k * 320;
			break;
		case 4:
			Eta1 = 2;
			PolyCompressedBytes = 160;
			PolyVecCompressedBytes = k * 352;
			break;
		default:
			throw new System.ArgumentException("K: " + k + " is not supported for ML-KEM");
		}
		this.PolyVecBytes = k * PolyBytes;
		this.IndCpaPublicKeyBytes = PolyVecBytes + SymBytes;
		this.IndCpaSecretKeyBytes = PolyVecBytes;
		this.CipherTextBytes = PolyVecCompressedBytes + PolyCompressedBytes;
		this.SecretKeyBytes = IndCpaSecretKeyBytes + IndCpaPublicKeyBytes + 2 * SymBytes;
		this.m_indCpa = new MLKemIndCpa(this);
	}

	public virtual int GetCipherTextBytes() {
		return CipherTextBytes;
	}

	internal virtual int GetSecretKeyBytes() {
		return SecretKeyBytes;
	}

	public virtual int GetIndCpaPublicKeyBytes() {
		return IndCpaPublicKeyBytes;
	}

	public virtual int GetIndCpaSecretKeyBytes() {
		return IndCpaSecretKeyBytes;
	}

	internal virtual int PublicKeyBytes {
		get {
			return GetIndCpaPublicKeyBytes();
		}
	}

	internal virtual int GetPolyCompressedBytes() {
		return PolyCompressedBytes;
	}

	internal virtual int GetK() {
		return K;
	}

	public virtual int GetPolyVecBytes() {
		return PolyVecBytes;
	}

	internal virtual int GetPolyVecCompressedBytes() {
		return PolyVecCompressedBytes;
	}

	internal virtual int GetEta1() {
		return Eta1;
	}

	public virtual bool CheckModulus(byte[] t) {
		return PolyVec.CheckModulus(this, t) < 0;
	}

	public virtual bool CheckPrivateKey(byte[] encoding) {
		int k = GetK();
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
		byte[] s = new byte[IndCpaSecretKeyBytes];
		JavaSystem.Arraycopy(indCpaKeyPair[1], 0, s, 0, IndCpaSecretKeyBytes);
		Arrays.Clear(indCpaKeyPair[1]);
		byte[] hashedPublicKey = new byte[32];
		Hash_H(indCpaKeyPair[0], 0, indCpaKeyPair[0].Length, hashedPublicKey, 0);
		byte[] outputPublicKey = new byte[IndCpaPublicKeyBytes];
		JavaSystem.Arraycopy(indCpaKeyPair[0], 0, outputPublicKey, 0, IndCpaPublicKeyBytes);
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
		JavaSystem.Arraycopy(decapKey, SecretKeyBytes - 2 * SymBytes, buf, SymBytes, SymBytes);
		byte[] kr = new byte[2 * SymBytes];
		Hash_G(buf, kr);
		int pkOff = IndCpaSecretKeyBytes;
		byte[] cmp = m_indCpa.Encrypt(decapKey, pkOff, buf, 0, kr, SymBytes);
		int fail = ConstantTimeZeroOnEqual(cipherText, cmp);
		// if ciphertexts do not match, "implicitly reject"
		{
			byte[] implicit_rejection = new byte[SharedSecretBytes];
			// J(z||c)
			ShakeDigest xof = new ShakeDigest(256, CryptoServicePurpose.INTERNAL);
			xof.BlockUpdate(decapKey, SecretKeyBytes - SymBytes, SymBytes);
			xof.BlockUpdate(cipherText, 0, CipherTextBytes);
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
