namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CbcBlockCipher = Org.BouncyCastle.Crypto.Modes.CbcBlockCipher;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DigestFactory = Org.BouncyCastle.Crypto.Utilities.DigestFactory;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Wrap keys according to
///
/// RFC 3217.
/// </summary>
/// <remarks>
/// <para>
/// Note:
/// </para><list type="bullet">
/// <item><description>if you are using this to wrap triple-des keys you need to set the
/// parity bits on the key and, if it's a two-key triple-des key, pad it
/// yourself.
/// </description></item></list>
/// </remarks>
public partial class DesEdeWrapEngine : IWrapper {
	/// <summary>Field engine</summary>
	private CbcBlockCipher engine;

	/// <summary>Field param</summary>
	private KeyParameter param;

	/// <summary>Field paramPlusIV</summary>
	private ParametersWithIV paramPlusIV;

	/// <summary>Field iv</summary>
	private byte[] iv;

	/// <summary>Field forWrapping</summary>
	private bool forWrapping;

	/// <summary>Field IV2</summary>
	private static readonly byte[] IV2 = new byte[] { unchecked((byte)(0x4a)), unchecked((byte)(0xdd)), unchecked((byte)(0xa2)), unchecked((byte)(0x2c)), unchecked((byte)(0x79)), unchecked((byte)(0xe8)), unchecked((byte)(0x21)), unchecked((byte)(0x05)) };

	//
	// checksum digest
	//
	internal IDigest sha1 = DigestFactory.CreateSHA1();

	internal byte[] digest = new byte[20];

	/// <summary>Method init</summary>
	/// <param name="forWrapping">true if for wrapping, false otherwise.</param>
	/// <param name="param">necessary parameters, may include KeyParameter, ParametersWithRandom, and ParametersWithIV</param>
	public virtual void Init(bool forWrapping, ICipherParameters param) {
		this.forWrapping = forWrapping;
		this.engine = new CbcBlockCipher(new DesEdeEngine());
		SecureRandom sr;
		if (param is ParametersWithRandom) {
			ParametersWithRandom pr = (ParametersWithRandom)param;
			param = pr.Parameters;
			sr = pr.Random;
		}
		else {
			sr = CryptoServicesRegistrar.SecureRandom;
		}
		if (param is KeyParameter) {
			this.param = (KeyParameter)param;
			if (this.forWrapping) {
				// Hm, we have no IV but we want to wrap ?!?
				// well, then we have to create our own IV.
				this.iv = new byte[8];
				sr.NextBytes(iv);
				this.paramPlusIV = new ParametersWithIV(this.param, this.iv);
			}
		}
		else if (param is ParametersWithIV) {
			this.paramPlusIV = (ParametersWithIV)param;
			this.iv = this.paramPlusIV.IV;
			this.param = (KeyParameter)this.paramPlusIV.Parameters;
			if (this.forWrapping) {
				if ((this.iv == null) || (this.iv.Length != 8)) {
					throw new System.ArgumentException("IV is not 8 octets");
				}
			}
			else {
				throw new System.ArgumentException("You should not supply an IV for unwrapping");
			}
		}
	}

	/// <summary>Method getAlgorithmName</summary>
	/// <returns>the algorithm name "DESede".</returns>
	public virtual string AlgorithmName {
		get {
			return "DESede";
		}
	}

	/// <summary>Method wrap</summary>
	/// <param name="in">byte array containing the encoded key.</param>
	/// <param name="inOff">off set into in that the data starts at.</param>
	/// <param name="inLen">length of the data.</param>
	/// <returns>the wrapped bytes.</returns>
	public virtual byte[] Wrap(byte[] @in, int inOff, int inLen) {
		if (!forWrapping) {
			throw new System.InvalidOperationException("Not initialized for wrapping");
		}
		byte[] keyToBeWrapped = new byte[inLen];
		JavaSystem.Arraycopy(@in, inOff, keyToBeWrapped, 0, inLen);
		// Compute the CMS Key Checksum, (section 5.6.1), call this CKS.
		byte[] CKS = CalculateCMSKeyChecksum(keyToBeWrapped);
		// Let WKCKS = WK || CKS where || is concatenation.
		byte[] WKCKS = new byte[keyToBeWrapped.Length + CKS.Length];
		JavaSystem.Arraycopy(keyToBeWrapped, 0, WKCKS, 0, keyToBeWrapped.Length);
		JavaSystem.Arraycopy(CKS, 0, WKCKS, keyToBeWrapped.Length, CKS.Length);
		// Encrypt WKCKS in CBC mode using KEK as the key and IV as the
		// initialization vector. Call the results TEMP1.
		int blockSize = engine.GetBlockSize();
		if (WKCKS.Length % blockSize != 0) {
			throw new System.InvalidOperationException("Not multiple of block length");
		}
		engine.Init(true, paramPlusIV);
		byte[] TEMP1 = new byte[WKCKS.Length];
		for (int currentBytePos = 0; currentBytePos != WKCKS.Length; currentBytePos += blockSize) {
			engine.ProcessBlock(WKCKS, currentBytePos, TEMP1, currentBytePos);
		}
		// Let TEMP2 = IV || TEMP1.
		byte[] TEMP2 = new byte[this.iv.Length + TEMP1.Length];
		JavaSystem.Arraycopy(this.iv, 0, TEMP2, 0, this.iv.Length);
		JavaSystem.Arraycopy(TEMP1, 0, TEMP2, this.iv.Length, TEMP1.Length);
		// Reverse the order of the octets in TEMP2.
		Arrays.ReverseInPlace(TEMP2);
		// Encrypt TEMP3 in CBC mode using the KEK and an initialization vector
		// of 0x 4a dd a2 2c 79 e8 21 05. The resulting cipher text is the desired
		// result. It is 40 octets long if a 168 bit key is being wrapped.
		ParametersWithIV param2 = new ParametersWithIV(this.param, IV2);
		this.engine.Init(true, param2);
		for (int currentBytePos = 0; currentBytePos != TEMP2.Length; currentBytePos += blockSize) {
			engine.ProcessBlock(TEMP2, currentBytePos, TEMP2, currentBytePos);
		}
		return TEMP2;
	}

	/// <summary>Method unwrap</summary>
	/// <param name="in">byte array containing the wrapped key.</param>
	/// <param name="inOff">off set into in that the data starts at.</param>
	/// <param name="inLen">length of the data.</param>
	/// <returns>the unwrapped bytes.</returns>
	/// <exception cref="InvalidCipherTextException"></exception>
	public virtual byte[] Unwrap(byte[] @in, int inOff, int inLen) {
		if (forWrapping) {
			throw new System.InvalidOperationException("Not set for unwrapping");
		}
		if (@in == null) {
			throw new InvalidCipherTextException("Null pointer as ciphertext");
		}
		int blockSize = engine.GetBlockSize();
		if (inLen % blockSize != 0) {
			throw new InvalidCipherTextException("Ciphertext not multiple of " + blockSize);
		}
		if (inLen < 2 * blockSize) {
			throw new InvalidCipherTextException("unwrap data too short");
		}
		/*
		// Check if the length of the cipher text is reasonable given the key
		// type. It must be 40 bytes for a 168 bit key and either 32, 40, or
		// 48 bytes for a 128, 192, or 256 bit key. If the length is not supported
		// or inconsistent with the algorithm for which the key is intended,
		// return error.
		//
		// we do not accept 168 bit keys. it has to be 192 bit.
		int lengthA = (estimatedKeyLengthInBit / 8) + 16;
		int lengthB = estimatedKeyLengthInBit % 8;

		if ((lengthA != keyToBeUnwrapped.length) || (lengthB != 0)) {
		throw new XMLSecurityException("empty");
		}
		 */
		// Decrypt the cipher text with TRIPLedeS in CBC mode using the KEK
		// and an initialization vector (IV) of 0x4adda22c79e82105. Call the output TEMP3.
		ParametersWithIV param2 = new ParametersWithIV(this.param, IV2);
		this.engine.Init(false, param2);
		byte[] TEMP2 = new byte[inLen];
		for (int currentBytePos = 0; currentBytePos != inLen; currentBytePos += blockSize) {
			engine.ProcessBlock(@in, inOff + currentBytePos, TEMP2, currentBytePos);
		}
		// Reverse the order of the octets in TEMP2.
		Arrays.ReverseInPlace(TEMP2);
		// Decompose TEMP2 into IV, the first 8 octets, and TEMP1, the remaining octets.
		this.iv = new byte[8];
		byte[] TEMP1 = new byte[TEMP2.Length - 8];
		JavaSystem.Arraycopy(TEMP2, 0, this.iv, 0, 8);
		JavaSystem.Arraycopy(TEMP2, 8, TEMP1, 0, TEMP2.Length - 8);
		// Decrypt TEMP1 using TRIPLedeS in CBC mode using the KEK and the IV
		// found in the previous step. Call the result WKCKS.
		this.paramPlusIV = new ParametersWithIV(this.param, this.iv);
		this.engine.Init(false, this.paramPlusIV);
		byte[] WKCKS = new byte[TEMP1.Length];
		for (int currentBytePos = 0; currentBytePos != WKCKS.Length; currentBytePos += blockSize) {
			engine.ProcessBlock(TEMP1, currentBytePos, WKCKS, currentBytePos);
		}
		// Decompose WKCKS. CKS is the last 8 octets and WK, the wrapped key, are
		// those octets before the CKS.
		byte[] result = new byte[WKCKS.Length - 8];
		byte[] CKStoBeVerified = new byte[8];
		JavaSystem.Arraycopy(WKCKS, 0, result, 0, WKCKS.Length - 8);
		JavaSystem.Arraycopy(WKCKS, WKCKS.Length - 8, CKStoBeVerified, 0, 8);
		// Calculate a CMS Key Checksum, (section 5.6.1), over the WK and compare
		// with the CKS extracted in the above step. If they are not equal, return error.
		if (!CheckCMSKeyChecksum(result, CKStoBeVerified)) {
			throw new InvalidCipherTextException("Checksum inside ciphertext is corrupted");
		}
		// WK is the wrapped key, now extracted for use in data decryption.
		return result;
	}

	/// <summary>
	/// Some key wrap algorithms make use of the Key Checksum defined
	/// in CMS [CMS-Algorithms]. This is used to provide an integrity
	/// check value for the key being wrapped. The algorithm is
	///
	/// - Compute the 20 octet SHA-1 hash on the key being wrapped.
	/// - Use the first 8 octets of this hash as the checksum value.
	///
	/// For details see https://www.w3.org/TR/xmlenc-core/#sec-CMSKeyChecksum.
	/// </summary>
	/// <param name="key">the key to check,</param>
	/// <returns>the CMS checksum.</returns>
	/// <remarks>Throws <c>RuntimeException</c></remarks>
	private byte[] CalculateCMSKeyChecksum(byte[] key) {
		byte[] result = new byte[8];
		sha1.BlockUpdate(key, 0, key.Length);
		sha1.DoFinal(digest, 0);
		JavaSystem.Arraycopy(digest, 0, result, 0, 8);
		return result;
	}

	/// <summary>For details see https://www.w3.org/TR/xmlenc-core/#sec-CMSKeyChecksum</summary>
	/// <param name="key">key to be validated.</param>
	/// <param name="checksum">the checksum.</param>
	/// <returns>true if okay, false otherwise.</returns>
	private bool CheckCMSKeyChecksum(byte[] key, byte[] checksum) {
		return Arrays.ConstantTimeAreEqual(CalculateCMSKeyChecksum(key), checksum);
	}
}
