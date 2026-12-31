namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using EphemeralKeyPair = Org.BouncyCastle.Crypto.EphemeralKeyPair;
using EphemeralKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.EphemeralKeyPairGenerator;
using IBasicAgreement = Org.BouncyCastle.Crypto.IBasicAgreement;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IDigestDerivationFunction = Org.BouncyCastle.Crypto.IDigestDerivationFunction;
using IKeyParser = Org.BouncyCastle.Crypto.IKeyParser;
using IMac = Org.BouncyCastle.Crypto.IMac;
using IesParameters = Org.BouncyCastle.Crypto.Parameters.IesParameters;
using IesWithCipherParameters = Org.BouncyCastle.Crypto.Parameters.IesWithCipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using Iso18033KdfParameters = Org.BouncyCastle.Crypto.Parameters.Iso18033KdfParameters;
using KdfParameters = Org.BouncyCastle.Crypto.Parameters.KdfParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

/// <summary>
/// Support class for constructing integrated encryption ciphers for doing basic message exchanges on top of key
/// agreement ciphers. Follows the description given in IEEE Std 1363a.
/// </summary>
/// <remarks>Some tweaks added to IESEngine to conform to the Ethereum encryption approach.</remarks>
public partial class EthereumIesEngine {
	internal IBasicAgreement agree;

	internal IDerivationFunction kdf;

	internal IMac mac;

	internal BufferedBlockCipher cipher;

	internal byte[] macBuf;

	// Ethereum addition: commonMac added when performing the MAC encryption.
	internal byte[] commonMac;

	internal bool forEncryption;

	internal ICipherParameters privParam;

	internal ICipherParameters pubParam;

	internal IesParameters param;

	internal byte[] V;

	private EphemeralKeyPairGenerator keyPairGenerator;

	private IKeyParser keyParser;

	private byte[] IV;

	/// <summary>
	/// Set up for use with stream mode, where the key derivation function is used to provide a stream of bytes to xor with
	/// the message.
	/// </summary>
	/// <param name="agree">the key agreement used as the basis for the encryption</param>
	/// <param name="kdf">the key derivation function used for byte generation</param>
	/// <param name="mac">the message authentication code generator for the message</param>
	/// <param name="commonMac">the common MAC bytes to append to the mac</param>
	/// <remarks>
	/// Security note: when this engine is initialised with static keys on both sides (the
	/// <see cref="EthereumIesEngine.Init"/> entry point, which
	/// supplies no ephemeral component) the key-derivation input is the same for every message, so the
	/// stream-mode keystream is identical from message to message - encrypting more than one message
	/// under a given key pair is a many-time pad and leaks plaintext relationships. Use the ephemeral
	/// sender-key initialisation (the standard ECIES mode) for messages that must remain confidential;
	/// the static-static mode is effectively deterministic encryption.
	/// </remarks>
	public EthereumIesEngine(IBasicAgreement agree, IDerivationFunction kdf, IMac mac, byte[] commonMac) {
		this.agree = agree;
		this.kdf = kdf;
		this.mac = mac;
		this.macBuf = new byte[mac.GetMacSize()];
		this.commonMac = commonMac;
		this.cipher = null;
	}

	/// <summary>
	/// Set up for use in conjunction with a block cipher to handle the message. It is strongly recommended that the
	/// cipher is not in ECB mode.
	/// </summary>
	/// <param name="agree">the key agreement used as the basis for the encryption</param>
	/// <param name="kdf">the key derivation function used for byte generation</param>
	/// <param name="mac">the message authentication code generator for the message</param>
	/// <param name="commonMac">the common MAC bytes to append to the mac</param>
	/// <param name="cipher">the cipher to used for encrypting the message</param>
	public EthereumIesEngine(IBasicAgreement agree, IDerivationFunction kdf, IMac mac, byte[] commonMac, BufferedBlockCipher cipher) {
		this.agree = agree;
		this.kdf = kdf;
		this.mac = mac;
		this.macBuf = new byte[mac.GetMacSize()];
		this.commonMac = commonMac;
		this.cipher = cipher;
	}

	/// <summary>Initialise the encryptor.</summary>
	/// <param name="forEncryption">whether or not this is encryption/decryption.</param>
	/// <param name="privParam">our private key parameters</param>
	/// <param name="pubParam">the recipient's/sender's public key parameters</param>
	/// <param name="params">
	/// encoding and derivation parameters, may be wrapped to include an IV for an underlying block cipher.
	/// </param>
	public virtual void Init(bool forEncryption, ICipherParameters privParam, ICipherParameters pubParam, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		this.privParam = privParam;
		this.pubParam = pubParam;
		this.V = new byte[0];
		ExtractParams(@params);
	}

	/// <summary>Initialise the decryptor.</summary>
	/// <param name="publicKey">the recipient's/sender's public key parameters</param>
	/// <param name="params">
	/// encoding and derivation parameters, may be wrapped to include an IV for an underlying block cipher.
	/// </param>
	/// <param name="ephemeralKeyPairGenerator">the ephemeral key pair generator to use.</param>
	public virtual void Init(AsymmetricKeyParameter publicKey, ICipherParameters @params, EphemeralKeyPairGenerator ephemeralKeyPairGenerator) {
		this.forEncryption = true;
		this.pubParam = publicKey;
		this.keyPairGenerator = ephemeralKeyPairGenerator;
		ExtractParams(@params);
	}

	/// <summary>Initialise the encryptor.</summary>
	/// <param name="privateKey">the recipient's private key.</param>
	/// <param name="params">
	/// encoding and derivation parameters, may be wrapped to include an IV for an underlying block cipher.
	/// </param>
	/// <param name="publicKeyParser">the parser for reading the ephemeral public key.</param>
	public virtual void Init(AsymmetricKeyParameter privateKey, ICipherParameters @params, IKeyParser publicKeyParser) {
		this.forEncryption = false;
		this.privParam = privateKey;
		this.keyParser = publicKeyParser;
		ExtractParams(@params);
	}

	private void ExtractParams(ICipherParameters @params) {
		if (@params is ParametersWithIV) {
			this.IV = ((ParametersWithIV)@params).IV;
			this.param = (IesParameters)((ParametersWithIV)@params).Parameters;
		}
		else {
			this.IV = null;
			this.param = (IesParameters)@params;
		}
	}

	public virtual BufferedBlockCipher Cipher {
		get {
			return cipher;
		}
	}

	public virtual IMac Mac {
		get {
			return mac;
		}
	}

	private byte[] EncryptBlock(byte[] @in, int inOff, int inLen) {
		byte[] C = null;
		byte[] K = null;
		byte[] K1 = null;
		byte[] K2 = null;
		int len;
		if (cipher == null) {
			// Streaming mode.
			K1 = new byte[inLen];
			K2 = new byte[param.MacKeySize / 8];
			K = new byte[K1.Length + K2.Length];
			kdf.GenerateBytes(K, 0, K.Length);
			// Derive the MAC key K2 from a fixed prefix of the KDF output and the keystream K1 from
			// the remainder, regardless of whether an ephemeral V is present. Placing K1 first (the
			// legacy static-key, V-absent layout) put K2 at a message-length-dependent offset behind
			// the keystream, so a single known-plaintext leak of K1 also exposed the MAC key of any
			// shorter message - a cross-message forgery in the deterministic static-key mode. A fixed
			// K2 offset is never covered by the keystream, closing that.
			JavaSystem.Arraycopy(K, 0, K2, 0, K2.Length);
			JavaSystem.Arraycopy(K, K2.Length, K1, 0, K1.Length);
			C = new byte[inLen];
			for (int i = 0; i != inLen; i++) {
				C[i] = (byte)((sbyte)@in[inOff + i] ^ (sbyte)K1[i]);
			}
			len = inLen;
		}
		else {
			// Block cipher mode.
			K1 = new byte[((IesWithCipherParameters)param).CipherKeySize / 8];
			K2 = new byte[param.MacKeySize / 8];
			K = new byte[K1.Length + K2.Length];
			kdf.GenerateBytes(K, 0, K.Length);
			JavaSystem.Arraycopy(K, 0, K1, 0, K1.Length);
			JavaSystem.Arraycopy(K, K1.Length, K2, 0, K2.Length);
			// If iv provided use it to initialise the cipher
			if (IV != null) {
				cipher.Init(true, new ParametersWithIV(new KeyParameter(K1), IV));
			}
			else {
				cipher.Init(true, new KeyParameter(K1));
			}
			C = new byte[cipher.GetOutputSize(inLen)];
			len = cipher.ProcessBytes(@in, inOff, inLen, C, 0);
			len += cipher.DoFinal(C, len);
		}
		// Convert the length of the encoding vector into a byte array.
		byte[] P2 = param.EncodingV;
		byte[] L2 = null;
		if (V.Length != 0) {
			L2 = GetLengthTag(P2);
		}
		// Apply the MAC.
		byte[] T = new byte[mac.GetMacSize()];
		// Ethereum change:
		// Instead of initializing the mac with the bytes, we initialize with the hash of the bytes.
		// Old code: mac.init(new KeyParameter(K2));
		IDigest hash = Sha256Digest.NewInstance();
		byte[] K2hash = new byte[hash.GetDigestSize()];
		hash.Reset();
		hash.BlockUpdate(K2, 0, K2.Length);
		hash.DoFinal(K2hash, 0);
		mac.Init(new KeyParameter(K2hash));
		// we also update the mac with the IV:
		mac.BlockUpdate(IV, 0, IV.Length);
		// end of Ethereum change.
		mac.BlockUpdate(C, 0, C.Length);
		if (P2 != null) {
			mac.BlockUpdate(P2, 0, P2.Length);
		}
		if (V.Length != 0) {
			mac.BlockUpdate(L2, 0, L2.Length);
		}
		// Ethereum change
		mac.BlockUpdate(commonMac, 0, commonMac.Length);
		mac.DoFinal(T, 0);
		// Output the triple (V,C,T).
		byte[] Output = new byte[V.Length + len + T.Length];
		JavaSystem.Arraycopy(V, 0, Output, 0, V.Length);
		JavaSystem.Arraycopy(C, 0, Output, V.Length, len);
		JavaSystem.Arraycopy(T, 0, Output, V.Length + len, T.Length);
		return Output;
	}

	private byte[] DecryptBlock(byte[] in_enc, int inOff, int inLen) {
		byte[] M;
		byte[] K;
		byte[] K1;
		byte[] K2;
		int len = 0;
		// Ensure that the length of the input is greater than the MAC in bytes
		if (inLen < V.Length + mac.GetMacSize()) {
			throw new InvalidCipherTextException("length of input must be greater than the MAC and V combined");
		}
		// note order is important: set up keys, do simple encryptions, check mac, do final encryption.
		if (cipher == null) {
			// Streaming mode.
			K1 = new byte[inLen - V.Length - mac.GetMacSize()];
			K2 = new byte[param.MacKeySize / 8];
			K = new byte[K1.Length + K2.Length];
			kdf.GenerateBytes(K, 0, K.Length);
			// K2 (MAC key) from a fixed prefix, K1 (keystream) from the remainder - see encryptBlock.
			JavaSystem.Arraycopy(K, 0, K2, 0, K2.Length);
			JavaSystem.Arraycopy(K, K2.Length, K1, 0, K1.Length);
			// process the message
			M = new byte[K1.Length];
			for (int i = 0; i != K1.Length; i++) {
				M[i] = (byte)((sbyte)in_enc[inOff + V.Length + i] ^ (sbyte)K1[i]);
			}
		}
		else {
			// Block cipher mode.
			K1 = new byte[((IesWithCipherParameters)param).CipherKeySize / 8];
			K2 = new byte[param.MacKeySize / 8];
			K = new byte[K1.Length + K2.Length];
			kdf.GenerateBytes(K, 0, K.Length);
			JavaSystem.Arraycopy(K, 0, K1, 0, K1.Length);
			JavaSystem.Arraycopy(K, K1.Length, K2, 0, K2.Length);
			ICipherParameters cp = new KeyParameter(K1);
			// If IV provide use it to initialize the cipher
			if (IV != null) {
				cp = new ParametersWithIV(cp, IV);
			}
			cipher.Init(false, cp);
			M = new byte[cipher.GetOutputSize(inLen - V.Length - mac.GetMacSize())];
			// do initial processing
			len = cipher.ProcessBytes(in_enc, inOff + V.Length, inLen - V.Length - mac.GetMacSize(), M, 0);
		}
		// Convert the length of the encoding vector into a byte array.
		byte[] P2 = param.EncodingV;
		byte[] L2 = null;
		if (V.Length != 0) {
			L2 = GetLengthTag(P2);
		}
		// Verify the MAC.
		int end = inOff + inLen;
		byte[] T1 = Arrays.CopyOfRange(in_enc, end - mac.GetMacSize(), end);
		byte[] T2 = new byte[T1.Length];
		// Ethereum change:
		// Instead of initializing the mac with the bytes, we initialize with the hash of the bytes.
		// Old code: mac.init(new KeyParameter(K2));
		IDigest hash = Sha256Digest.NewInstance();
		byte[] K2hash = new byte[hash.GetDigestSize()];
		hash.Reset();
		hash.BlockUpdate(K2, 0, K2.Length);
		hash.DoFinal(K2hash, 0);
		mac.Init(new KeyParameter(K2hash));
		// we also update the mac with the IV:
		mac.BlockUpdate(IV, 0, IV.Length);
		// end of Ethereum change.
		mac.BlockUpdate(in_enc, inOff + V.Length, inLen - V.Length - T2.Length);
		if (P2 != null) {
			mac.BlockUpdate(P2, 0, P2.Length);
		}
		if (V.Length != 0) {
			mac.BlockUpdate(L2, 0, L2.Length);
		}
		// Ethereum change
		mac.BlockUpdate(commonMac, 0, commonMac.Length);
		mac.DoFinal(T2, 0);
		if (!Arrays.ConstantTimeAreEqual(T1, T2)) {
			throw new InvalidCipherTextException("invalid MAC");
		}
		if (cipher == null) {
			return M;
		}
		else {
			len += cipher.DoFinal(M, len);
			return Arrays.CopyOfRange(M, 0, len);
		}
	}

	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		if (forEncryption) {
			if (keyPairGenerator != null) {
				EphemeralKeyPair ephKeyPair = keyPairGenerator.Generate();
				this.privParam = ephKeyPair.KeyPair.Private;
				this.V = ephKeyPair.EncodedPublicKey;
			}
		}
		else {
			if (keyParser != null) {
				ByteArrayInputStream bIn = new ByteArrayInputStream(@in, inOff, inLen);
				try {
					this.pubParam = keyParser.ReadKey(bIn);
				}
				catch (System.IO.IOException e) {
					throw new InvalidCipherTextException("unable to recover ephemeral public key: " + e.Message, e);
				}
				catch (System.ArgumentException e) {
					throw new InvalidCipherTextException("unable to recover ephemeral public key: " + e.Message, e);
				}
				int encLength = (inLen - bIn.Available());
				this.V = Arrays.CopyOfRange(@in, inOff, inOff + encLength);
			}
		}
		// Compute the common value and convert to byte array.
		agree.Init(privParam);
		BigInteger z = agree.CalculateAgreement(pubParam);
		byte[] Z = BigIntegers.AsUnsignedByteArray(agree.FieldSize, z);
		// Create input to KDF.
		if (V.Length != 0) {
			byte[] VZ = Arrays.Concatenate(V, Z);
			Arrays.Fill(Z, unchecked((byte)(0)));
			Z = VZ;
		}
		try {
			// Initialise the KDF.
			KdfParameters kdfParam = new KdfParameters(Z, param.DerivationV);
			kdf.Init(kdfParam);
			return forEncryption ? EncryptBlock(@in, inOff, inLen) : DecryptBlock(@in, inOff, inLen);
		}
		finally {
			Arrays.Fill(Z, unchecked((byte)(0)));
		}
	}

	// as described in Shroup's paper and P1363a
	protected virtual byte[] GetLengthTag(byte[] p2) {
		byte[] L2 = new byte[8];
		if (p2 != null) {
			Pack.LongToBigEndian(p2.Length * 8L, L2, 0);
		}
		return L2;
	}

	/// <summary>
	/// Basic KDF generator for derived keys and ivs as defined by IEEE P1363a/ISO 18033
	/// This implementation is based on ISO 18033/P1363a.
	/// </summary>
	/// <remarks>
	/// This class has been adapted from the <c>BaseKDFBytesGenerator</c> implementation of Bouncy Castle. Only one
	/// change is present specifically for Ethereum.
	/// </remarks>
	public partial class HandshakeKdfFunction : IDigestDerivationFunction {
		internal int counterStart;

		internal IDigest digest;

		internal byte[] shared;

		internal byte[] iv;

		/// <summary>Construct a KDF Parameters generator.</summary>
		/// <param name="counterStart">value of counter.</param>
		/// <param name="digest">the digest to be used as the source of derived keys.</param>
		public HandshakeKdfFunction(int counterStart, IDigest digest) {
			this.counterStart = counterStart;
			this.digest = digest;
		}

		public virtual void Init(IDerivationParameters param) {
			if (param is KdfParameters) {
				KdfParameters p = (KdfParameters)param;
				shared = p.SharedSecret;
				iv = p.IV;
			}
			else if (param is Iso18033KdfParameters) {
				Iso18033KdfParameters p = (Iso18033KdfParameters)param;
				shared = p.Seed;
				iv = null;
			}
			else {
				throw new System.ArgumentException("KDF parameters required for generator");
			}
		}

		/// <summary>return the underlying digest.</summary>
		public virtual IDigest Digest {
			get {
				return digest;
			}
		}

		/// <summary>fill len bytes of the output buffer with bytes generated from the derivation function.</summary>
		/// <exception cref="DataLengthException">if the out buffer is too small.</exception>
		/// <remarks>Throws <c>IllegalArgumentException</c> if the size of the request will cause an overflow.</remarks>
		public virtual int GenerateBytes(byte[] @out, int outOff, int len) {
			if ((@out.Length - len) < outOff) {
				throw new OutputLengthException("output buffer too small");
			}
			long oBytes = len;
			int outLen = digest.GetDigestSize();
			// NOTE: This limit isn't reachable for current array lengths
			if (oBytes > ((1L << 32) - 1) * outLen) {
				throw new System.ArgumentException("output length too large");
			}
			int cThreshold = (int)((oBytes + outLen - 1) / outLen);
			byte[] dig = new byte[digest.GetDigestSize()];
			byte[] C = new byte[4];
			Pack.IntToBigEndian(counterStart, C, 0);
			int counterBase = counterStart & ~0xFF;
			for (int i = 0; i < cThreshold; i++) {
				// only change for Ethereum: invert those 2 lines.
				digest.BlockUpdate(C, 0, C.Length);
				digest.BlockUpdate(shared, 0, shared.Length);
				// End of change for Ethereum.
				if (iv != null) {
					digest.BlockUpdate(iv, 0, iv.Length);
				}
				digest.DoFinal(dig, 0);
				if (len > outLen) {
					JavaSystem.Arraycopy(dig, 0, @out, outOff, outLen);
					outOff += outLen;
					len -= outLen;
				}
				else {
					JavaSystem.Arraycopy(dig, 0, @out, outOff, len);
				}
				if (++C[3] == 0) {
					counterBase += 0x100;
					Pack.IntToBigEndian(counterBase, C, 0);
				}
			}
			digest.Reset();
			return (int)oBytes;
		}
	}
}
