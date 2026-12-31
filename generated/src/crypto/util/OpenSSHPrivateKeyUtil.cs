namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BCrypt = Org.BouncyCastle.Crypto.Generators.BCrypt;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CbcBlockCipher = Org.BouncyCastle.Crypto.Modes.CbcBlockCipher;
using ChaChaEngine = Org.BouncyCastle.Crypto.Engines.ChaChaEngine;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DesEdeEngine = Org.BouncyCastle.Crypto.Engines.DesEdeEngine;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPrivateKeyParameters;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKey = Org.BouncyCastle.Asn1.Sec.ECPrivateKey;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using GcmBlockCipher = Org.BouncyCastle.Crypto.Modes.GcmBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IGcmModeCipher = Org.BouncyCastle.Crypto.Modes.IGcmModeCipher;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using NistNamedCurves = Org.BouncyCastle.Asn1.Nist.NistNamedCurves;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Poly1305 = Org.BouncyCastle.Crypto.Macs.Poly1305;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using Properties = Org.BouncyCastle.Utilities.Properties;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using RsaPrivateKey = Org.BouncyCastle.Asn1.Pkcs.RsaPrivateKey;
using SicBlockCipher = Org.BouncyCastle.Crypto.Modes.SicBlockCipher;
using Strings = Org.BouncyCastle.Utilities.Strings;
using X962Parameters = Org.BouncyCastle.Asn1.X9.X962Parameters;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>A collection of utility methods for parsing OpenSSH private keys.</summary>
public partial class OpenSshPrivateKeyUtilities {
	private OpenSshPrivateKeyUtilities() {
	}

	/// <summary>Magic value for proprietary OpenSSH private key.</summary>
	private static readonly byte[] AUTH_MAGIC = Strings.ToByteArray("openssh-key-v1\u0000");

	// C string so null terminated
	/// <summary>
	/// Encode a cipher parameters into an OpenSSH private key.
	/// This does not add headers like ----BEGIN RSA PRIVATE KEY----
	/// </summary>
	/// <param name="params">the cipher parameters.</param>
	/// <returns>a byte array</returns>
	public static byte[] EncodePrivateKey(AsymmetricKeyParameter @params) {
		if (@params == null) {
			throw new System.ArgumentException("param is null");
		}
		if (@params is RsaPrivateCrtKeyParameters) {
			PrivateKeyInfo pInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(@params);
			return pInfo.ParsePrivateKey().ToAsn1Object().GetEncoded();
		}
		else if (@params is ECPrivateKeyParameters) {
			ECPrivateKeyParameters privateKey = (ECPrivateKeyParameters)@params;
			ECDomainParameters domain = privateKey.Parameters;
			string curveName = SshNamedCurves.GetNameForParameters(domain);
			if (curveName == null) {
				throw new System.ArgumentException("unable to derive ssh curve name for " + domain.Curve.GetType().GetName());
			}
			// OpenSSH stores the affine public point alongside the private scalar; derive
			// it from D and the curve's base point.
			ECPoint q = (new FixedPointCombMultiplier()).Multiply(domain.G, privateKey.D).Normalize();
			ECPublicKeyParameters publicKey = new ECPublicKeyParameters(q, domain);
			SshBuilder builder = new SshBuilder();
			builder.WriteBytes(AUTH_MAGIC);
			builder.WriteString("none");
			// cipher name
			builder.WriteString("none");
			// KDF name
			builder.WriteString("");
			// KDF options
			builder.U32(unchecked((uint)(1)));
			// Number of keys
			byte[] pkEncoded = OpenSshPublicKeyUtilities.EncodePublicKey(publicKey);
			builder.WriteBlock(pkEncoded);
			SshBuilder pkBuild = new SshBuilder();
			int checkint = CryptoServicesRegistrar.SecureRandom.NextInt();
			pkBuild.U32(unchecked((uint)(checkint)));
			pkBuild.U32(unchecked((uint)(checkint)));
			pkBuild.WriteString("ecdsa-sha2-" + curveName);
			pkBuild.WriteString(curveName);
			pkBuild.WriteBlock(q.GetEncoded(false));
			pkBuild.WriteBigNum(privateKey.D);
			pkBuild.WriteString("");
			// Comment
			builder.WriteBlock(pkBuild.GetPaddedBytes());
			return builder.GetBytes();
		}
		else if (@params is DsaPrivateKeyParameters) {
			DsaPrivateKeyParameters privateKey = (DsaPrivateKeyParameters)@params;
			DsaParameters dsa = privateKey.Parameters;
			// public key y = g.modPow(x, p);
			BigInteger y = dsa.G.ModPow(privateKey.X, dsa.P);
			Asn1EncodableVector vec = new Asn1EncodableVector();
			vec.Add(DerInteger.Zero);
			vec.Add(new DerInteger(dsa.P));
			vec.Add(new DerInteger(dsa.Q));
			vec.Add(new DerInteger(dsa.G));
			vec.Add(new DerInteger(y));
			vec.Add(new DerInteger(privateKey.X));
			try {
				return (new DerSequence(vec)).GetEncoded();
			}
			catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
				throw Exceptions.IllegalStateException("unable to encode DSAPrivateKeyParameters", ex);
			}
		}
		else if (@params is Ed25519PrivateKeyParameters) {
			Ed25519PrivateKeyParameters privateKey = (Ed25519PrivateKeyParameters)@params;
			Ed25519PublicKeyParameters publicKey = privateKey.GeneratePublicKey();
			SshBuilder builder = new SshBuilder();
			builder.WriteBytes(AUTH_MAGIC);
			builder.WriteString("none");
			// cipher name
			builder.WriteString("none");
			// KDF name
			builder.WriteString("");
			// KDF options
			builder.U32(unchecked((uint)(1)));
			// Number of keys
			{
				byte[] pkEncoded = OpenSshPublicKeyUtilities.EncodePublicKey(publicKey);
				builder.WriteBlock(pkEncoded);
			}
			{
				SshBuilder pkBuild = new SshBuilder();
				int checkint = CryptoServicesRegistrar.SecureRandom.NextInt();
				pkBuild.U32(unchecked((uint)(checkint)));
				pkBuild.U32(unchecked((uint)(checkint)));
				pkBuild.WriteString("ssh-ed25519");
				// Public key (as part of private key pair)
				byte[] pubKeyEncoded = publicKey.GetEncoded();
				pkBuild.WriteBlock(pubKeyEncoded);
				// The private key in SSH is 64 bytes long and is the concatenation of the private and the public keys
				pkBuild.WriteBlock(Arrays.Concatenate(privateKey.GetEncoded(), pubKeyEncoded));
				pkBuild.WriteString("");
				// Comment for this private key (empty)
				builder.WriteBlock(pkBuild.GetPaddedBytes());
			}
			return builder.GetBytes();
		}
		throw new System.ArgumentException("unable to convert " + @params.GetType().GetName() + " to openssh private key");
	}

	/// <summary>Parse a private key.</summary>
	/// <param name="blob">The key.</param>
	/// <returns>A cipher parameters instance.</returns>
	/// <remarks>
	/// <para>
	/// This method accepts the body of the OpenSSH private key.
	/// The easiest way to extract the body is to use PemReader, for example:
	/// </para><para>
	/// byte[] blob = new PemReader([reader]).readPemObject().getContent();
	/// CipherParameters params = parsePrivateKeyBlob(blob);</para>
	/// </remarks>
	public static AsymmetricKeyParameter ParsePrivateKeyBlob(byte[] blob) {
		return ParsePrivateKeyBlob(blob, null);
	}

	/// <summary>
	/// Parse a private key, decrypting it with the supplied passphrase if it is a
	/// passphrase-protected <c>openssh-key-v1</c> key.
	/// </summary>
	/// <param name="blob">The key.</param>
	/// <param name="passphrase">
	/// The passphrase bytes, or <c>null</c> for an unencrypted key. The
	///                   array is not modified; the caller is responsible for clearing it.
	/// </param>
	/// <returns>A cipher parameters instance.</returns>
	/// <remarks>
	/// This method accepts the body of the OpenSSH private key (see
	/// <see cref="OpenSshPrivateKeyUtilities.ParsePrivateKeyBlob"/> for how to extract it from PEM). For an
	/// unencrypted key <c>passphrase</c> is ignored and may be <c>null</c>; for an
	/// encrypted key it must carry the passphrase bytes (the OpenSSH client uses the raw
	/// UTF-8 bytes). The <c>bcrypt</c> KDF and the OpenSSH cipher suite
	/// (aes128/192/256-ctr, aes128/192/256-cbc, 3des-cbc, aes128/256-gcm@openssh.com and
	/// chacha20-poly1305@openssh.com) are supported.
	/// </remarks>
	public static AsymmetricKeyParameter ParsePrivateKeyBlob(byte[] blob, byte[] passphrase) {
		// The first byte selects the format (0x30 => legacy ASN.1, otherwise the openssh-key-v1 magic),
		// so guard against an empty/null blob rather than letting blob[0] throw a raw
		// ArrayIndexOutOfBoundsException / NullPointerException out of this parse entry point.
		if (blob == null || blob.Length == 0) {
			throw new System.ArgumentException("cannot be null or empty");
		}
		AsymmetricKeyParameter result = null;
		if (blob[0] == 0x30) {
			Asn1Sequence sequence = Asn1Sequence.GetInstance(blob);
			if (sequence.Count == 6) {
				if (AllIntegers(sequence) && DerInteger.GetInstance(sequence.GetObjectAt(0)).PositiveValue.Equals(BigIntegers.Zero)) {
					// length of 6 and all Integers -- DSA
					result = new DsaPrivateKeyParameters(DerInteger.GetInstance(sequence.GetObjectAt(5)).PositiveValue, new DsaParameters(DerInteger.GetInstance(sequence.GetObjectAt(1)).PositiveValue, DerInteger.GetInstance(sequence.GetObjectAt(2)).PositiveValue, DerInteger.GetInstance(sequence.GetObjectAt(3)).PositiveValue));
				}
			}
			else if (sequence.Count == 9) {
				if (AllIntegers(sequence) && DerInteger.GetInstance(sequence.GetObjectAt(0)).PositiveValue.Equals(BigIntegers.Zero)) {
					// length of 8 and all Integers -- RSA
					RsaPrivateKey rsaPrivateKey = RsaPrivateKey.GetInstance(sequence);
					result = new RsaPrivateCrtKeyParameters(rsaPrivateKey.GetModulus(), rsaPrivateKey.GetPublicExponent(), rsaPrivateKey.PrivateExponent, rsaPrivateKey.Prime1, rsaPrivateKey.Prime2, rsaPrivateKey.Exponent1, rsaPrivateKey.Exponent2, rsaPrivateKey.Coefficient);
				}
			}
			else if (sequence.Count == 4) {
				if (sequence.GetObjectAt(3) is Asn1TaggedObject && sequence.GetObjectAt(2) is Asn1TaggedObject) {
					ECPrivateKey ecPrivateKey = ECPrivateKey.GetInstance(sequence);
					X962Parameters parameters = X962Parameters.GetInstance(ecPrivateKey.ParametersObject.ToAsn1Object());
					ECDomainParameters domainParams;
					if (parameters.IsNamedCurve) {
						DerObjectIdentifier oid = DerObjectIdentifier.GetInstance(parameters.Parameters);
						domainParams = ECNamedDomainParameters.Lookup(oid);
					}
					else {
						X9ECParameters x9 = X9ECParameters.GetInstance(parameters.Parameters);
						domainParams = new ECDomainParameters(x9);
					}
					BigInteger d = ecPrivateKey.Key;
					result = new ECPrivateKeyParameters(d, domainParams);
				}
			}
		}
		else {
			SshBuffer kIn = new SshBuffer(AUTH_MAGIC, blob);
			string cipherName = kIn.ReadString();
			string kdfName = kIn.ReadString();
			byte[] kdfOptions = kIn.ReadBlock();
			int publicKeyCount = kIn.ReadU32();
			if (publicKeyCount != 1) {
				throw new System.InvalidOperationException("multiple keys not supported");
			}
			// Burn off public key.
			OpenSshPublicKeyUtilities.ParsePublicKey(kIn.ReadBlock());
			bool encrypted = !"none".Equals(cipherName);
			byte[] privateKeyBlock;
			if (!encrypted) {
				// unencrypted key: cipher and KDF are both "none", padding aligned to 8 bytes.
				privateKeyBlock = kIn.ReadPaddedBlock();
			}
			else {
				if (passphrase == null) {
					throw new System.InvalidOperationException("passphrase required to decrypt encrypted OpenSSH private key");
				}
				privateKeyBlock = DecryptOpenSSHV1(cipherName, kdfName, kdfOptions, passphrase, kIn);
			}
			if (kIn.HasRemaining()) {
				throw new System.ArgumentException("decoded key has trailing data");
			}
			SshBuffer pkIn = new SshBuffer(privateKeyBlock);
			int check1 = pkIn.ReadU32();
			int check2 = pkIn.ReadU32();
			if (check1 != check2) {
				throw new System.InvalidOperationException("private key check values are not the same");
			}
			string keyType = pkIn.ReadString();
			if ("ssh-ed25519".Equals(keyType)) {
				// Public key
				pkIn.ReadBlock();
				// Private key value..
				byte[] edPrivateKey = pkIn.ReadBlock();
				if (edPrivateKey.Length != Ed25519PrivateKeyParameters.KeySize + Ed25519PublicKeyParameters.KeySize) {
					throw new System.InvalidOperationException("private key value of wrong length");
				}
				result = new Ed25519PrivateKeyParameters(edPrivateKey, 0);
			}
			else if (keyType.StartsWithOrdinal("ecdsa")) {
				DerObjectIdentifier oid = SshNamedCurves.GetByName(Strings.FromByteArray(pkIn.ReadBlock()));
				if (oid == null) {
					throw new System.InvalidOperationException("OID not found for: " + keyType);
				}
				X9ECParameters curveParams = NistNamedCurves.GetByOid(oid);
				if (curveParams == null) {
					throw new System.InvalidOperationException("Curve not found for: " + oid);
				}
				// Skip public key.
				pkIn.ReadBlock();
				byte[] privKey = pkIn.ReadBlock();
				result = new ECPrivateKeyParameters(new BigInteger(1, privKey), new ECNamedDomainParameters(oid, curveParams));
			}
			else if (keyType.StartsWithOrdinal("ssh-rsa")) {
				BigInteger modulus = new BigInteger(1, pkIn.ReadBlock());
				BigInteger pubExp = new BigInteger(1, pkIn.ReadBlock());
				BigInteger privExp = new BigInteger(1, pkIn.ReadBlock());
				BigInteger coef = new BigInteger(1, pkIn.ReadBlock());
				BigInteger p = new BigInteger(1, pkIn.ReadBlock());
				BigInteger q = new BigInteger(1, pkIn.ReadBlock());
				BigInteger pSub1 = p.Subtract(BigIntegers.One);
				BigInteger qSub1 = q.Subtract(BigIntegers.One);
				BigInteger dP = privExp.Remainder(pSub1);
				BigInteger dQ = privExp.Remainder(qSub1);
				result = new RsaPrivateCrtKeyParameters(modulus, pubExp, privExp, p, q, dP, dQ, coef);
			}
			// Comment for private key
			pkIn.SkipBlock();
			if (!encrypted) {
				if (pkIn.HasRemaining()) {
					throw new System.ArgumentException("private key block has trailing data");
				}
			}
			else {
				// the decrypted block is padded to the cipher block size with the bytes 1,2,3,...
				pkIn.CheckTrailingPadding();
			}
		}
		if (result == null) {
			throw new System.ArgumentException("unable to parse key");
		}
		return result;
	}

	/// <summary>allIntegers returns true if the sequence holds only ASN1Integer types.</summary>
	private static bool AllIntegers(Asn1Sequence sequence) {
		for (int t = 0; t < sequence.Count; t++) {
			if (!(sequence.GetObjectAt(t) is DerInteger)) {
				return false;
			}
		}
		return true;
	}

	/// <summary>
	/// Decrypt the encrypted private-key section of an <c>openssh-key-v1</c> key. The key and IV
	/// are derived from the passphrase with the bcrypt_pbkdf KDF (the only KDF OpenSSH defines for
	/// this format); the cipher is one of the OpenSSH cipher suite. Returns the decrypted, still
	/// block-padded private section.
	/// </summary>
	private static byte[] DecryptOpenSSHV1(string cipherName, string kdfName, byte[] kdfOptions, byte[] passphrase, SshBuffer kIn) {
		if (!"bcrypt".Equals(kdfName)) {
			throw new System.InvalidOperationException("unknown KDF for encrypted OpenSSH private key: " + kdfName);
		}
		SshBuffer options = new SshBuffer(kdfOptions);
		byte[] salt = options.ReadBlock();
		int rounds = options.ReadU32();
		if (options.HasRemaining()) {
			throw new System.ArgumentException("kdfoptions has trailing data");
		}
		if (rounds <= 0) {
			throw new System.ArgumentException("illegal bcrypt rounds: " + rounds);
		}
		// The round count comes from the key's own kdfoptions and drives the KDF before anything
		// about the key has been verified, so bound it: a round costs several milliseconds, and
		// the wire format allows up to 2^31-1 of them from a file of a few hundred bytes.
		int maxRounds = Properties.AsInteger(Properties.OpensshMaxRounds, 1 << 20);
		if (rounds > maxRounds) {
			throw new System.ArgumentException("bcrypt rounds (" + rounds + ") greater than " + maxRounds);
		}
		// The encrypted private section is the full ciphertext, padded to the cipher block size.
		byte[] encrypted = kIn.ReadBlock();
		if ("chacha20-poly1305@openssh.com".Equals(cipherName)) {
			// AEAD: the 16-byte authentication tag follows the ciphertext (not inside the string).
			byte[] tag = kIn.ReadRawBytes(16);
			byte[] keyIV = BCrypt.PbkdfGenerate(passphrase, salt, rounds, 64);
			try {
				return DecryptChaCha20Poly1305(keyIV, encrypted, tag);
			}
			finally {
				Arrays.Fill(keyIV, unchecked((byte)(0)));
			}
		}
		int keyLen;
		int ivLen;
		int kind;
		// 0 = AES/CTR, 1 = AES/CBC, 2 = 3DES/CBC, 3 = AES/GCM
		if ("aes128-ctr".Equals(cipherName)) {
			keyLen = 16;
			ivLen = 16;
			kind = 0;
		}
		else if ("aes192-ctr".Equals(cipherName)) {
			keyLen = 24;
			ivLen = 16;
			kind = 0;
		}
		else if ("aes256-ctr".Equals(cipherName)) {
			keyLen = 32;
			ivLen = 16;
			kind = 0;
		}
		else if ("aes128-cbc".Equals(cipherName)) {
			keyLen = 16;
			ivLen = 16;
			kind = 1;
		}
		else if ("aes192-cbc".Equals(cipherName)) {
			keyLen = 24;
			ivLen = 16;
			kind = 1;
		}
		else if ("aes256-cbc".Equals(cipherName)) {
			keyLen = 32;
			ivLen = 16;
			kind = 1;
		}
		else if ("3des-cbc".Equals(cipherName)) {
			keyLen = 24;
			ivLen = 8;
			kind = 2;
		}
		else if ("aes128-gcm@openssh.com".Equals(cipherName)) {
			keyLen = 16;
			ivLen = 12;
			kind = 3;
		}
		else if ("aes256-gcm@openssh.com".Equals(cipherName)) {
			keyLen = 32;
			ivLen = 12;
			kind = 3;
		}
		else {
			throw new System.InvalidOperationException("unsupported cipher for encrypted OpenSSH private key: " + cipherName);
		}
		// AEAD: the 16-byte authentication tag follows the ciphertext (not inside the string).
		byte[] tag_1 = (kind == 3) ? kIn.ReadRawBytes(16) : null;
		byte[] keyIV_1 = BCrypt.PbkdfGenerate(passphrase, salt, rounds, keyLen + ivLen);
		KeyParameter key = new KeyParameter(keyIV_1, 0, keyLen);
		byte[] iv = Arrays.CopyOfRange(keyIV_1, keyLen, keyLen + ivLen);
		try {
			switch (kind) {
			case 0:
				return ProcessBlockCipher(SicBlockCipher.NewInstance(AesEngine.NewInstance()), key, iv, encrypted);
			case 1:
				return ProcessBlockCipher(CbcBlockCipher.NewInstance(AesEngine.NewInstance()), key, iv, encrypted);
			case 2:
				return ProcessBlockCipher(CbcBlockCipher.NewInstance(new DesEdeEngine()), key, iv, encrypted);
			default:
				return DecryptGCM(key, iv, encrypted, tag_1);
			}
		}
		finally {
			Arrays.Fill(keyIV_1, unchecked((byte)(0)));
			Arrays.Fill(iv, unchecked((byte)(0)));
		}
	}

	private static byte[] ProcessBlockCipher(IBlockCipher cipher, KeyParameter key, byte[] iv, byte[] encrypted) {
		cipher.Init(false, new ParametersWithIV(key, iv));
		int blockSize = cipher.GetBlockSize();
		if (encrypted.Length % blockSize != 0) {
			throw new System.ArgumentException("encrypted private key not a multiple of the cipher block size");
		}
		byte[] @out = new byte[encrypted.Length];
		for (int off = 0; off < encrypted.Length; off += blockSize) {
			cipher.ProcessBlock(encrypted, off, @out, off);
		}
		return @out;
	}

	private static byte[] DecryptGCM(KeyParameter key, byte[] iv, byte[] encrypted, byte[] tag) {
		// The GCM tag follows the ciphertext in the key blob, with no additional authenticated data.
		IGcmModeCipher gcm = GcmBlockCipher.NewInstance(AesEngine.NewInstance());
		gcm.Init(false, new AeadParameters(key, 128, iv));
		byte[] cipherTextAndTag = Arrays.Concatenate(encrypted, tag);
		byte[] @out = new byte[gcm.GetOutputSize(cipherTextAndTag.Length)];
		try {
			int len = gcm.ProcessBytes(cipherTextAndTag, 0, cipherTextAndTag.Length, @out, 0);
			gcm.DoFinal(@out, len);
		}
		catch (InvalidCipherTextException e) {
			throw new System.InvalidOperationException("unable to decrypt OpenSSH private key (bad passphrase or corrupted key)");
		}
		return @out;
	}

	private static byte[] DecryptChaCha20Poly1305(byte[] keyIV, byte[] encrypted, byte[] tag) {
		// 64-byte key split into two 32-byte ChaCha20 keys. The first (OpenSSH's "main" key) both
		// generates the Poly1305 key (ChaCha20 block 0) and encrypts the payload (ChaCha20 block 1
		// onwards); the second (the length key) is unused here as there is no additional
		// authenticated data. The nonce is the packet sequence number, which is zero here.
		byte[] payloadKey = Arrays.CopyOfRange(keyIV, 0, 32);
		IStreamCipher chacha = new ChaChaEngine();
		chacha.Init(false, new ParametersWithIV(new KeyParameter(payloadKey), new byte[8]));
		byte[] block0 = new byte[64];
		chacha.ProcessBytes(block0, 0, block0.Length, block0, 0);
		byte[] polyKey = Arrays.CopyOf(block0, 32);
		Poly1305 poly1305 = new Poly1305();
		poly1305.Init(new KeyParameter(polyKey));
		poly1305.BlockUpdate(encrypted, 0, encrypted.Length);
		byte[] computedTag = new byte[16];
		poly1305.DoFinal(computedTag, 0);
		Arrays.Fill(payloadKey, unchecked((byte)(0)));
		Arrays.Fill(polyKey, unchecked((byte)(0)));
		Arrays.Fill(block0, unchecked((byte)(0)));
		if (!Arrays.ConstantTimeAreEqual(computedTag, tag)) {
			throw new System.InvalidOperationException("unable to decrypt OpenSSH private key (bad passphrase or corrupted key)");
		}
		byte[] @out = new byte[encrypted.Length];
		chacha.ProcessBytes(encrypted, 0, encrypted.Length, @out, 0);
		return @out;
	}
}
