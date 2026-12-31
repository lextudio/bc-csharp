namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AbstractPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.AbstractPublicKeyDataDecryptorFactory;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BufferedAsymmetricBlockCipher = Org.BouncyCastle.Crypto.BufferedAsymmetricBlockCipher;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECDHPublicBcpgKey = Org.BouncyCastle.Bcpg.ECDHPublicBcpgKey;
using ECDHRawAgreement = Org.BouncyCastle.Crypto.Agreement.ECDHRawAgreement;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicBcpgKey = Org.BouncyCastle.Bcpg.ECPublicBcpgKey;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using ElGamalPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalPrivateKeyParameters;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPgpDataDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataDecryptor;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using MLKemCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositePublicBcpgKey;
using MLKemExtractor = Org.BouncyCastle.Crypto.Kems.MLKemExtractor;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpPad = Org.BouncyCastle.Bcpg.OpenPgp.PgpPad;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using Rfc6637Utilities = Org.BouncyCastle.Bcpg.OpenPgp.Rfc6637Utilities;
using Rfc9980Utils = Org.BouncyCastle.Bcpg.OpenPgp.Rfc9980Utils;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using X25519Agreement = Org.BouncyCastle.Crypto.Agreement.X25519Agreement;
using X25519PublicBcpgKey = Org.BouncyCastle.Bcpg.X25519PublicBcpgKey;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448Agreement = Org.BouncyCastle.Crypto.Agreement.X448Agreement;
using X448PublicBcpgKey = Org.BouncyCastle.Bcpg.X448PublicBcpgKey;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>A decryptor factory for handling public key decryption operations.</summary>
public partial class BcPublicKeyDataDecryptorFactory : AbstractPublicKeyDataDecryptorFactory {
	private static readonly BcPgpKeyConverter KEY_CONVERTER = new BcPgpKeyConverter();

	private readonly PgpPrivateKey pgpPrivKey;

	private readonly PgpPublicKey pgpPubKey;

	/// <summary>Deprecated constructor.</summary>
	/// <remarks>Deprecated. in favor of constructor taking <see cref="PgpKeyPair"/>.</remarks>
	public BcPublicKeyDataDecryptorFactory(PgpPrivateKey pgpPrivKey) {
		this.pgpPrivKey = pgpPrivKey;
		this.pgpPubKey = null;
	}

	public BcPublicKeyDataDecryptorFactory(PgpKeyPair pgpKeyPair) {
		this.pgpPrivKey = pgpKeyPair.PrivateKey;
		this.pgpPubKey = pgpKeyPair.PublicKey;
	}

	public override byte[] RecoverSessionData(int keyAlgorithm, byte[][] secKeyData, int pkeskVersion) {
		try {
			AsymmetricKeyParameter privKey = null;
			// null for external keys
			if (pgpPrivKey != null) {
				privKey = KEY_CONVERTER.GetPrivateKey(pgpPrivKey);
			}
			if (keyAlgorithm == IPublicKeyAlgorithmTags.X25519) {
				return RecoverX25519SessionData(secKeyData, pkeskVersion, privKey);
			}
			else if (keyAlgorithm == IPublicKeyAlgorithmTags.X448) {
				return RecoverX448SessionData(secKeyData, pkeskVersion, privKey);
			}
			else if (keyAlgorithm == IPublicKeyAlgorithmTags.Ecdh) {
				return RecoverECDHSessionData(secKeyData, privKey);
			}
			else if (PublicKeyUtils.IsMLKEMCompositeAlgorithm(keyAlgorithm)) {
				return RecoverMLKEMCompositeSessionData(keyAlgorithm, secKeyData, pkeskVersion, privKey);
			}
			else if (keyAlgorithm == IPublicKeyAlgorithmTags.RsaEncrypt || keyAlgorithm == IPublicKeyAlgorithmTags.RsaGeneral) {
				return RecoverRSASessionData(keyAlgorithm, secKeyData, privKey);
			}
			else {
				return RecoverElgamalSessionData(keyAlgorithm, secKeyData, privKey);
			}
		}
		catch (System.IO.IOException e) {
			throw new PgpException("exception creating user keying material: " + e.Message, e);
		}
		catch (InvalidCipherTextException e) {
			throw new PgpException("exception decrypting session info: " + e.Message, e);
		}
	}

	private byte[] RecoverElgamalSessionData(int keyAlgorithm, byte[][] secKeyData, AsymmetricKeyParameter privKey) {
		return GetCryptoCallback(privKey).Decrypt(keyAlgorithm, secKeyData);
	}

	private byte[] RecoverRSASessionData(int keyAlgorithm, byte[][] secKeyData, AsymmetricKeyParameter privKey) {
		byte[] sessionKey = Arrays.CopyOfRange(secKeyData[0], 2, secKeyData[0].Length);
		return GetCryptoCallback(privKey).Decrypt(keyAlgorithm, new byte[][] { sessionKey });
	}

	private static BufferedAsymmetricBlockCipher GetBufferedAsymmetricBlockCipher(int keyAlgorithm, AsymmetricKeyParameter privKey) {
		BufferedAsymmetricBlockCipher c1 = new BufferedAsymmetricBlockCipher(BcImplProvider.CreatePublicKeyCipher(keyAlgorithm));
		c1.Init(false, privKey);
		return c1;
	}

	private static void ProcessEncodedMpi(BufferedAsymmetricBlockCipher c1, int size, byte[] tmp, byte[] bi) {
		if (bi.Length - 2 > size) {
			c1.ProcessBytes(bi, 3, bi.Length - 3);
		}
		else {
			JavaSystem.Arraycopy(bi, 2, tmp, tmp.Length - (bi.Length - 2), bi.Length - 2);
			c1.ProcessBytes(tmp, 0, tmp.Length);
		}
	}

	/// <summary>Return the public key packet of the key this factory decrypts for.</summary>
	/// <returns>public key packet</returns>
	/// <remarks>
	/// An externally-backed factory is constructed from a <see cref="PgpKeyPair"/> carrying only the public half
	/// (there is no private key packet to unlock), so the packet has to be taken from the public key when
	/// one is available and only then from the private key.
	/// </remarks>
	private PublicKeyPacket GetPublicKeyPacket() {
		if (pgpPubKey != null) {
			return pgpPubKey.PublicKeyPacket;
		}
		return pgpPrivKey.PublicKeyPacket;
	}

	private byte[] RecoverECDHSessionData(byte[][] secKeyData, AsymmetricKeyParameter privKey) {
		byte[][] pEncAndKeyEnc = AbstractPublicKeyDataDecryptorFactory.ParseECDHEncSessionKey(secKeyData[0]);
		byte[] pEnc = pEncAndKeyEnc[0];
		byte[] keyEnc = pEncAndKeyEnc[1];
		byte[] secret;
		Rfc6637kdfCalculator rfc6637KDFCalculator;
		byte[] userKeyingMaterial;
		int symmetricKeyAlgorithm;
		int hashAlgorithm;
		PublicKeyPacket pubKeyPacket = GetPublicKeyPacket();
		ECDHPublicBcpgKey ecPubKey = (ECDHPublicBcpgKey)pubKeyPacket.Key;
		// XDH
		if (ecPubKey.CurveOid.Equals(CryptlibObjectIdentifiers.curvey25519)) {
			if (pEnc.Length != 1 + X25519PublicKeyParameters.KeySize || 0x40 != pEnc[0]) {
				throw new System.ArgumentException("Invalid Curve25519 public key");
			}
			// skip the 0x40 header byte.
			X25519PublicKeyParameters peerKey = new X25519PublicKeyParameters(pEnc, 1);
			secret = GetCryptoCallback(privKey).Decrypt(IPublicKeyAlgorithmTags.X25519, peerKey);
		}
		else if (ecPubKey.CurveOid.Equals(IEdECObjectIdentifiers.id_X448)) {
			if (pEnc.Length != 1 + X448PublicKeyParameters.KeySize || 0x40 != pEnc[0]) {
				throw new System.ArgumentException("Invalid Curve448 public key");
			}
			// skip the 0x40 header byte.
			X448PublicKeyParameters peerKey = new X448PublicKeyParameters(pEnc, 1);
			secret = GetCryptoCallback(privKey).Decrypt(IPublicKeyAlgorithmTags.X448, peerKey);
		}
		else {
			ECPublicKeyParameters peerKey = DecodePeerKey(ecPubKey, pEnc);
			secret = GetCryptoCallback(privKey).Decrypt(IPublicKeyAlgorithmTags.Ecdh, peerKey);
		}
		hashAlgorithm = (sbyte)ecPubKey.HashAlgorithm;
		symmetricKeyAlgorithm = (sbyte)ecPubKey.SymmetricKeyAlgorithm;
		userKeyingMaterial = Rfc6637Utilities.CreateUserKeyingMaterial(pubKeyPacket, new BcKeyFingerprintCalculator());
		rfc6637KDFCalculator = new Rfc6637kdfCalculator((new BcPgpDigestCalculatorProvider()).Get(hashAlgorithm), symmetricKeyAlgorithm);
		KeyParameter key = new KeyParameter(rfc6637KDFCalculator.CreateKey(secret, userKeyingMaterial));
		byte[] unwrapped = UnwrapSessionData(keyEnc, symmetricKeyAlgorithm, key);
		return PgpPad.UnpadSessionData(unwrapped);
	}

	internal static ECPublicKeyParameters DecodePeerKey(ECPublicBcpgKey publicKey, byte[] peerKey) {
		DerObjectIdentifier curveOID = publicKey.CurveOid;
		X9ECParameters x9 = BcUtil.GetX9Parameters(curveOID);
		ECNamedDomainParameters parameters = new ECNamedDomainParameters(curveOID, x9.Curve, x9.G, x9.N, x9.H);
		ECPoint pubPoint = BcUtil.DecodePoint(new BigInteger(peerKey), parameters.Curve);
		return new ECPublicKeyParameters(pubPoint, parameters);
	}

	private byte[] RecoverX448SessionData(byte[][] secKeyData, int pkeskVersion, AsymmetricKeyParameter privKey) {
		byte[][] ephemeralKeyAndKeyEnc = AbstractPublicKeyDataDecryptorFactory.ParseXDHEncSessionKey(secKeyData[0], X448PublicBcpgKey.Length, ContainsSKAlg(pkeskVersion));
		byte[] ephemeralKey = ephemeralKeyAndKeyEnc[0];
		byte[] keyEnc = ephemeralKeyAndKeyEnc[1];
		byte[] secret = GetCryptoCallback(privKey).Decrypt(IPublicKeyAlgorithmTags.X448, new X448PublicKeyParameters(ephemeralKey));
		byte[] hkdfOut = Rfc6637kdfCalculator.CreateKey(IHashAlgorithmTags.Sha512, ISymmetricKeyAlgorithmTags.Aes256, Arrays.Concatenate(ephemeralKey, GetPublicKeyPacket().Key.GetEncoded(), secret), "OpenPGP X448");
		return UnwrapSessionData(keyEnc, ISymmetricKeyAlgorithmTags.Aes128, new KeyParameter(hkdfOut));
	}

	private byte[] RecoverX25519SessionData(byte[][] secKeyData, int pkeskVersion, AsymmetricKeyParameter privKey) {
		byte[][] ephemeralKeyAndKeyEnc = AbstractPublicKeyDataDecryptorFactory.ParseXDHEncSessionKey(secKeyData[0], X25519PublicBcpgKey.Length, ContainsSKAlg(pkeskVersion));
		byte[] ephemeralKey = ephemeralKeyAndKeyEnc[0];
		byte[] keyEnc = ephemeralKeyAndKeyEnc[1];
		byte[] secret = GetCryptoCallback(privKey).Decrypt(IPublicKeyAlgorithmTags.X25519, new X25519PublicKeyParameters(ephemeralKey));
		byte[] hkdfOut = Rfc6637kdfCalculator.CreateKey(IHashAlgorithmTags.Sha256, ISymmetricKeyAlgorithmTags.Aes128, Arrays.Concatenate(ephemeralKey, GetPublicKeyPacket().Key.GetEncoded(), secret), "OpenPGP X25519");
		return UnwrapSessionData(keyEnc, ISymmetricKeyAlgorithmTags.Aes128, new KeyParameter(hkdfOut));
	}

	/// <summary>
	/// The decryption procedure of RFC 9980 sec. 4.2.4: parse ecdhCipherText || mlkemCipherText || len ||
	/// [symAlgId] || C, decapsulate both components, recombine the key shares into the KEK (sec. 4.2.1) and
	/// unwrap the session key with AES-256 key wrap. For a v3 packet the symmetric algorithm MUST be AES and
	/// the unwrapped key length MUST match it (sec. 4.3.1).
	/// </summary>
	private byte[] RecoverMLKEMCompositeSessionData(int keyAlgorithm, byte[][] secKeyData, int pkeskVersion, AsymmetricKeyParameter privKey) {
		PublicKeyPacket pubKeyPacket = GetPublicKeyPacket();
		if (((int)pubKeyPacket.Algorithm) != keyAlgorithm) {
			// sec. 4.2.4 step 3: the own and the extracted algorithm ID MUST match
			throw new PgpException("PKESK public key algorithm " + keyAlgorithm + " does not match the key's algorithm " + ((int)pubKeyPacket.Algorithm));
		}
		MLKemCompositePublicBcpgKey compositeKey = (MLKemCompositePublicBcpgKey)pubKeyPacket.Key;
		bool containsSKAlg = ContainsSKAlg(pkeskVersion);
		byte[][] parts = Rfc9980Utils.ParseEncryptedSessionKey(secKeyData[0], keyAlgorithm, containsSKAlg);
		byte[] ecdhCipherText = parts[0];
		byte[] mlkemCipherText = parts[1];
		byte[] wrapped = parts[2];
		BcPublicKeyCryptoCallback callback = GetCryptoCallback(privKey);
		// ECDH-KEM.Decaps (sec. 4.1.1)
		byte[] ecdhKeyShare;
		if (keyAlgorithm == IPublicKeyAlgorithmTags.Mlkem768X25519) {
			ecdhKeyShare = callback.Decrypt(IPublicKeyAlgorithmTags.X25519, new X25519PublicKeyParameters(ecdhCipherText));
		}
		else {
			ecdhKeyShare = callback.Decrypt(IPublicKeyAlgorithmTags.X448, new X448PublicKeyParameters(ecdhCipherText));
		}
		// ML-KEM.Decaps (sec. 4.1.2)
		byte[] mlkemKeyShare = callback.Decrypt(keyAlgorithm, new byte[][] { mlkemCipherText });
		// multiKeyCombine (sec. 4.2.1)
		byte[] kek = Rfc9980Utils.DeriveKEK((new BcPgpDigestCalculatorProvider()).Get(IHashAlgorithmTags.Sha3_256), mlkemKeyShare, ecdhKeyShare, ecdhCipherText, compositeKey.ECDHPublicKey, keyAlgorithm);
		byte[] sessionKey = UnwrapSessionData(wrapped, Rfc9980Utils.KeyWrapAlgorithm, new KeyParameter(kek));
		if (containsSKAlg) {
			Rfc9980Utils.CheckV3SessionKey(parts[3][0] & 0xff, sessionKey);
		}
		return sessionKey;
	}

	// OpenPGP v4
	public override IPgpDataDecryptor CreateDataDecryptor(bool withIntegrityPacket, int encAlgorithm, byte[] key) {
		IBlockCipher engine = BcImplProvider.CreateBlockCipher(encAlgorithm);
		return BcUtil.CreateDataDecryptor(withIntegrityPacket, engine, key);
	}

	// OpenPGP v5
	public override IPgpDataDecryptor CreateDataDecryptor(AeadEncDataPacket aeadEncDataPacket, PgpSessionKey sessionKey) {
		return BcAeadUtil.CreateOpenPgpV5DataDecryptor(aeadEncDataPacket, sessionKey);
	}

	// OpenPGP v6
	public override IPgpDataDecryptor CreateDataDecryptor(SymmetricEncIntegrityPacket seipd, PgpSessionKey sessionKey) {
		return BcAeadUtil.CreateOpenPgpV6DataDecryptor(seipd, sessionKey);
	}

	/// <summary>
	/// Return the callback used for the raw private-key operations. Subclasses backing the key with a
	/// hardware device override this to route those operations to the device.
	/// </summary>
	/// <value>crypto callback</value>
	/// <exception cref="PgpException">if the crypto callback cannot be instantiated</exception>
	/// <remarks>Deprecated. use <see cref="BcPublicKeyDataDecryptorFactory.CryptoCallback"/> instead</remarks>
	protected virtual BcPublicKeyCryptoCallback CryptoCallback {
		get {
			if (pgpPrivKey == null) {
				throw new PgpException("External private key material. Overwrite this method to delegate public-key crypto operation.");
			}
			return new BcPublicKeyDataDecryptorFactory.DefaultBcPublicKeyCryptoCallback(KEY_CONVERTER.GetPrivateKey(pgpPrivKey));
		}
	}

	/// <summary>
	/// Return the callback used for the raw private-key operations. Subclasses backing the key with a
	/// hardware device override this to route those operations to the device.
	/// </summary>
	/// <returns>crypto callback</returns>
	protected virtual BcPublicKeyCryptoCallback GetCryptoCallback(AsymmetricKeyParameter privKey) {
		return new BcPublicKeyDataDecryptorFactory.DefaultBcPublicKeyCryptoCallback(privKey);
	}

	internal partial class DefaultBcPublicKeyCryptoCallback : BcPublicKeyCryptoCallback {
		internal readonly AsymmetricKeyParameter privKey;

		public DefaultBcPublicKeyCryptoCallback(AsymmetricKeyParameter privKey) {
			this.privKey = privKey;
		}

		public override byte[] Decrypt(int keyAlgorithm, byte[][] pEnc) {
			switch (keyAlgorithm) {
			case IPublicKeyAlgorithmTags.RsaGeneral:
			case IPublicKeyAlgorithmTags.RsaEncrypt:
				return DecryptRSA(keyAlgorithm, pEnc[0]);
			case IPublicKeyAlgorithmTags.ElgamalEncrypt:
			case IPublicKeyAlgorithmTags.ElgamalGeneral:
				return DecryptElGamal(keyAlgorithm, pEnc);
			case IPublicKeyAlgorithmTags.Mlkem768X25519:
			case IPublicKeyAlgorithmTags.Mlkem1024X448:
				// ML-KEM.Decaps of the composite's post-quantum component: pEnc[0] is the ML-KEM
				// ciphertext, the result the ML-KEM key share (RFC 9980 sec. 4.1.2)
				return (new MLKemExtractor((MLKemPrivateKeyParameters)ComponentKey(true))).ExtractSecret(pEnc[0]);
			}
			throw new PgpException("Unsupported key algorithm: " + keyAlgorithm);
		}

		public override byte[] Decrypt(int keyAlgorithm, AsymmetricKeyParameter peerKey) {
			switch (keyAlgorithm) {
			case IPublicKeyAlgorithmTags.Ecdh:
				return BcUtil.GetSecret(new ECDHRawAgreement(), privKey, peerKey);
			case IPublicKeyAlgorithmTags.X25519:
				return BcUtil.GetSecret(new X25519Agreement(), ComponentKey(false), peerKey);
			case IPublicKeyAlgorithmTags.X448:
				return BcUtil.GetSecret(new X448Agreement(), ComponentKey(false), peerKey);
			}
			throw new PgpException("Unsupported key algorithm: " + keyAlgorithm);
		}

		/// <summary>
		/// Return the private key to operate with: the requested component of an RFC 9980 composite key, or
		/// the key itself when it is not composite.
		/// </summary>
		internal AsymmetricKeyParameter ComponentKey(bool postQuantum) {
			if (privKey is BcPgpCompositeKeyParameters) {
				BcPgpCompositeKeyParameters comp = (BcPgpCompositeKeyParameters)privKey;
				return postQuantum ? comp.PostQuantumKey : comp.TraditionalKey;
			}
			if (postQuantum) {
				throw new PgpException("ML-KEM decapsulation requires an RFC 9980 composite private key");
			}
			return privKey;
		}

		internal byte[] DecryptRSA(int keyAlgorithm, byte[] sessionKey) {
			BufferedAsymmetricBlockCipher c1 = BcPublicKeyDataDecryptorFactory.GetBufferedAsymmetricBlockCipher(keyAlgorithm, privKey);
			c1.ProcessBytes(sessionKey, 0, sessionKey.Length);
			return c1.DoFinal();
		}

		internal byte[] DecryptElGamal(int keyAlgorithm, byte[][] secKeyData) {
			BufferedAsymmetricBlockCipher c1 = BcPublicKeyDataDecryptorFactory.GetBufferedAsymmetricBlockCipher(keyAlgorithm, privKey);
			ElGamalPrivateKeyParameters parms = (ElGamalPrivateKeyParameters)privKey;
			int size = (parms.Parameters.P.BitLength() + 7) / 8;
			byte[] tmp = new byte[size];
			byte[] bi = secKeyData[0];
			// encoded MPI
			BcPublicKeyDataDecryptorFactory.ProcessEncodedMpi(c1, size, tmp, bi);
			bi = secKeyData[1];
			// encoded MPI
			Arrays.Fill(tmp, unchecked((byte)(0)));
			BcPublicKeyDataDecryptorFactory.ProcessEncodedMpi(c1, size, tmp, bi);
			return c1.DoFinal();
		}
	}

	public static byte[] UnwrapSessionData(byte[] keyEnc, int symmetricKeyAlgorithm, KeyParameter key) {
		IWrapper c = BcImplProvider.CreateWrapper(symmetricKeyAlgorithm);
		c.Init(false, key);
		return c.Unwrap(keyEnc, 0, keyEnc.Length);
	}
}
