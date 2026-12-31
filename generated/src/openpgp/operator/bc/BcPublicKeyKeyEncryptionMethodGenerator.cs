namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECDHPublicBcpgKey = Org.BouncyCastle.Bcpg.ECDHPublicBcpgKey;
using ECDHRawAgreement = Org.BouncyCastle.Crypto.Agreement.ECDHRawAgreement;
using ECKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters;
using ECKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using MLKemCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositePublicBcpgKey;
using MLKemGenerator = Org.BouncyCastle.Crypto.Kems.MLKemGenerator;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpPad = Org.BouncyCastle.Bcpg.OpenPgp.PgpPad;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PublicKeyKeyEncryptionMethodGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PublicKeyKeyEncryptionMethodGenerator;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using Rfc6637Utilities = Org.BouncyCastle.Bcpg.OpenPgp.Rfc6637Utilities;
using Rfc9980Utils = Org.BouncyCastle.Bcpg.OpenPgp.Rfc9980Utils;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using X25519Agreement = Org.BouncyCastle.Crypto.Agreement.X25519Agreement;
using X25519KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X25519KeyGenerationParameters;
using X25519KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X25519KeyPairGenerator;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448Agreement = Org.BouncyCastle.Crypto.Agreement.X448Agreement;
using X448KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X448KeyGenerationParameters;
using X448KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X448KeyPairGenerator;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;

/// <summary>A method generator for supporting public key based encryption operations.</summary>
public partial class BcPublicKeyKeyEncryptionMethodGenerator : PublicKeyKeyEncryptionMethodGenerator {
	private const byte X_HDR = 0x40;

	private SecureRandom random;

	private BcPgpKeyConverter keyConverter = new BcPgpKeyConverter();

	/// <summary>
	/// Create a public key encryption method generator with the method to be based on the passed in key.
	/// </summary>
	/// <param name="key">the public key to use for encryption.</param>
	public BcPublicKeyKeyEncryptionMethodGenerator(PgpPublicKey key) : base(key) {
	}

	/// <summary>Provide a user defined source of randomness.</summary>
	/// <param name="random">the secure random to be used.</param>
	/// <returns>the current generator.</returns>
	public virtual BcPublicKeyKeyEncryptionMethodGenerator SetSecureRandom(SecureRandom random) {
		this.random = random;
		return this;
	}

	internal sealed class IEphPubEncodingOperation_1 : BcPublicKeyKeyEncryptionMethodGenerator.IEphPubEncodingOperation {
		internal IEphPubEncodingOperation_1(BcPublicKeyKeyEncryptionMethodGenerator outer_) {
			this.outer_ = outer_;
		}

		public void GetEphPubEncoding(AsymmetricKeyParameter publicKey, byte[] ephPubEncoding) {
			((X25519PublicKeyParameters)publicKey).Encode(ephPubEncoding, 0);
		}

		internal readonly BcPublicKeyKeyEncryptionMethodGenerator outer_;
	}

	internal sealed class IEphPubEncodingOperation_2 : BcPublicKeyKeyEncryptionMethodGenerator.IEphPubEncodingOperation {
		internal IEphPubEncodingOperation_2(BcPublicKeyKeyEncryptionMethodGenerator outer_) {
			this.outer_ = outer_;
		}

		public void GetEphPubEncoding(AsymmetricKeyParameter publicKey, byte[] ephPubEncoding) {
			((X448PublicKeyParameters)publicKey).Encode(ephPubEncoding, 0);
		}

		internal readonly BcPublicKeyKeyEncryptionMethodGenerator outer_;
	}

	protected override byte[] EncryptSessionInfo(PgpPublicKey pubKey, byte[] sessionKey, byte symAlgId, bool isV3) {
		try {
			AsymmetricKeyParameter cryptoPublicKey = keyConverter.GetPublicKey(pubKey);
			PublicKeyPacket pubKeyPacket = pubKey.PublicKeyPacket;
			// ECDH
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.Ecdh) {
				ECDHPublicBcpgKey ecPubKey = (ECDHPublicBcpgKey)pubKeyPacket.Key;
				byte[] sessionInfo = CreateSessionInfo(isV3 ? symAlgId : unchecked((byte)(0)), sessionKey);
				byte[] userKeyingMaterial = Rfc6637Utilities.CreateUserKeyingMaterial(pubKeyPacket, new BcKeyFingerprintCalculator());
				// Legacy X25519
				if (BcUtil.IsX25519(ecPubKey.CurveOid)) {
					AsymmetricCipherKeyPair ephKp = GetAsymmetricCipherKeyPair(new X25519KeyPairGenerator(), new X25519KeyGenerationParameters(random));
					byte[] secret = BcUtil.GetSecret(new X25519Agreement(), ephKp.Private, cryptoPublicKey);
					byte[] ephPubEncoding = new byte[1 + X25519PublicKeyParameters.KeySize];
					ephPubEncoding[0] = X_HDR;
					((X25519PublicKeyParameters)ephKp.Public).Encode(ephPubEncoding, 1);
					return EncryptSessionInfoWithECDHKey(sessionInfo, secret, userKeyingMaterial, ephPubEncoding, (sbyte)ecPubKey.HashAlgorithm, (sbyte)ecPubKey.SymmetricKeyAlgorithm);
				}
				else if (ecPubKey.CurveOid.Equals(IEdECObjectIdentifiers.id_X448)) {
					AsymmetricCipherKeyPair ephKp = GetAsymmetricCipherKeyPair(new X448KeyPairGenerator(), new X448KeyGenerationParameters(random));
					byte[] secret = BcUtil.GetSecret(new X448Agreement(), ephKp.Private, cryptoPublicKey);
					byte[] ephPubEncoding = new byte[1 + X448PublicKeyParameters.KeySize];
					ephPubEncoding[0] = X_HDR;
					((X448PublicKeyParameters)ephKp.Public).Encode(ephPubEncoding, 1);
					return EncryptSessionInfoWithECDHKey(sessionInfo, secret, userKeyingMaterial, ephPubEncoding, (sbyte)ecPubKey.HashAlgorithm, (sbyte)ecPubKey.SymmetricKeyAlgorithm);
				}
				else {
					AsymmetricCipherKeyPair ephKp = GetAsymmetricCipherKeyPair(new ECKeyPairGenerator(), new ECKeyGenerationParameters(((ECPublicKeyParameters)cryptoPublicKey).Parameters, random));
					byte[] secret = BcUtil.GetSecret(new ECDHRawAgreement(), ephKp.Private, cryptoPublicKey);
					byte[] ephPubEncoding = ((ECPublicKeyParameters)ephKp.Public).Q.GetEncoded(false);
					return EncryptSessionInfoWithECDHKey(sessionInfo, secret, userKeyingMaterial, ephPubEncoding, (sbyte)ecPubKey.HashAlgorithm, (sbyte)ecPubKey.SymmetricKeyAlgorithm);
				}
			}
			else if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.X25519) {
				return EncryptSessionInfoWithX25519X448Key(pubKeyPacket, sessionKey, IHashAlgorithmTags.Sha256, ISymmetricKeyAlgorithmTags.Aes128, "X25519", new X25519KeyPairGenerator(), new X25519KeyGenerationParameters(random), new X25519Agreement(), cryptoPublicKey, X25519PublicKeyParameters.KeySize, new IEphPubEncodingOperation_1(this), isV3 ? symAlgId : unchecked((byte)(0)));
			}
			else if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.X448) {
				return EncryptSessionInfoWithX25519X448Key(pubKeyPacket, sessionKey, IHashAlgorithmTags.Sha512, ISymmetricKeyAlgorithmTags.Aes256, "X448", new X448KeyPairGenerator(), new X448KeyGenerationParameters(random), new X448Agreement(), cryptoPublicKey, X448PublicKeyParameters.KeySize, new IEphPubEncodingOperation_2(this), isV3 ? symAlgId : unchecked((byte)(0)));
			}
			else if (PublicKeyUtils.IsMLKEMCompositeAlgorithm(((int)pubKey.Algorithm))) {
				return EncryptSessionInfoWithMLKEMCompositeKey(pubKeyPacket, (BcPgpCompositeKeyParameters)cryptoPublicKey, sessionKey, isV3 ? symAlgId : unchecked((byte)(0)), isV3);
			}
			else {
				IAsymmetricBlockCipher c = BcImplProvider.CreatePublicKeyCipher(((int)pubKey.Algorithm));
				c.Init(true, new ParametersWithRandom(cryptoPublicKey, random));
				byte[] sessionInfo = CreateSessionInfo(isV3 ? symAlgId : unchecked((byte)(0)), sessionKey);
				return c.ProcessBlock(sessionInfo, 0, sessionInfo.Length);
			}
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("exception encrypting session info: " + e.Message, e);
		}
	}

	internal partial interface IEphPubEncodingOperation {
		void GetEphPubEncoding(AsymmetricKeyParameter publicKey, byte[] ephPubEncoding);
	}

	internal sealed class IEphPubEncodingOperationLambda(System.Action<AsymmetricKeyParameter, byte[]> body) : IEphPubEncodingOperation {
		public void GetEphPubEncoding(AsymmetricKeyParameter a0, byte[] a1) {
			body(a0, a1);
		}
	}

	/// <summary>Encrypt the session info.</summary>
	/// <param name="sessionInfo">sym alg ID (if v3 PKESK) + session key + 2 octets checksum</param>
	/// <param name="secret">shared secret</param>
	/// <param name="userKeyingMaterial">UKM</param>
	/// <param name="ephPubEncoding">ephemeral public key encoding</param>
	/// <param name="hashAlgorithm">hash algorithm</param>
	/// <param name="symmetricKeyAlgorithm">symmetric key algorithm</param>
	/// <returns>encrypted session key</returns>
	/// <exception cref="PgpException"></exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-ecdh-algorithm"/>
	/// <remarks>Throws <c>IOException</c></remarks>
	private byte[] EncryptSessionInfoWithECDHKey(byte[] sessionInfo, byte[] secret, byte[] userKeyingMaterial, byte[] ephPubEncoding, int hashAlgorithm, int symmetricKeyAlgorithm) {
		// Prepare shared-secret public key
		Rfc6637kdfCalculator rfc6637KDFCalculator = new Rfc6637kdfCalculator((new BcPgpDigestCalculatorProvider()).Get(hashAlgorithm), symmetricKeyAlgorithm);
		KeyParameter key = new KeyParameter(rfc6637KDFCalculator.CreateKey(secret, userKeyingMaterial));
		// session info is padded to an 8-octet granularity using the method described in RFC8018.
		byte[] paddedSessionData = PgpPad.PadSessionData(sessionInfo, sessionKeyObfuscation);
		// wrap the padded session info using the shared-secret public key
		// https://www.rfc-editor.org/rfc/rfc9580.html#section-11.5-16
		return PublicKeyKeyEncryptionMethodGenerator.GetSessionInfo((new MPInteger(new BigInteger(1, ephPubEncoding))).GetEncoded(), unchecked((byte)(0)), GetWrapper(symmetricKeyAlgorithm, key, paddedSessionData));
	}

	private byte[] EncryptSessionInfoWithX25519X448Key(PublicKeyPacket pubKeyPacket, byte[] sessionKey, int hashAlgorithm, int symmetricKeyAlgorithm, string algorithmName, IAsymmetricCipherKeyPairGenerator gen, KeyGenerationParameters parameters, IRawAgreement agreement, AsymmetricKeyParameter cryptoPublicKey, int keySize, BcPublicKeyKeyEncryptionMethodGenerator.IEphPubEncodingOperation ephPubEncodingOperation, byte optSymAlgId) {
		AsymmetricCipherKeyPair ephKp = GetAsymmetricCipherKeyPair(gen, parameters);
		byte[] secret = BcUtil.GetSecret(agreement, ephKp.Private, cryptoPublicKey);
		byte[] ephPubEncoding = new byte[keySize];
		ephPubEncodingOperation.GetEphPubEncoding(ephKp.Public, ephPubEncoding);
		KeyParameter key = new KeyParameter(Rfc6637kdfCalculator.CreateKey(hashAlgorithm, symmetricKeyAlgorithm, Arrays.Concatenate(ephPubEncoding, pubKeyPacket.Key.GetEncoded(), secret), "OpenPGP " + algorithmName));
		return PublicKeyKeyEncryptionMethodGenerator.GetSessionInfo(ephPubEncoding, optSymAlgId, GetWrapper(symmetricKeyAlgorithm, key, sessionKey));
	}

	/// <summary>
	/// The encryption procedure of RFC 9980 sec. 4.2.3: X25519/X448-KEM and ML-KEM encapsulate independently,
	/// the two key shares feed the SHA3-256 key combiner (sec. 4.2.1) that yields the KEK, and the session key
	/// is wrapped with AES-256 key wrap (RFC 3394). The algorithm-specific PKESK field is
	/// ecdhCipherText || mlkemCipherText || len || [symAlgId] || C, the symmetric algorithm octet appearing in
	/// the clear in a v3 packet only (sec. 4.3.1).
	/// </summary>
	private byte[] EncryptSessionInfoWithMLKEMCompositeKey(PublicKeyPacket pubKeyPacket, BcPgpCompositeKeyParameters recipientKey, byte[] sessionKey, byte optSymAlgId, bool isV3) {
		int algorithm = ((int)pubKeyPacket.Algorithm);
		MLKemCompositePublicBcpgKey compositeKey = (MLKemCompositePublicBcpgKey)pubKeyPacket.Key;
		if (isV3 && !Rfc9980Utils.IsAllowedV3PKESKSymmetricAlgorithm(optSymAlgId & 0xff)) {
			throw new PgpException("v3 PKESK packet of an ML-KEM composite scheme MUST use AES-128, AES-192 or AES-256 (RFC 9980 sec. 4.3.1), got symmetric algorithm " + (optSymAlgId & 0xff));
		}
		// ECDH-KEM.Encaps (sec. 4.1.1): the ephemeral public key is the ciphertext, the shared coordinate the key share
		AsymmetricCipherKeyPair ephKp;
		byte[] ecdhCipherText;
		byte[] ecdhKeyShare;
		if (algorithm == IPublicKeyAlgorithmTags.Mlkem768X25519) {
			ephKp = GetAsymmetricCipherKeyPair(new X25519KeyPairGenerator(), new X25519KeyGenerationParameters(random));
			ecdhCipherText = ((X25519PublicKeyParameters)ephKp.Public).GetEncoded();
			ecdhKeyShare = BcUtil.GetSecret(new X25519Agreement(), ephKp.Private, recipientKey.TraditionalKey);
		}
		else {
			ephKp = GetAsymmetricCipherKeyPair(new X448KeyPairGenerator(), new X448KeyGenerationParameters(random));
			ecdhCipherText = ((X448PublicKeyParameters)ephKp.Public).GetEncoded();
			ecdhKeyShare = BcUtil.GetSecret(new X448Agreement(), ephKp.Private, recipientKey.TraditionalKey);
		}
		// ML-KEM.Encaps (sec. 4.1.2)
		ISecretWithEncapsulation mlkemEnc = (new MLKemGenerator(random)).GenerateEncapsulated(recipientKey.PostQuantumKey);
		byte[] mlkemCipherText = mlkemEnc.Encapsulation;
		byte[] mlkemKeyShare = mlkemEnc.Secret;
		// multiKeyCombine (sec. 4.2.1)
		byte[] kek = Rfc9980Utils.DeriveKEK((new BcPgpDigestCalculatorProvider()).Get(IHashAlgorithmTags.Sha3_256), mlkemKeyShare, ecdhKeyShare, ecdhCipherText, compositeKey.ECDHPublicKey, algorithm);
		// C = AESKeyWrap(KEK, sessionKey) with AES-256
		byte[] wrapped = GetWrapper(Rfc9980Utils.KeyWrapAlgorithm, new KeyParameter(kek), sessionKey);
		return PublicKeyKeyEncryptionMethodGenerator.GetSessionInfo(Arrays.Concatenate(ecdhCipherText, mlkemCipherText), optSymAlgId, wrapped);
	}

	private byte[] GetWrapper(int symmetricKeyAlgorithm, KeyParameter key, byte[] sessionData) {
		IWrapper c = BcImplProvider.CreateWrapper(symmetricKeyAlgorithm);
		c.Init(true, new ParametersWithRandom(key, random));
		return c.Wrap(sessionData, 0, sessionData.Length);
	}

	private AsymmetricCipherKeyPair GetAsymmetricCipherKeyPair(IAsymmetricCipherKeyPairGenerator gen, KeyGenerationParameters parameters) {
		gen.Init(parameters);
		return gen.GenerateKeyPair();
	}
}
