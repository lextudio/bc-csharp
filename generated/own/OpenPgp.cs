// The interface of the C# library for OpenPGP, which works with keys and passphrases directly, on top of the operators of the Java library.
using System;
using System.IO;
using Org.BouncyCastle.Bcpg.OpenPgp.Bc;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Bcpg.OpenPgp {
	static class Direct {
		internal static readonly IKeyFingerPrintCalculator Fingerprint = new BcKeyFingerprintCalculator();
		internal static readonly BcPgpKeyConverter Converter = new();

		internal static byte[] Key(int algorithm, S2k s2k, byte[] passphrase) =>
			PgpUtilities.MakeKeyFromPassPhraseRaw((SymmetricKeyAlgorithmTag)algorithm, s2k, passphrase).GetKey();

		internal static IPgpDigestCalculator Sha1(bool use) => use ? new Sha1pgpDigestCalculator() : null;

		internal static PbeSecretKeyEncryptor Encryptor(SymmetricKeyAlgorithmTag algorithm, byte[] passphrase, SecureRandom random, bool md5 = false) =>
			algorithm == SymmetricKeyAlgorithmTag.Null ? null : new RawEncryptor((int)algorithm, passphrase, random, md5);

		internal static IPgpContentSignerBuilder Signer(PublicKeyAlgorithmTag key, HashAlgorithmTag hash, SecureRandom random = null) =>
			new BcPgpContentSignerBuilder((int)key, (int)hash).SetSecureRandom(random);
	}

	/// <summary>Protects a secret key with the bytes of a passphrase, whatever its encoding is.</summary>
	sealed class RawEncryptor(int algorithm, byte[] passphrase, SecureRandom random, bool md5)
		: PbeSecretKeyEncryptor(algorithm, md5 ? new BcPgpDigestCalculatorProvider().Get((int)HashAlgorithmTag.MD5) : new Sha1pgpDigestCalculator(), CryptoServicesRegistrar.GetSecureRandom(random), null) {
		byte[] iv;

		public override byte[] GetKey() => Direct.Key(encAlgorithm, s2k, passphrase);

		public override byte[] EncryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen) => EncryptKeyData(key, null, keyData, keyOff, keyLen);

		public override byte[] EncryptKeyData(byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen) {
			var engine = BcImplProvider.CreateBlockCipher(encAlgorithm);
			this.iv = iv ?? SecureRandom.GetNextBytes(random, engine.GetBlockSize());
			try { return BcUtil.ProcessBufferedBlockCipher(true, engine, key, this.iv, keyData, keyOff, keyLen); }
			catch (InvalidCipherTextException e) { throw new PgpException("encryption failed: " + e.Message, e); }
		}

		public override byte[] GetCipherIV() => iv;
	}

	sealed class RawDecryptor(byte[] passphrase) : PbeSecretKeyDecryptor(null, new BcPgpDigestCalculatorProvider()) {
		public override byte[] MakeKeyFromPassPhrase(int keyAlgorithm, S2k s2k) => Direct.Key(keyAlgorithm, s2k, passphrase);

		public override byte[] RecoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen) {
			try { return BcUtil.ProcessBufferedBlockCipher(false, BcImplProvider.CreateBlockCipher(encAlgorithm), key, iv, keyData, keyOff, keyLen); }
			catch (InvalidCipherTextException e) { throw new PgpException("decryption failed: " + e.Message, e); }
		}

		public override byte[] RecoverKeyData(int encAlgorithm, int aeadAlgorithm, byte[] s2kKey, byte[] iv, int packetTag, int keyVersion, byte[] keyData, byte[] pubkeyData) =>
			BcAeadUtil.ProcessAeadKeyData(false, encAlgorithm, aeadAlgorithm, s2kKey, iv, packetTag, keyVersion, keyData, 0, keyData.Length, pubkeyData);
	}

	sealed class RawDataDecryptor(byte[] passphrase) : BcPbeDataDecryptorFactory(null, new BcPgpDigestCalculatorProvider()) {
		public override byte[] MakeKeyFromPassPhrase(int keyAlgorithm, S2k s2k) => Direct.Key(keyAlgorithm, s2k, passphrase);
	}

	sealed class RawMethod(byte[] passphrase, S2k s2k) : BcPbeKeyEncryptionMethodGenerator((char[])null) {
		public override byte[] GetKey(int encAlgorithm) {
			Use(s2k);
			return Direct.Key(encAlgorithm, s2k, passphrase);
		}
	}

	public abstract partial class PbeKeyEncryptionMethodGenerator {
		internal void Use(S2k s2k) => this.s2k = s2k;
	}

	public partial class PgpPublicKey {
		public PgpPublicKey(PublicKeyPacket publicKeyPacket) : this(publicKeyPacket, Direct.Fingerprint) { }

		public PgpPublicKey(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter pubKey, DateTime time)
			: this(Packet(algorithm, pubKey, time), Direct.Fingerprint) { }

		static PublicKeyPacket Packet(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter key, DateTime time) => key.IsPrivate
			? throw new ArgumentException("Expected a public key", nameof(key))
			: Direct.Converter.GetPGPPublicKey((int)algorithm, null, key, Org.BouncyCastle.Sharpen.NetTypes.ToDate(time)).PublicKeyPacket;

		public AsymmetricKeyParameter GetKey() => Direct.Converter.GetPublicKey(this);
	}

	public partial class PgpPrivateKey {
		public PgpPrivateKey(long keyID, PublicKeyPacket publicKeyPacket, AsymmetricKeyParameter privateKey)
			: this(keyID, publicKeyPacket, Direct.Converter.GetPGPPrivateKey(new PgpPublicKey(publicKeyPacket), Private(privateKey)).GetPrivateKeyDataPacket()) { }

		static AsymmetricKeyParameter Private(AsymmetricKeyParameter key) => key.IsPrivate ? key : throw new ArgumentException("Expected a private key", nameof(key));

		public AsymmetricKeyParameter Key => Direct.Converter.GetPrivateKey(this);
	}

	public partial class PgpKeyPair {
		public PgpKeyPair(PublicKeyAlgorithmTag algorithm, AsymmetricCipherKeyPair keyPair, DateTime time) : this(algorithm, keyPair.Public, keyPair.Private, time) { }

		public PgpKeyPair(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter pubKey, AsymmetricKeyParameter privKey, DateTime time) : this(new PgpPublicKey(algorithm, pubKey, time), privKey) { }

		PgpKeyPair(PgpPublicKey pub, AsymmetricKeyParameter privKey) : this(pub, new PgpPrivateKey(pub.KeyId, pub.PublicKeyPacket, privKey)) { }

		public PgpKeyPair AsSubkey() => AsSubkey(Direct.Fingerprint);
	}

	public partial class PgpSecretKey {
		internal PgpSecretKey(PgpPrivateKey privKey, PgpPublicKey pubKey, SymmetricKeyAlgorithmTag encAlgorithm, byte[] rawPassPhrase, bool clearPassPhrase, bool useSha1, SecureRandom rand, bool isMasterKey)
			: this(privKey, pubKey, Direct.Sha1(useSha1), isMasterKey, Direct.Encryptor(encAlgorithm, rawPassPhrase, rand)) {
			if (clearPassPhrase && rawPassPhrase != null) Array.Clear(rawPassPhrase, 0, rawPassPhrase.Length);
		}

		public PgpPrivateKey ExtractPrivateKeyRaw(byte[] rawPassPhrase) => ExtractPrivateKeyWith(new RawDecryptor(rawPassPhrase));

		public PgpPrivateKey ExtractPrivateKey(char[] passPhrase) => ExtractPrivateKeyRaw(PgpUtilities.EncodePassPhrase(passPhrase, utf8: false));

		public PgpPrivateKey ExtractPrivateKeyUtf8(char[] passPhrase) => ExtractPrivateKeyRaw(PgpUtilities.EncodePassPhrase(passPhrase, utf8: true));

		public static PgpSecretKey CopyWithNewPasswordRaw(PgpSecretKey key, byte[] rawOldPassPhrase, byte[] rawNewPassPhrase, SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand) =>
			CopyWithNewPassword(key, new RawDecryptor(rawOldPassPhrase), Direct.Encryptor(newEncAlgorithm, rawNewPassPhrase, rand, key.PublicKey.Version < 4));

		public static PgpSecretKey CopyWithNewPassword(PgpSecretKey key, char[] oldPassPhrase, char[] newPassPhrase, SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand) =>
			CopyWithNewPasswordRaw(key, PgpUtilities.EncodePassPhrase(oldPassPhrase, false), PgpUtilities.EncodePassPhrase(newPassPhrase, false), newEncAlgorithm, rand);

		public static PgpSecretKey CopyWithNewPasswordUtf8(PgpSecretKey key, char[] oldPassPhrase, char[] newPassPhrase, SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand) =>
			CopyWithNewPasswordRaw(key, PgpUtilities.EncodePassPhrase(oldPassPhrase, true), PgpUtilities.EncodePassPhrase(newPassPhrase, true), newEncAlgorithm, rand);
	}

	public partial class PgpSecretKeyRing {
		public PgpSecretKeyRing(byte[] encoding) : this(encoding, Direct.Fingerprint) { }

		public PgpSecretKeyRing(Stream inputStream) : this(Org.BouncyCastle.Sharpen.InputStream.From(inputStream), Direct.Fingerprint) { }

		public static PgpSecretKeyRing CopyWithNewPassword(PgpSecretKeyRing ring, char[] oldPassPhrase, char[] newPassPhrase, SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand) =>
			CopyWithNewPassword(ring, new RawDecryptor(PgpUtilities.EncodePassPhrase(oldPassPhrase, false)), Direct.Encryptor(newEncAlgorithm, PgpUtilities.EncodePassPhrase(newPassPhrase, false), rand));
	}

	public partial class PgpPublicKeyRing {
		public PgpPublicKeyRing(byte[] encoding) : this(encoding, Direct.Fingerprint) { }

		public PgpPublicKeyRing(Stream inputStream) : this(Org.BouncyCastle.Sharpen.InputStream.From(inputStream), Direct.Fingerprint) { }
	}

	public partial class PgpKeyRingGenerator {
		readonly SecureRandom rand;

		public PgpKeyRingGenerator(int certificationLevel, PgpKeyPair masterKey, string id, SymmetricKeyAlgorithmTag encAlgorithm, byte[] rawPassPhrase, bool useSha1, PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
			: this(certificationLevel, masterKey, id, encAlgorithm, HashAlgorithmTag.Sha1, rawPassPhrase, useSha1, hashedPackets, unhashedPackets, rand) { }

		public PgpKeyRingGenerator(int certificationLevel, PgpKeyPair masterKey, string id, SymmetricKeyAlgorithmTag encAlgorithm, HashAlgorithmTag hashAlgorithm, byte[] rawPassPhrase, bool useSha1, PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
			: this(certificationLevel, masterKey, id, Direct.Sha1(useSha1), hashedPackets, unhashedPackets, Direct.Signer(masterKey.PublicKey.Algorithm, hashAlgorithm, rand), Direct.Encryptor(encAlgorithm, rawPassPhrase, rand)) => this.rand = rand;

		public void AddSubKey(PgpKeyPair keyPair, HashAlgorithmTag hashAlgorithm) => AddSubKey(keyPair, hashedPcks, unhashedPcks, hashAlgorithm);

		public void AddSubKey(PgpKeyPair keyPair, HashAlgorithmTag hashAlgorithm, HashAlgorithmTag primaryKeyBindingHashAlgorithm) => AddSubKey(keyPair, hashedPcks, unhashedPcks, hashAlgorithm, primaryKeyBindingHashAlgorithm);

		public void AddSubKey(PgpKeyPair keyPair, PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets, HashAlgorithmTag hashAlgorithm) {
			try {
				var binding = new PgpSignatureGenerator(primaryKey.PublicKey.Algorithm, hashAlgorithm);
				binding.InitSign(PgpSignature.SubkeyBinding, primaryKey.PrivateKey, rand);
				binding.SetHashedSubpackets(hashedPackets);
				binding.SetUnhashedSubpackets(unhashedPackets);
				var signatures = new Org.BouncyCastle.Sharpen.ArrayList<PgpSignature>();
				signatures.Add(binding.GenerateCertification(primaryKey.PublicKey, keyPair.PublicKey));
				keys.Add(new PgpSecretKey(keyPair.PrivateKey, new PgpPublicKey(keyPair.PublicKey, null, signatures), checksumCalculator, keyEncryptor));
			} catch (Exception e) when (e is not PgpException) { throw new PgpException("exception adding subkey: ", e); }
		}

		public void AddSubKey(PgpKeyPair keyPair, PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets, HashAlgorithmTag hashAlgorithm, HashAlgorithmTag primaryKeyBindingHashAlgorithm) {
			var back = new PgpSignatureGenerator(keyPair.PublicKey.Algorithm, primaryKeyBindingHashAlgorithm);
			back.InitSign(PgpSignature.PrimaryKeyBinding, keyPair.PrivateKey, rand);
			var packets = new PgpSignatureSubpacketGenerator(hashedPackets);
			packets.AddEmbeddedSignature(false, back.GenerateCertification(primaryKey.PublicKey, keyPair.PublicKey));
			AddSubKey(keyPair, packets.Generate(), unhashedPackets, hashAlgorithm);
		}
	}

	public partial class PgpSignatureGenerator {
		public PgpSignatureGenerator(PublicKeyAlgorithmTag keyAlgorithm, HashAlgorithmTag hashAlgorithm) : this(Direct.Signer(keyAlgorithm, hashAlgorithm)) { }

		public PgpSignatureGenerator(PublicKeyAlgorithmTag keyAlgorithm, HashAlgorithmTag hashAlgorithm, int version) : this(Direct.Signer(keyAlgorithm, hashAlgorithm), version) { }

		public PgpSignatureGenerator(PublicKeyAlgorithmTag keyAlgorithm, HashAlgorithmTag hashAlgorithm, PgpPublicKey signingKey) : this(Direct.Signer(keyAlgorithm, hashAlgorithm), signingKey) { }

		public PgpSignatureGenerator(PublicKeyAlgorithmTag keyAlgorithm, HashAlgorithmTag hashAlgorithm, PgpPublicKey signingKey, int version) : this(Direct.Signer(keyAlgorithm, hashAlgorithm), signingKey, version) { }

		public void InitSign(int sigType, PgpPrivateKey privKey) => InitSign(sigType, privKey, null);

		public void InitSign(int sigType, PgpPrivateKey privKey, SecureRandom random) {
			if (privKey == null) throw new ArgumentNullException(nameof(privKey));
			(contentSignerBuilder as BcPgpContentSignerBuilder)?.SetSecureRandom(random);
			try { Init(sigType, privKey); }
			catch (InvalidKeyException e) { throw new PgpException("invalid key.", e); }
		}
	}

	public partial class PgpEncryptedDataList { public PgpEncryptedData this[int index] => Get(index); }

	public partial class PgpLiteralData { public static readonly DateTime Now = DateTime.UnixEpoch; }

	public partial class PgpSignatureSubpacketVector { public SignatureSubpacketTag[] GetCriticalTags() => Array.ConvertAll(GetCriticalTagNumbers(), t => (SignatureSubpacketTag)t); }

	public partial class PgpV3SignatureGenerator {
		public PgpV3SignatureGenerator(PublicKeyAlgorithmTag keyAlgorithm, HashAlgorithmTag hashAlgorithm) : this(Direct.Signer(keyAlgorithm, hashAlgorithm)) { }

		public void InitSign(int sigType, PgpPrivateKey privKey) => InitSign(sigType, privKey, null);

		public void InitSign(int sigType, PgpPrivateKey privKey, SecureRandom random) {
			if (privKey == null) throw new ArgumentNullException(nameof(privKey));
			(contentSignerBuilder as BcPgpContentSignerBuilder)?.SetSecureRandom(random);
			try { Init(sigType, privKey); }
			catch (InvalidKeyException e) { throw new PgpException("invalid key.", e); }
		}
	}

	public partial class PgpSignature {
		public void InitVerify(PgpPublicKey pubKey) => Init(new BcPgpContentVerifierBuilderProvider(), pubKey);
	}

	public partial class PgpOnePassSignature {
		public void InitVerify(PgpPublicKey pubKey) => Init(new BcPgpContentVerifierBuilderProvider(), pubKey);
	}

	public partial class PgpEncryptedDataGenerator {
		public PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag encAlgorithm) : this(encAlgorithm, false) { }

		public PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag encAlgorithm, bool withIntegrityPacket) : this(encAlgorithm, withIntegrityPacket, CryptoServicesRegistrar.GetSecureRandom()) { }

		public PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag encAlgorithm, SecureRandom random) : this(encAlgorithm, false, random) { }

		public PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag encAlgorithm, bool withIntegrityPacket, SecureRandom random) : this(Builder(encAlgorithm, withIntegrityPacket, random)) => forceSessionKey = false;

		public PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag encAlgorithm, SecureRandom random, bool oldFormat) : this(Builder(encAlgorithm, false, random), oldFormat) => forceSessionKey = false;

		static IPgpDataEncryptorBuilder Builder(SymmetricKeyAlgorithmTag algorithm, bool withIntegrityPacket, SecureRandom random) =>
			new BcPgpDataEncryptorBuilder((int)algorithm).SetWithIntegrityPacket(withIntegrityPacket).SetSecureRandom(random ?? throw new ArgumentNullException(nameof(random)));

		public void AddMethod(char[] passPhrase, HashAlgorithmTag s2kDigest) => AddMethod(passPhrase, s2kDigest, 0x60);

		public void AddMethodUtf8(char[] passPhrase, HashAlgorithmTag s2kDigest) => AddMethodUtf8(passPhrase, s2kDigest, 0x60);

		public void AddMethodRaw(byte[] rawPassPhrase, HashAlgorithmTag s2kDigest) => AddMethodRaw(rawPassPhrase, s2kDigest, 0x60);

		public void AddMethod(char[] passPhrase, HashAlgorithmTag s2kDigest, int itCount) => AddMethodRaw(PgpUtilities.EncodePassPhrase(passPhrase, false), s2kDigest, itCount);

		public void AddMethodUtf8(char[] passPhrase, HashAlgorithmTag s2kDigest, int itCount) => AddMethodRaw(PgpUtilities.EncodePassPhrase(passPhrase, true), s2kDigest, itCount);

		public void AddMethodRaw(byte[] rawPassPhrase, HashAlgorithmTag s2kDigest, int itCount) =>
			AddMethod(new RawMethod(rawPassPhrase, new S2k(s2kDigest, SecureRandom.GetNextBytes(rand, 8), itCount)).SetSecureRandom(rand));

		public void AddMethod(PgpPublicKey key) => AddMethod(key, sessionKeyObfuscation: true);

		public void AddMethod(PgpPublicKey key, bool sessionKeyObfuscation) {
			if (!key.IsEncryptionKey) throw new ArgumentException("passed in key not an encryption key!", nameof(key));
			AddMethod(new BcPublicKeyKeyEncryptionMethodGenerator(key).SetSecureRandom(rand).SetSessionKeyObfuscation(sessionKeyObfuscation));
		}
	}

	public partial class PgpPbeEncryptedData {
		public Stream GetDataStreamRaw(byte[] rawPassPhrase) => GetDataStream(new RawDataDecryptor(rawPassPhrase));

		public Stream GetDataStream(char[] passPhrase) => GetDataStreamRaw(PgpUtilities.EncodePassPhrase(passPhrase, false));

		public Stream GetDataStreamUtf8(char[] passPhrase) => GetDataStreamRaw(PgpUtilities.EncodePassPhrase(passPhrase, true));
	}

	public partial class PgpPublicKeyEncryptedData {
		public SymmetricKeyAlgorithmTag GetSymmetricAlgorithm(PgpPrivateKey privKey) => (SymmetricKeyAlgorithmTag)GetSymmetricAlgorithm(new BcPublicKeyDataDecryptorFactory(privKey));

		public Stream GetDataStream(PgpPrivateKey privKey) => GetDataStream(new BcPublicKeyDataDecryptorFactory(privKey));
	}

	public partial class PgpSignatureSubpacketGenerator {
		public void SetRevocationReason(bool isCritical, RevocationReasonTag reason, string description) => SetRevocationReason(isCritical, (byte)reason, description);
	}
}

namespace Org.BouncyCastle.Bcpg {
	public partial class PublicKeyPacket {
		public PublicKeyPacket(byte version, PublicKeyAlgorithmTag algorithm, DateTime time, IBcpgKey key) : this(version, (int)algorithm, Org.BouncyCastle.Sharpen.NetTypes.ToDate(time), key) { }
		public virtual byte VersionByte => (byte)Version;
	}
	public partial class PublicSubkeyPacket {
		public PublicSubkeyPacket(byte version, PublicKeyAlgorithmTag algorithm, DateTime time, IBcpgKey key) : this(version, (int)algorithm, Org.BouncyCastle.Sharpen.NetTypes.ToDate(time), key) { }
	}
	public partial class SignatureSubpacket { public SignatureSubpacketTag SubpacketType => (SignatureSubpacketTag)type; }
	public partial class UserAttributeSubpacket { public UserAttributeSubpacketTag SubpacketType => (UserAttributeSubpacketTag)type; }
	public partial class S2k { public Argon2Params Argon2Config => type == Argon2 ? new Argon2Params(iv, passes, parallelism, memorySizeExponent) : null; public partial class Argon2Params { public int MemorySizeExponent => memSizeExp; } }
}
