namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Bc;

using Org.BouncyCastle.Sharpen;
using BcAeadSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcAeadSecretKeyEncryptorFactory;
using BcCfbSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcCfbSecretKeyEncryptorFactory;
using BcKeyFingerprintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcKeyFingerprintCalculator;
using BcPbeDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPbeDataDecryptorFactory;
using BcPbeKeyEncryptionMethodGenerator = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPbeKeyEncryptionMethodGenerator;
using BcPbeSecretKeyDecryptorBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPbeSecretKeyDecryptorBuilderProvider;
using BcPgpContentSignerBuilder = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPgpContentSignerBuilder;
using BcPgpContentSignerBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPgpContentSignerBuilderProvider;
using BcPgpContentVerifierBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPgpContentVerifierBuilderProvider;
using BcPgpDataEncryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPgpDataEncryptorBuilder;
using BcPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPgpDigestCalculatorProvider;
using BcPgpKeyPairGeneratorProvider = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPgpKeyPairGeneratorProvider;
using BcPgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPgpObjectFactory;
using BcPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPublicKeyDataDecryptorFactory;
using BcPublicKeyKeyEncryptionMethodGenerator = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPublicKeyKeyEncryptionMethodGenerator;
using BcSessionKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcSessionKeyDataDecryptorFactory;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using IPbeSecretKeyDecryptorBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyDecryptorBuilderProvider;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using IPgpContentSignerBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentSignerBuilder;
using IPgpContentVerifierBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifierBuilderProvider;
using IPgpDataEncryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataEncryptorBuilder;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using IPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPublicKeyDataDecryptorFactory;
using ISessionKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.ISessionKeyDataDecryptorFactory;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using OpenPgpImplementation = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpImplementation;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/// <summary>
/// Implementation of <see cref="OpenPgpImplementation"/> using Bouncy Castles implementation of OpenPGP classes.
/// </summary>
public partial class BcOpenPgpImplementation : OpenPgpImplementation {
	public override global::Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory PgpObjectFactory(InputStream packetInputStream) {
		return (new BcPgpObjectFactory(packetInputStream)).SetThrowForUnknownCriticalPackets(true);
	}

	public override IPgpContentVerifierBuilderProvider PgpContentVerifierBuilderProvider() {
		return new BcPgpContentVerifierBuilderProvider();
	}

	public override IPbeSecretKeyDecryptorBuilderProvider PbeSecretKeyDecryptorBuilderProvider() {
		return new BcPbeSecretKeyDecryptorBuilderProvider();
	}

	public override IPgpDataEncryptorBuilder PgpDataEncryptorBuilder(int symmetricKeyAlgorithm) {
		return new BcPgpDataEncryptorBuilder(symmetricKeyAlgorithm);
	}

	public override global::Org.BouncyCastle.Bcpg.OpenPgp.PublicKeyKeyEncryptionMethodGenerator PublicKeyKeyEncryptionMethodGenerator(PgpPublicKey encryptionSubkey) {
		return new BcPublicKeyKeyEncryptionMethodGenerator(encryptionSubkey);
	}

	public override global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator PbeKeyEncryptionMethodGenerator(char[] messagePassphrase) {
		return new BcPbeKeyEncryptionMethodGenerator(messagePassphrase);
	}

	public override global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator PbeKeyEncryptionMethodGenerator(char[] messagePassphrase, S2k.Argon2Params argon2Params) {
		return new BcPbeKeyEncryptionMethodGenerator(messagePassphrase, argon2Params);
	}

	public override IPgpContentSignerBuilder PgpContentSignerBuilder(int publicKeyAlgorithm, int hashAlgorithm) {
		return new BcPgpContentSignerBuilder(publicKeyAlgorithm, hashAlgorithm);
	}

	public override global::Org.BouncyCastle.Bcpg.OpenPgp.PbeDataDecryptorFactory PbeDataDecryptorFactory(char[] messagePassphrase) {
		return new BcPbeDataDecryptorFactory(messagePassphrase, PgpDigestCalculatorProvider());
	}

	public override ISessionKeyDataDecryptorFactory SessionKeyDataDecryptorFactory(PgpSessionKey sessionKey) {
		return new BcSessionKeyDataDecryptorFactory(sessionKey);
	}

	public override IPublicKeyDataDecryptorFactory PublicKeyDataDecryptorFactory(PgpPrivateKey decryptionKey) {
		return new BcPublicKeyDataDecryptorFactory(decryptionKey);
	}

	public override IPgpDigestCalculatorProvider PgpDigestCalculatorProvider() {
		return new BcPgpDigestCalculatorProvider();
	}

	public override global::Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGeneratorProvider PgpKeyPairGeneratorProvider() {
		return new BcPgpKeyPairGeneratorProvider();
	}

	public override global::Org.BouncyCastle.Bcpg.OpenPgp.PgpContentSignerBuilderProvider PgpContentSignerBuilderProvider(int hashAlgorithmId) {
		return new BcPgpContentSignerBuilderProvider(hashAlgorithmId);
	}

	public override IKeyFingerPrintCalculator KeyFingerPrintCalculator() {
		return new BcKeyFingerprintCalculator();
	}

	public override IPbeSecretKeyEncryptorFactory PbeSecretKeyEncryptorFactory(bool aead) {
		return PbeSecretKeyEncryptorFactory(aead, ISymmetricKeyAlgorithmTags.Aes128, 0x60);
	}

	public override IPbeSecretKeyEncryptorFactory PbeSecretKeyEncryptorFactory(bool aead, int symmetricKeyAlgorithm, int iterationCount) {
		if (aead) {
			return new BcAeadSecretKeyEncryptorFactory();
		}
		else {
			return new BcCfbSecretKeyEncryptorFactory(symmetricKeyAlgorithm, iterationCount);
		}
	}
}
