namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters;
using ECKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using Ed25519KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters;
using Ed25519KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator;
using Ed448KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.Ed448KeyGenerationParameters;
using Ed448KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.Ed448KeyPairGenerator;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using MLDsaKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaKeyGenerationParameters;
using MLDsaKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.MLDsaKeyPairGenerator;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLKemKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLKemKeyGenerationParameters;
using MLKemKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpKeyPairGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGenerator;
using PgpKeyPairGeneratorProvider = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGeneratorProvider;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using RsaKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyGenerationParameters;
using RsaKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.RsaKeyPairGenerator;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SlhDsaKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaKeyGenerationParameters;
using SlhDsaKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.SlhDsaKeyPairGenerator;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using X25519KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X25519KeyGenerationParameters;
using X25519KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X25519KeyPairGenerator;
using X448KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X448KeyGenerationParameters;
using X448KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X448KeyPairGenerator;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

public partial class BcPgpKeyPairGeneratorProvider : PgpKeyPairGeneratorProvider {
	private SecureRandom random = CryptoServicesRegistrar.GetSecureRandom();

	public override PgpKeyPairGenerator Get(int version, Date creationTime) {
		return new BcPgpKeyPairGeneratorProvider.BcPgpKeyPairGenerator(version, creationTime, random);
	}

	public virtual BcPgpKeyPairGeneratorProvider SetSecureRandom(SecureRandom random) {
		this.random = random;
		return this;
	}

	internal partial class BcPgpKeyPairGenerator : PgpKeyPairGenerator {
		public BcPgpKeyPairGenerator(int version, Date creationTime, SecureRandom random) : base(version, creationTime, random, new BcKeyFingerprintCalculator()) {
		}

		public override PgpKeyPair GenerateRsaKeyPair(BigInteger exponent, int bitStrength) {
			RsaKeyPairGenerator gen = new RsaKeyPairGenerator();
			gen.Init(new RsaKeyGenerationParameters(exponent, random, bitStrength, 100));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.RSA_GENERAL, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateEd25519KeyPair() {
			Ed25519KeyPairGenerator gen = new Ed25519KeyPairGenerator();
			gen.Init(new Ed25519KeyGenerationParameters(random));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.Ed25519, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateEd448KeyPair() {
			Ed448KeyPairGenerator gen = new Ed448KeyPairGenerator();
			gen.Init(new Ed448KeyGenerationParameters(random));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.Ed448, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateX25519KeyPair() {
			X25519KeyPairGenerator gen = new X25519KeyPairGenerator();
			gen.Init(new X25519KeyGenerationParameters(random));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.X25519, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateX448KeyPair() {
			X448KeyPairGenerator gen = new X448KeyPairGenerator();
			gen.Init(new X448KeyGenerationParameters(random));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.X448, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateMLDSA65Ed25519KeyPair() {
			return GenerateMLDSACompositeKeyPair(IPublicKeyAlgorithmTags.MLDSA65_Ed25519);
		}

		public override PgpKeyPair GenerateMLDSA87Ed448KeyPair() {
			return GenerateMLDSACompositeKeyPair(IPublicKeyAlgorithmTags.MLDSA87_Ed448);
		}

		public override PgpKeyPair GenerateSLHDSAShake128sKeyPair() {
			return GenerateSLHDSAKeyPair(IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s, SlhDsaParameters.slh_dsa_shake_128s);
		}

		public override PgpKeyPair GenerateSLHDSAShake128fKeyPair() {
			return GenerateSLHDSAKeyPair(IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f, SlhDsaParameters.slh_dsa_shake_128f);
		}

		public override PgpKeyPair GenerateSLHDSAShake256sKeyPair() {
			return GenerateSLHDSAKeyPair(IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s, SlhDsaParameters.slh_dsa_shake_256s);
		}

		public override PgpKeyPair GenerateMLKEM768X25519KeyPair() {
			return GenerateMLKEMCompositeKeyPair(IPublicKeyAlgorithmTags.MLKEM768_X25519);
		}

		public override PgpKeyPair GenerateMLKEM1024X448KeyPair() {
			return GenerateMLKEMCompositeKeyPair(IPublicKeyAlgorithmTags.MLKEM1024_X448);
		}

		/*
		 * RFC 9980 sec. 5.2.1: the ML-DSA and the EdDSA component keys are generated independently.
		 */
		internal PgpKeyPair GenerateMLDSACompositeKeyPair(int algorithm) {
			CheckPQCKeyVersion(algorithm);
			AsymmetricCipherKeyPair eddsaKp;
			MLDsaParameters mldsaParams;
			if (algorithm == IPublicKeyAlgorithmTags.MLDSA65_Ed25519) {
				Ed25519KeyPairGenerator gen = new Ed25519KeyPairGenerator();
				gen.Init(new Ed25519KeyGenerationParameters(random));
				eddsaKp = gen.GenerateKeyPair();
				mldsaParams = MLDsaParameters.ml_dsa_65;
			}
			else {
				Ed448KeyPairGenerator gen = new Ed448KeyPairGenerator();
				gen.Init(new Ed448KeyGenerationParameters(random));
				eddsaKp = gen.GenerateKeyPair();
				mldsaParams = MLDsaParameters.ml_dsa_87;
			}
			MLDsaKeyPairGenerator mldsaGen = new MLDsaKeyPairGenerator();
			mldsaGen.Init(new MLDsaKeyGenerationParameters(random, mldsaParams));
			AsymmetricCipherKeyPair mldsaKp = mldsaGen.GenerateKeyPair();
			return new BcPgpKeyPair(version, algorithm, Compose(eddsaKp, mldsaKp), creationTime);
		}

		internal PgpKeyPair GenerateSLHDSAKeyPair(int algorithm, SlhDsaParameters parameters) {
			CheckPQCKeyVersion(algorithm);
			SlhDsaKeyPairGenerator gen = new SlhDsaKeyPairGenerator();
			gen.Init(new SlhDsaKeyGenerationParameters(random, parameters));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, algorithm, keyPair, creationTime);
		}

		/*
		 * RFC 9980 sec. 4.2.2: the ML-KEM and the ECDH component keys are generated independently.
		 */
		internal PgpKeyPair GenerateMLKEMCompositeKeyPair(int algorithm) {
			CheckPQCKeyVersion(algorithm);
			AsymmetricCipherKeyPair ecdhKp;
			MLKemParameters mlkemParams;
			if (algorithm == IPublicKeyAlgorithmTags.MLKEM768_X25519) {
				X25519KeyPairGenerator gen = new X25519KeyPairGenerator();
				gen.Init(new X25519KeyGenerationParameters(random));
				ecdhKp = gen.GenerateKeyPair();
				mlkemParams = MLKemParameters.ml_kem_768;
			}
			else {
				X448KeyPairGenerator gen = new X448KeyPairGenerator();
				gen.Init(new X448KeyGenerationParameters(random));
				ecdhKp = gen.GenerateKeyPair();
				mlkemParams = MLKemParameters.ml_kem_1024;
			}
			MLKemKeyPairGenerator mlkemGen = new MLKemKeyPairGenerator();
			mlkemGen.Init(new MLKemKeyGenerationParameters(random, mlkemParams));
			AsymmetricCipherKeyPair mlkemKp = mlkemGen.GenerateKeyPair();
			return new BcPgpKeyPair(version, algorithm, Compose(ecdhKp, mlkemKp), creationTime);
		}

		internal static AsymmetricCipherKeyPair Compose(AsymmetricCipherKeyPair traditional, AsymmetricCipherKeyPair postQuantum) {
			return new AsymmetricCipherKeyPair(new BcPgpCompositeKeyParameters(false, traditional.Public, postQuantum.Public), new BcPgpCompositeKeyParameters(true, traditional.Private, postQuantum.Private));
		}

		public override PgpKeyPair GenerateLegacyEd25519KeyPair() {
			if (version == PublicKeyPacket.Version6) {
				throw new PgpException("An implementation MUST NOT generate a v6 LegacyEd25519 key pair.");
			}
			Ed25519KeyPairGenerator gen = new Ed25519KeyPairGenerator();
			gen.Init(new Ed25519KeyGenerationParameters(random));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.EDDSA_LEGACY, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateLegacyX25519KeyPair() {
			if (version == PublicKeyPacket.Version6) {
				throw new PgpException("An implementation MUST NOT generate a v6 LegacyX25519 key pair.");
			}
			X25519KeyPairGenerator gen = new X25519KeyPairGenerator();
			gen.Init(new X25519KeyGenerationParameters(random));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.ECDH, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateECDHKeyPair(DerObjectIdentifier curveOID) {
			ECKeyPairGenerator gen = new ECKeyPairGenerator();
			gen.Init(new ECKeyGenerationParameters(new ECNamedDomainParameters(curveOID, BcPgpKeyPairGeneratorProvider.GetNamedCurveByOid(curveOID)), CryptoServicesRegistrar.GetSecureRandom()));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.ECDH, keyPair, creationTime);
		}

		public override PgpKeyPair GenerateECDSAKeyPair(DerObjectIdentifier curveOID) {
			ECKeyPairGenerator gen = new ECKeyPairGenerator();
			gen.Init(new ECKeyGenerationParameters(new ECNamedDomainParameters(curveOID, BcPgpKeyPairGeneratorProvider.GetNamedCurveByOid(curveOID)), CryptoServicesRegistrar.GetSecureRandom()));
			AsymmetricCipherKeyPair keyPair = gen.GenerateKeyPair();
			return new BcPgpKeyPair(version, IPublicKeyAlgorithmTags.ECDSA, keyPair, creationTime);
		}
	}

	private static X9ECParameters GetNamedCurveByOid(DerObjectIdentifier oid) {
		X9ECParameters @params = CustomNamedCurves.GetByOid(oid);
		if (@params == null) {
			@params = ECNamedCurveTable.GetByOid(oid);
		}
		return @params;
	}
}
