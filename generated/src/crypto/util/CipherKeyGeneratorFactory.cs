namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using CipherKeyGenerator = Org.BouncyCastle.Crypto.CipherKeyGenerator;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DesEdeKeyGenerator = Org.BouncyCastle.Crypto.Generators.DesEdeKeyGenerator;
using DesKeyGenerator = Org.BouncyCastle.Crypto.Generators.DesKeyGenerator;
using GMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.GMObjectIdentifiers;
using IKisaObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Kisa.IKisaObjectIdentifiers;
using INsriObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Nsri.INsriObjectIdentifiers;
using INttObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Ntt.INttObjectIdentifiers;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Factory methods for generating secret key generators for symmetric ciphers.
 */
public partial class CipherKeyGeneratorFactory {
	private CipherKeyGeneratorFactory() {
	}

	/*
	 * Create a key generator for the passed in Object Identifier.
	 *
	 * @param algorithm the Object Identifier indicating the algorithn the generator is for.
	 * @param random a source of random to initialise the generator with.
	 * @return an initialised CipherKeyGenerator.
	 * @throws IllegalArgumentException if the algorithm cannot be identified.
	 */
	public static CipherKeyGenerator CreateKeyGenerator(DerObjectIdentifier algorithm, SecureRandom random) {
		if (NistObjectIdentifiers.IdAes128Cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (NistObjectIdentifiers.IdAes192Cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (NistObjectIdentifiers.IdAes256Cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 256);
		}
		else if (NistObjectIdentifiers.IdAes128Gcm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (NistObjectIdentifiers.IdAes192Gcm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (NistObjectIdentifiers.IdAes256Gcm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 256);
		}
		else if (NistObjectIdentifiers.IdAes128Ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (NistObjectIdentifiers.IdAes192Ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (NistObjectIdentifiers.IdAes256Ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 256);
		}
		else if (INsriObjectIdentifiers.id_aria128_gcm.Equals(algorithm) || INsriObjectIdentifiers.id_aria128_ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (INsriObjectIdentifiers.id_aria192_gcm.Equals(algorithm) || INsriObjectIdentifiers.id_aria192_ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (INsriObjectIdentifiers.id_aria256_gcm.Equals(algorithm) || INsriObjectIdentifiers.id_aria256_ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 256);
		}
		else if (GMObjectIdentifiers.sms4_gcm.Equals(algorithm) || GMObjectIdentifiers.sms4_ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (PkcsObjectIdentifiers.DesEde3Cbc.Equals(algorithm)) {
			DesEdeKeyGenerator keyGen = new DesEdeKeyGenerator();
			keyGen.Init(new KeyGenerationParameters(random, 192));
			return keyGen;
		}
		else if (INttObjectIdentifiers.id_camellia128_cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (INttObjectIdentifiers.id_camellia192_cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (INttObjectIdentifiers.id_camellia256_cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 256);
		}
		else if (IKisaObjectIdentifiers.id_seedCBC.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (AlgorithmIdentifierFactory.CAST5_CBC.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (IOiwObjectIdentifiers.desCBC.Equals(algorithm)) {
			DesKeyGenerator keyGen = new DesKeyGenerator();
			keyGen.Init(new KeyGenerationParameters(random, 64));
			return keyGen;
		}
		else if (PkcsObjectIdentifiers.rc4.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (PkcsObjectIdentifiers.RC2Cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else {
			throw new System.ArgumentException("cannot recognise cipher: " + algorithm);
		}
	}

	private static CipherKeyGenerator CreateCipherKeyGenerator(SecureRandom random, int keySize) {
		CipherKeyGenerator keyGen = new CipherKeyGenerator();
		keyGen.Init(new KeyGenerationParameters(random, keySize));
		return keyGen;
	}
}
