namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using CipherKeyGenerator = Org.BouncyCastle.Crypto.CipherKeyGenerator;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DesEdeKeyGenerator = Org.BouncyCastle.Crypto.Generators.DesEdeKeyGenerator;
using DesKeyGenerator = Org.BouncyCastle.Crypto.Generators.DesKeyGenerator;
using IGMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.IGMObjectIdentifiers;
using IKisaObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Kisa.IKisaObjectIdentifiers;
using INsriObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Nsri.INsriObjectIdentifiers;
using INttObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Ntt.INttObjectIdentifiers;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Factory methods for generating secret key generators for symmetric ciphers.</summary>
public partial class CipherKeyGeneratorFactory {
	private CipherKeyGeneratorFactory() {
	}

	/// <summary>Create a key generator for the passed in Object Identifier.</summary>
	/// <param name="algorithm">the Object Identifier indicating the algorithn the generator is for.</param>
	/// <param name="random">a source of random to initialise the generator with.</param>
	/// <returns>an initialised CipherKeyGenerator.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the algorithm cannot be identified.</remarks>
	public static CipherKeyGenerator CreateKeyGenerator(DerObjectIdentifier algorithm, SecureRandom random) {
		if (INistObjectIdentifiers.IdAes128Cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (INistObjectIdentifiers.IdAes192Cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (INistObjectIdentifiers.IdAes256Cbc.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 256);
		}
		else if (INistObjectIdentifiers.IdAes128Gcm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (INistObjectIdentifiers.IdAes192Gcm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (INistObjectIdentifiers.IdAes256Gcm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 256);
		}
		else if (INistObjectIdentifiers.IdAes128Ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (INistObjectIdentifiers.IdAes192Ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 192);
		}
		else if (INistObjectIdentifiers.IdAes256Ccm.Equals(algorithm)) {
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
		else if (IGMObjectIdentifiers.sms4_gcm.Equals(algorithm) || IGMObjectIdentifiers.sms4_ccm.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (IPkcsObjectIdentifiers.DesEde3Cbc.Equals(algorithm)) {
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
		else if (IPkcsObjectIdentifiers.rc4.Equals(algorithm)) {
			return CreateCipherKeyGenerator(random, 128);
		}
		else if (IPkcsObjectIdentifiers.RC2Cbc.Equals(algorithm)) {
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
