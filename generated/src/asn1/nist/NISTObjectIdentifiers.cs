namespace Org.BouncyCastle.Asn1.Nist;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 *
 * NIST:
 *     iso/itu(2) joint-assign(16) us(840) organization(1) gov(101) csor(3)
 */
public partial interface NistObjectIdentifiers {
	//
	// nistalgorithms(4)
	//
	/* 2.16.840.1.101.3.4 -- algorithms */
	public static readonly DerObjectIdentifier NistAlgorithm = new DerObjectIdentifier("2.16.840.1.101.3.4");

	/* 2.16.840.1.101.3.4.2 */
	public static readonly DerObjectIdentifier HashAlgs = NistObjectIdentifiers.NistAlgorithm.Branch("2");

	/* 2.16.840.1.101.3.4.2.1 */
	public static readonly DerObjectIdentifier IdSha256 = NistObjectIdentifiers.HashAlgs.Branch("1");

	/* 2.16.840.1.101.3.4.2.2 */
	public static readonly DerObjectIdentifier IdSha384 = NistObjectIdentifiers.HashAlgs.Branch("2");

	/* 2.16.840.1.101.3.4.2.3 */
	public static readonly DerObjectIdentifier IdSha512 = NistObjectIdentifiers.HashAlgs.Branch("3");

	/* 2.16.840.1.101.3.4.2.4 */
	public static readonly DerObjectIdentifier IdSha224 = NistObjectIdentifiers.HashAlgs.Branch("4");

	/* 2.16.840.1.101.3.4.2.5 */
	public static readonly DerObjectIdentifier IdSha512_224 = NistObjectIdentifiers.HashAlgs.Branch("5");

	/* 2.16.840.1.101.3.4.2.6 */
	public static readonly DerObjectIdentifier IdSha512_256 = NistObjectIdentifiers.HashAlgs.Branch("6");

	/* 2.16.840.1.101.3.4.2.7 */
	public static readonly DerObjectIdentifier IdSha3_224 = NistObjectIdentifiers.HashAlgs.Branch("7");

	/* 2.16.840.1.101.3.4.2.8 */
	public static readonly DerObjectIdentifier IdSha3_256 = NistObjectIdentifiers.HashAlgs.Branch("8");

	/* 2.16.840.1.101.3.4.2.9 */
	public static readonly DerObjectIdentifier IdSha3_384 = NistObjectIdentifiers.HashAlgs.Branch("9");

	/* 2.16.840.1.101.3.4.2.10 */
	public static readonly DerObjectIdentifier IdSha3_512 = NistObjectIdentifiers.HashAlgs.Branch("10");

	/* 2.16.840.1.101.3.4.2.11 */
	public static readonly DerObjectIdentifier IdShake128 = NistObjectIdentifiers.HashAlgs.Branch("11");

	/* 2.16.840.1.101.3.4.2.12 */
	public static readonly DerObjectIdentifier IdShake256 = NistObjectIdentifiers.HashAlgs.Branch("12");

	/* 2.16.840.1.101.3.4.2.13 */
	public static readonly DerObjectIdentifier IdHMacWithSha3_224 = NistObjectIdentifiers.HashAlgs.Branch("13");

	/* 2.16.840.1.101.3.4.2.14 */
	public static readonly DerObjectIdentifier IdHMacWithSha3_256 = NistObjectIdentifiers.HashAlgs.Branch("14");

	/* 2.16.840.1.101.3.4.2.15 */
	public static readonly DerObjectIdentifier IdHMacWithSha3_384 = NistObjectIdentifiers.HashAlgs.Branch("15");

	/* 2.16.840.1.101.3.4.2.16 */
	public static readonly DerObjectIdentifier IdHMacWithSha3_512 = NistObjectIdentifiers.HashAlgs.Branch("16");

	/* 2.16.840.1.101.3.4.2.17 */
	public static readonly DerObjectIdentifier IdShake128Len = NistObjectIdentifiers.HashAlgs.Branch("17");

	/* 2.16.840.1.101.3.4.2.18 */
	public static readonly DerObjectIdentifier IdShake256Len = NistObjectIdentifiers.HashAlgs.Branch("18");

	/* 2.16.840.1.101.3.4.2.19 */
	public static readonly DerObjectIdentifier IdKmacWithShake128 = NistObjectIdentifiers.HashAlgs.Branch("19");

	/* 2.16.840.1.101.3.4.2.20 */
	public static readonly DerObjectIdentifier IdKmacWithShake256 = NistObjectIdentifiers.HashAlgs.Branch("20");

	/* 2.16.840.1.101.3.4.2.21 */
	public static readonly DerObjectIdentifier IdKmac128 = NistObjectIdentifiers.HashAlgs.Branch("21");

	/* 2.16.840.1.101.3.4.2.22 */
	public static readonly DerObjectIdentifier IdKmac256 = NistObjectIdentifiers.HashAlgs.Branch("22");

	/*
	 * 2.16.840.1.101.3.4.1
	 */
	public static readonly DerObjectIdentifier Aes = NistObjectIdentifiers.NistAlgorithm.Branch("1");

	/*
	 * 2.16.840.1.101.3.4.1.1
	 */
	public static readonly DerObjectIdentifier IdAes128Ecb = NistObjectIdentifiers.Aes.Branch("1");

	/*
	 * 2.16.840.1.101.3.4.1.2
	 */
	public static readonly DerObjectIdentifier IdAes128Cbc = NistObjectIdentifiers.Aes.Branch("2");

	/*
	 * 2.16.840.1.101.3.4.1.3
	 */
	public static readonly DerObjectIdentifier IdAes128Ofb = NistObjectIdentifiers.Aes.Branch("3");

	/*
	 * 2.16.840.1.101.3.4.1.4
	 */
	public static readonly DerObjectIdentifier IdAes128Cfb = NistObjectIdentifiers.Aes.Branch("4");

	/*
	 * 2.16.840.1.101.3.4.1.5
	 */
	public static readonly DerObjectIdentifier IdAes128Wrap = NistObjectIdentifiers.Aes.Branch("5");

	/*
	 * 2.16.840.1.101.3.4.1.6
	 */
	public static readonly DerObjectIdentifier IdAes128Gcm = NistObjectIdentifiers.Aes.Branch("6");

	/*
	 * 2.16.840.1.101.3.4.1.7
	 */
	public static readonly DerObjectIdentifier IdAes128Ccm = NistObjectIdentifiers.Aes.Branch("7");

	/*
	 * 2.16.840.1.101.3.4.1.8
	 */
	public static readonly DerObjectIdentifier IdAes128WrapPad = NistObjectIdentifiers.Aes.Branch("8");

	/*
	 * 2.16.840.1.101.3.4.1.9
	 */
	public static readonly DerObjectIdentifier IdAes128GMac = NistObjectIdentifiers.Aes.Branch("9");

	/*
	 * 2.16.840.1.101.3.4.1.21
	 */
	public static readonly DerObjectIdentifier IdAes192Ecb = NistObjectIdentifiers.Aes.Branch("21");

	/*
	 * 2.16.840.1.101.3.4.1.22
	 */
	public static readonly DerObjectIdentifier IdAes192Cbc = NistObjectIdentifiers.Aes.Branch("22");

	/*
	 * 2.16.840.1.101.3.4.1.23
	 */
	public static readonly DerObjectIdentifier IdAes192Ofb = NistObjectIdentifiers.Aes.Branch("23");

	/*
	 * 2.16.840.1.101.3.4.1.24
	 */
	public static readonly DerObjectIdentifier IdAes192Cfb = NistObjectIdentifiers.Aes.Branch("24");

	/*
	 * 2.16.840.1.101.3.4.1.25
	 */
	public static readonly DerObjectIdentifier IdAes192Wrap = NistObjectIdentifiers.Aes.Branch("25");

	/*
	 * 2.16.840.1.101.3.4.1.26
	 */
	public static readonly DerObjectIdentifier IdAes192Gcm = NistObjectIdentifiers.Aes.Branch("26");

	/*
	 * 2.16.840.1.101.3.4.1.27
	 */
	public static readonly DerObjectIdentifier IdAes192Ccm = NistObjectIdentifiers.Aes.Branch("27");

	/*
	 * 2.16.840.1.101.3.4.1.28
	 */
	public static readonly DerObjectIdentifier IdAes192WrapPad = NistObjectIdentifiers.Aes.Branch("28");

	/*
	 * 2.16.840.1.101.3.4.1.29
	 */
	public static readonly DerObjectIdentifier IdAes192GMac = NistObjectIdentifiers.Aes.Branch("29");

	/*
	 * 2.16.840.1.101.3.4.1.41
	 */
	public static readonly DerObjectIdentifier IdAes256Ecb = NistObjectIdentifiers.Aes.Branch("41");

	/*
	 * 2.16.840.1.101.3.4.1.42
	 */
	public static readonly DerObjectIdentifier IdAes256Cbc = NistObjectIdentifiers.Aes.Branch("42");

	/*
	 * 2.16.840.1.101.3.4.1.43
	 */
	public static readonly DerObjectIdentifier IdAes256Ofb = NistObjectIdentifiers.Aes.Branch("43");

	/*
	 * 2.16.840.1.101.3.4.1.44
	 */
	public static readonly DerObjectIdentifier IdAes256Cfb = NistObjectIdentifiers.Aes.Branch("44");

	/*
	 * 2.16.840.1.101.3.4.1.45
	 */
	public static readonly DerObjectIdentifier IdAes256Wrap = NistObjectIdentifiers.Aes.Branch("45");

	/*
	 * 2.16.840.1.101.3.4.1.46
	 */
	public static readonly DerObjectIdentifier IdAes256Gcm = NistObjectIdentifiers.Aes.Branch("46");

	/*
	 * 2.16.840.1.101.3.4.1.47
	 */
	public static readonly DerObjectIdentifier IdAes256Ccm = NistObjectIdentifiers.Aes.Branch("47");

	/*
	 * 2.16.840.1.101.3.4.1.48
	 */
	public static readonly DerObjectIdentifier IdAes256WrapPad = NistObjectIdentifiers.Aes.Branch("48");

	/*
	 * 2.16.840.1.101.3.4.1.49
	 */
	public static readonly DerObjectIdentifier IdAes256GMac = NistObjectIdentifiers.Aes.Branch("49");

	//
	// signatures
	//
	/*
	 * 2.16.840.1.101.3.4.3
	 */
	public static readonly DerObjectIdentifier SigAlgs = NistObjectIdentifiers.NistAlgorithm.Branch("3");

	public static readonly DerObjectIdentifier IdDsaWithSha2 = NistObjectIdentifiers.SigAlgs;

	/* 2.16.840.1.101.3.4.3.1 */
	public static readonly DerObjectIdentifier DsaWithSha224 = NistObjectIdentifiers.SigAlgs.Branch("1");

	/* 2.16.840.1.101.3.4.3.2 */
	public static readonly DerObjectIdentifier DsaWithSha256 = NistObjectIdentifiers.SigAlgs.Branch("2");

	/* 2.16.840.1.101.3.4.3.3 */
	public static readonly DerObjectIdentifier DsaWithSha384 = NistObjectIdentifiers.SigAlgs.Branch("3");

	/* 2.16.840.1.101.3.4.3.4 */
	public static readonly DerObjectIdentifier DsaWithSha512 = NistObjectIdentifiers.SigAlgs.Branch("4");

	/* 2.16.840.1.101.3.4.3.5 */
	public static readonly DerObjectIdentifier IdDsaWithSha3_224 = NistObjectIdentifiers.SigAlgs.Branch("5");

	/* 2.16.840.1.101.3.4.3.6 */
	public static readonly DerObjectIdentifier IdDsaWithSha3_256 = NistObjectIdentifiers.SigAlgs.Branch("6");

	/* 2.16.840.1.101.3.4.3.7 */
	public static readonly DerObjectIdentifier IdDsaWithSha3_384 = NistObjectIdentifiers.SigAlgs.Branch("7");

	/* 2.16.840.1.101.3.4.3.8 */
	public static readonly DerObjectIdentifier IdDsaWithSha3_512 = NistObjectIdentifiers.SigAlgs.Branch("8");

	// ECDSA with SHA-3
	/* 2.16.840.1.101.3.4.3.9 */
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_224 = NistObjectIdentifiers.SigAlgs.Branch("9");

	/* 2.16.840.1.101.3.4.3.10 */
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_256 = NistObjectIdentifiers.SigAlgs.Branch("10");

	/* 2.16.840.1.101.3.4.3.11 */
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_384 = NistObjectIdentifiers.SigAlgs.Branch("11");

	/* 2.16.840.1.101.3.4.3.12 */
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_512 = NistObjectIdentifiers.SigAlgs.Branch("12");

	// RSA PKCS #1 v1.5 Signature with SHA-3 family.
	/* 2.16.840.1.101.3.4.3.13 */
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_224 = NistObjectIdentifiers.SigAlgs.Branch("13");

	/* 2.16.840.1.101.3.4.3.14 */
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_256 = NistObjectIdentifiers.SigAlgs.Branch("14");

	/* 2.16.840.1.101.3.4.3.15 */
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_384 = NistObjectIdentifiers.SigAlgs.Branch("15");

	/* 2.16.840.1.101.3.4.3.16 */
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_512 = NistObjectIdentifiers.SigAlgs.Branch("16");

	// "pure" ML-DSA
	/* 2.16.840.1.101.3.4.3.17 */
	public static readonly DerObjectIdentifier id_ml_dsa_44 = NistObjectIdentifiers.SigAlgs.Branch("17");

	/* 2.16.840.1.101.3.4.3.18 */
	public static readonly DerObjectIdentifier id_ml_dsa_65 = NistObjectIdentifiers.SigAlgs.Branch("18");

	/* 2.16.840.1.101.3.4.3.19 */
	public static readonly DerObjectIdentifier id_ml_dsa_87 = NistObjectIdentifiers.SigAlgs.Branch("19");

	// "pre-hash" ML-DSA
	/* 2.16.840.1.101.3.4.3.32 */
	public static readonly DerObjectIdentifier id_hash_ml_dsa_44_with_sha512 = NistObjectIdentifiers.SigAlgs.Branch("32");

	/* 2.16.840.1.101.3.4.3.33 */
	public static readonly DerObjectIdentifier id_hash_ml_dsa_65_with_sha512 = NistObjectIdentifiers.SigAlgs.Branch("33");

	/* 2.16.840.1.101.3.4.3.34 */
	public static readonly DerObjectIdentifier id_hash_ml_dsa_87_with_sha512 = NistObjectIdentifiers.SigAlgs.Branch("34");

	// "pure" SLH-DSA
	/* 2.16.840.1.101.3.4.3.20 */
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_128s = NistObjectIdentifiers.SigAlgs.Branch("20");

	/* 2.16.840.1.101.3.4.3.21 */
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_128f = NistObjectIdentifiers.SigAlgs.Branch("21");

	/* 2.16.840.1.101.3.4.3.22 */
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_192s = NistObjectIdentifiers.SigAlgs.Branch("22");

	/* 2.16.840.1.101.3.4.3.23 */
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_192f = NistObjectIdentifiers.SigAlgs.Branch("23");

	/* 2.16.840.1.101.3.4.3.24 */
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_256s = NistObjectIdentifiers.SigAlgs.Branch("24");

	/* 2.16.840.1.101.3.4.3.25 */
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_256f = NistObjectIdentifiers.SigAlgs.Branch("25");

	/* 2.16.840.1.101.3.4.3.26 */
	public static readonly DerObjectIdentifier id_slh_dsa_shake_128s = NistObjectIdentifiers.SigAlgs.Branch("26");

	/* 2.16.840.1.101.3.4.3.27 */
	public static readonly DerObjectIdentifier id_slh_dsa_shake_128f = NistObjectIdentifiers.SigAlgs.Branch("27");

	/* 2.16.840.1.101.3.4.3.28 */
	public static readonly DerObjectIdentifier id_slh_dsa_shake_192s = NistObjectIdentifiers.SigAlgs.Branch("28");

	/* 2.16.840.1.101.3.4.3.29 */
	public static readonly DerObjectIdentifier id_slh_dsa_shake_192f = NistObjectIdentifiers.SigAlgs.Branch("29");

	/* 2.16.840.1.101.3.4.3.30 */
	public static readonly DerObjectIdentifier id_slh_dsa_shake_256s = NistObjectIdentifiers.SigAlgs.Branch("30");

	/* 2.16.840.1.101.3.4.3.31 */
	public static readonly DerObjectIdentifier id_slh_dsa_shake_256f = NistObjectIdentifiers.SigAlgs.Branch("31");

	// "pre-hash" SLH-DSA
	/* 2.16.840.1.101.3.4.3.35 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_128s_with_sha256 = NistObjectIdentifiers.SigAlgs.Branch("35");

	/* 2.16.840.1.101.3.4.3.36 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_128f_with_sha256 = NistObjectIdentifiers.SigAlgs.Branch("36");

	/* 2.16.840.1.101.3.4.3.37 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_192s_with_sha512 = NistObjectIdentifiers.SigAlgs.Branch("37");

	/* 2.16.840.1.101.3.4.3.38 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_192f_with_sha512 = NistObjectIdentifiers.SigAlgs.Branch("38");

	/* 2.16.840.1.101.3.4.3.39 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_256s_with_sha512 = NistObjectIdentifiers.SigAlgs.Branch("39");

	/* 2.16.840.1.101.3.4.3.40 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_256f_with_sha512 = NistObjectIdentifiers.SigAlgs.Branch("40");

	/* 2.16.840.1.101.3.4.3.41 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_128s_with_shake128 = NistObjectIdentifiers.SigAlgs.Branch("41");

	/* 2.16.840.1.101.3.4.3.42 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_128f_with_shake128 = NistObjectIdentifiers.SigAlgs.Branch("42");

	/* 2.16.840.1.101.3.4.3.43 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_192s_with_shake256 = NistObjectIdentifiers.SigAlgs.Branch("43");

	/* 2.16.840.1.101.3.4.3.44 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_192f_with_shake256 = NistObjectIdentifiers.SigAlgs.Branch("44");

	/* 2.16.840.1.101.3.4.3.45 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_256s_with_shake256 = NistObjectIdentifiers.SigAlgs.Branch("45");

	/* 2.16.840.1.101.3.4.3.46 */
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_256f_with_shake256 = NistObjectIdentifiers.SigAlgs.Branch("46");

	//
	// KEMs - Key-Establishment Mechanisms
	//
	/*
	 * 2.16.840.1.101.3.4.4
	 */
	public static readonly DerObjectIdentifier kems = NistObjectIdentifiers.NistAlgorithm.Branch("4");

	// ML-KEM
	/* 2.16.840.1.101.3.4.4.1 */
	public static readonly DerObjectIdentifier id_alg_ml_kem_512 = NistObjectIdentifiers.kems.Branch("1");

	/* 2.16.840.1.101.3.4.4.2 */
	public static readonly DerObjectIdentifier id_alg_ml_kem_768 = NistObjectIdentifiers.kems.Branch("2");

	/* 2.16.840.1.101.3.4.4.3 */
	public static readonly DerObjectIdentifier id_alg_ml_kem_1024 = NistObjectIdentifiers.kems.Branch("3");
}
