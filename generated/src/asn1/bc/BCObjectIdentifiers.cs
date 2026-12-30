namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Object Identifiers belonging to iso.org.dod.internet.private.enterprise.legion-of-the-bouncy-castle (1.3.6.1.4.1.22554)
 */
public partial interface BCObjectIdentifiers {
	/*
	 * iso.org.dod.internet.private.enterprise.legion-of-the-bouncy-castle
	 * <p>
	 * 1.3.6.1.4.1.22554
	 */
	public static readonly DerObjectIdentifier bc = new DerObjectIdentifier("1.3.6.1.4.1.22554");

	/*
	 * pbe(1) algorithms
	 * <p>
	 * 1.3.6.1.4.1.22554.1
	 */
	public static readonly DerObjectIdentifier bc_pbe = BCObjectIdentifiers.bc.Branch("1");

	/*
	 * SHA-1(1)
	 * <p>
	 * 1.3.6.1.4.1.22554.1.1
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha1 = BCObjectIdentifiers.bc_pbe.Branch("1");

	/*
	 * SHA-2.SHA-256; 1.3.6.1.4.1.22554.1.2.1
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha256 = BCObjectIdentifiers.bc_pbe.Branch("2.1");

	/*
	 * SHA-2.SHA-384; 1.3.6.1.4.1.22554.1.2.2
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha384 = BCObjectIdentifiers.bc_pbe.Branch("2.2");

	/*
	 * SHA-2.SHA-512; 1.3.6.1.4.1.22554.1.2.3
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha512 = BCObjectIdentifiers.bc_pbe.Branch("2.3");

	/*
	 * SHA-2.SHA-224; 1.3.6.1.4.1.22554.1.2.4
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha224 = BCObjectIdentifiers.bc_pbe.Branch("2.4");

	/*
	 * PKCS-5(1)|PKCS-12(2)
	 */
	/*
	 * SHA-1.PKCS5;  1.3.6.1.4.1.22554.1.1.1
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha1_pkcs5 = BCObjectIdentifiers.bc_pbe_sha1.Branch("1");

	/*
	 * SHA-1.PKCS12; 1.3.6.1.4.1.22554.1.1.2
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha1_pkcs12 = BCObjectIdentifiers.bc_pbe_sha1.Branch("2");

	/*
	 * SHA-256.PKCS5; 1.3.6.1.4.1.22554.1.2.1.1
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha256_pkcs5 = BCObjectIdentifiers.bc_pbe_sha256.Branch("1");

	/*
	 * SHA-256.PKCS12; 1.3.6.1.4.1.22554.1.2.1.2
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha256_pkcs12 = BCObjectIdentifiers.bc_pbe_sha256.Branch("2");

	/*
	 * AES(1) . (CBC-128(2)|CBC-192(22)|CBC-256(42))
	 */
	/*
	 * 1.3.6.1.4.1.22554.1.1.2.1.2
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha1_pkcs12_aes128_cbc = BCObjectIdentifiers.bc_pbe_sha1_pkcs12.Branch("1.2");

	/*
	 * 1.3.6.1.4.1.22554.1.1.2.1.22
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha1_pkcs12_aes192_cbc = BCObjectIdentifiers.bc_pbe_sha1_pkcs12.Branch("1.22");

	/*
	 * 1.3.6.1.4.1.22554.1.1.2.1.42
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha1_pkcs12_aes256_cbc = BCObjectIdentifiers.bc_pbe_sha1_pkcs12.Branch("1.42");

	/*
	 * 1.3.6.1.4.1.22554.1.1.2.2.2
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha256_pkcs12_aes128_cbc = BCObjectIdentifiers.bc_pbe_sha256_pkcs12.Branch("1.2");

	/*
	 * 1.3.6.1.4.1.22554.1.1.2.2.22
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha256_pkcs12_aes192_cbc = BCObjectIdentifiers.bc_pbe_sha256_pkcs12.Branch("1.22");

	/*
	 * 1.3.6.1.4.1.22554.1.1.2.2.42
	 */
	public static readonly DerObjectIdentifier bc_pbe_sha256_pkcs12_aes256_cbc = BCObjectIdentifiers.bc_pbe_sha256_pkcs12.Branch("1.42");

	/*
	 * signature(2) algorithms
	 */
	public static readonly DerObjectIdentifier bc_sig = BCObjectIdentifiers.bc.Branch("2");

	/*
	 * Sphincs-256
	 */
	public static readonly DerObjectIdentifier sphincs256 = BCObjectIdentifiers.bc_sig.Branch("1");

	public static readonly DerObjectIdentifier sphincs256_with_BLAKE512 = BCObjectIdentifiers.sphincs256.Branch("1");

	public static readonly DerObjectIdentifier sphincs256_with_SHA512 = BCObjectIdentifiers.sphincs256.Branch("2");

	public static readonly DerObjectIdentifier sphincs256_with_SHA3_512 = BCObjectIdentifiers.sphincs256.Branch("3");

	/*
	 * XMSS
	 */
	public static readonly DerObjectIdentifier xmss = BCObjectIdentifiers.bc_sig.Branch("2");

	public static readonly DerObjectIdentifier xmss_SHA256ph = BCObjectIdentifiers.xmss.Branch("1");

	public static readonly DerObjectIdentifier xmss_SHA512ph = BCObjectIdentifiers.xmss.Branch("2");

	public static readonly DerObjectIdentifier xmss_SHAKE128_512ph = BCObjectIdentifiers.xmss.Branch("3");

	public static readonly DerObjectIdentifier xmss_SHAKE256_1024ph = BCObjectIdentifiers.xmss.Branch("4");

	public static readonly DerObjectIdentifier xmss_SHA256 = BCObjectIdentifiers.xmss.Branch("5");

	public static readonly DerObjectIdentifier xmss_SHA512 = BCObjectIdentifiers.xmss.Branch("6");

	public static readonly DerObjectIdentifier xmss_SHAKE128 = BCObjectIdentifiers.xmss.Branch("7");

	public static readonly DerObjectIdentifier xmss_SHAKE256 = BCObjectIdentifiers.xmss.Branch("8");

	public static readonly DerObjectIdentifier xmss_SHAKE128ph = BCObjectIdentifiers.xmss.Branch("9");

	public static readonly DerObjectIdentifier xmss_SHAKE256ph = BCObjectIdentifiers.xmss.Branch("10");

	/*
	 * XMSS^MT
	 */
	public static readonly DerObjectIdentifier xmss_mt = BCObjectIdentifiers.bc_sig.Branch("3");

	public static readonly DerObjectIdentifier xmss_mt_SHA256ph = BCObjectIdentifiers.xmss_mt.Branch("1");

	public static readonly DerObjectIdentifier xmss_mt_SHA512ph = BCObjectIdentifiers.xmss_mt.Branch("2");

	public static readonly DerObjectIdentifier xmss_mt_SHAKE128_512ph = BCObjectIdentifiers.xmss_mt.Branch("3");

	public static readonly DerObjectIdentifier xmss_mt_SHAKE256_1024ph = BCObjectIdentifiers.xmss_mt.Branch("4");

	public static readonly DerObjectIdentifier xmss_mt_SHA256 = BCObjectIdentifiers.xmss_mt.Branch("5");

	public static readonly DerObjectIdentifier xmss_mt_SHA512 = BCObjectIdentifiers.xmss_mt.Branch("6");

	public static readonly DerObjectIdentifier xmss_mt_SHAKE128 = BCObjectIdentifiers.xmss_mt.Branch("7");

	public static readonly DerObjectIdentifier xmss_mt_SHAKE256 = BCObjectIdentifiers.xmss_mt.Branch("8");

	public static readonly DerObjectIdentifier xmss_mt_SHAKE128ph = BCObjectIdentifiers.xmss_mt.Branch("9");

	public static readonly DerObjectIdentifier xmss_mt_SHAKE256ph = BCObjectIdentifiers.xmss_mt.Branch("10");

	/*
	 * qTESLA
	 */
	public static readonly DerObjectIdentifier qTESLA = BCObjectIdentifiers.bc_sig.Branch("4");

	public static readonly DerObjectIdentifier qTESLA_Rnd1_I = BCObjectIdentifiers.qTESLA.Branch("1");

	public static readonly DerObjectIdentifier qTESLA_Rnd1_III_size = BCObjectIdentifiers.qTESLA.Branch("2");

	public static readonly DerObjectIdentifier qTESLA_Rnd1_III_speed = BCObjectIdentifiers.qTESLA.Branch("3");

	public static readonly DerObjectIdentifier qTESLA_Rnd1_p_I = BCObjectIdentifiers.qTESLA.Branch("4");

	public static readonly DerObjectIdentifier qTESLA_Rnd1_p_III = BCObjectIdentifiers.qTESLA.Branch("5");

	public static readonly DerObjectIdentifier qTESLA_p_I = BCObjectIdentifiers.qTESLA.Branch("11");

	public static readonly DerObjectIdentifier qTESLA_p_III = BCObjectIdentifiers.qTESLA.Branch("12");

	/*
	 * SPHINCS+
	 */
	public static readonly DerObjectIdentifier sphincsPlus = BCObjectIdentifiers.bc_sig.Branch("5");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_128s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("1");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_128f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("2");

	public static readonly DerObjectIdentifier sphincsPlus_shake_128s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("3");

	public static readonly DerObjectIdentifier sphincsPlus_shake_128f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("4");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_128s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("5");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_128f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("6");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_192s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("7");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_192f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("8");

	public static readonly DerObjectIdentifier sphincsPlus_shake_192s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("9");

	public static readonly DerObjectIdentifier sphincsPlus_shake_192f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("10");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_192s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("11");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_192f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("12");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_256s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("13");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_256f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("14");

	public static readonly DerObjectIdentifier sphincsPlus_shake_256s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("15");

	public static readonly DerObjectIdentifier sphincsPlus_shake_256f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("16");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_256s_r3 = BCObjectIdentifiers.sphincsPlus.Branch("17");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_256f_r3 = BCObjectIdentifiers.sphincsPlus.Branch("18");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_128s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("19");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_128f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("20");

	public static readonly DerObjectIdentifier sphincsPlus_shake_128s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("21");

	public static readonly DerObjectIdentifier sphincsPlus_shake_128f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("22");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_128s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("23");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_128f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("24");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_192s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("25");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_192f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("26");

	public static readonly DerObjectIdentifier sphincsPlus_shake_192s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("27");

	public static readonly DerObjectIdentifier sphincsPlus_shake_192f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("28");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_192s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("29");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_192f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("30");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_256s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("31");

	public static readonly DerObjectIdentifier sphincsPlus_sha2_256f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("32");

	public static readonly DerObjectIdentifier sphincsPlus_shake_256s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("33");

	public static readonly DerObjectIdentifier sphincsPlus_shake_256f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("34");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_256s_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("35");

	public static readonly DerObjectIdentifier sphincsPlus_haraka_256f_r3_simple = BCObjectIdentifiers.sphincsPlus.Branch("36");

	public static readonly DerObjectIdentifier sphincsPlus_interop = new DerObjectIdentifier("1.3.9999.6");

	/* 1.3.9999.6.4.13 OQS_OID_SPHINCSSHA2128FSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_sha2_128f = new DerObjectIdentifier("1.3.9999.6.4.13");

	/* 1.3.9999.6.4.16 OQS_OID_SPHINCSSHA2128SSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_sha2_128s = new DerObjectIdentifier("1.3.9999.6.4.16");

	/* 1.3.9999.6.5.10 OQS_OID_SPHINCSSHA2192FSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_sha2_192f = new DerObjectIdentifier("1.3.9999.6.5.10");

	/* 1.3.9999.6.5.12 OQS_OID_SPHINCSSHA2192SSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_sha2_192s = new DerObjectIdentifier("1.3.9999.6.5.12");

	/* 1.3.9999.6.6.10 OQS_OID_SPHINCSSHA2256FSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_sha2_256f = new DerObjectIdentifier("1.3.9999.6.6.10");

	/* 1.3.9999.6.6.12 OQS_OID_SPHINCSSHA2256SSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_sha2_256s = new DerObjectIdentifier("1.3.9999.6.6.12");

	/* 1.3.9999.6.7.13 OQS_OID_SPHINCSSHAKE128FSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_shake_128f = new DerObjectIdentifier("1.3.9999.6.7.13");

	/* 1.3.9999.6.7.16 OQS_OID_SPHINCSSHAKE128SSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_shake_128s = new DerObjectIdentifier("1.3.9999.6.7.16");

	/* 1.3.9999.6.8.10 OQS_OID_SPHINCSSHAKE192FSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_shake_192f = new DerObjectIdentifier("1.3.9999.6.8.10");

	/* 1.3.9999.6.8.12 OQS_OID_SPHINCSSHAKE192SSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_shake_192s = new DerObjectIdentifier("1.3.9999.6.8.12");

	/* 1.3.9999.6.9.10 OQS_OID_SPHINCSSHAKE256FSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_shake_256f = new DerObjectIdentifier("1.3.9999.6.9.10");

	/* 1.3.9999.6.9.12 OQS_OID_SPHINCSSHAKE256SSIMPLE */
	public static readonly DerObjectIdentifier sphincsPlus_shake_256s = new DerObjectIdentifier("1.3.9999.6.9.12");

	/* 1.3.9999.6.4.14 OQS_OID_P256_SPHINCSSHA2128FSIMPLE */
	public static readonly DerObjectIdentifier p256_sphincs_sha2_128f_simple = new DerObjectIdentifier("1.3.9999.6.4.14");

	/* 1.3.9999.6.4.15 OQS_OID_RSA3072_SPHINCSSHA2128FSIMPLE */
	public static readonly DerObjectIdentifier rsa_3072_sphincs_sha2_128f_simple = new DerObjectIdentifier("1.3.9999.6.4.15");

	/* 1.3.9999.6.4.17 OQS_OID_P256_SPHINCSSHA2128SSIMPLE */
	public static readonly DerObjectIdentifier p256_sphincs_sha2_128s_simple = new DerObjectIdentifier("1.3.9999.6.4.17");

	/* 1.3.9999.6.4.18 OQS_OID_RSA3072_SPHINCSSHA2128SSIMPLE */
	public static readonly DerObjectIdentifier rsa_3072_sphincs_sha2_128s_simple = new DerObjectIdentifier("1.3.9999.6.4.18");

	/* 1.3.9999.6.5.11 OQS_OID_P384_SPHINCSSHA2192FSIMPLE */
	public static readonly DerObjectIdentifier p384_sphincs_sha2_192f_simple = new DerObjectIdentifier("1.3.9999.6.5.11");

	/* 1.3.9999.6.5.13 OQS_OID_P384_SPHINCSSHA2192SSIMPLE */
	public static readonly DerObjectIdentifier p384_sphincs_sha2192s_simple = new DerObjectIdentifier("1.3.9999.6.5.13");

	/* 1.3.9999.6.6.11 OQS_OID_P521_SPHINCSSHA2256FSIMPLE */
	public static readonly DerObjectIdentifier p521_sphincs_sha2_256f_simple = new DerObjectIdentifier("1.3.9999.6.6.11");

	/* 1.3.9999.6.6.13 OQS_OID_P521_SPHINCSSHA2256SSIMPLE */
	public static readonly DerObjectIdentifier p521_sphincs_sha2_256s_simple = new DerObjectIdentifier("1.3.9999.6.6.13");

	/* 1.3.9999.6.7.14 OQS_OID_P256_SPHINCSSHAKE128FSIMPLE */
	public static readonly DerObjectIdentifier p256_sphincs_shake_128f_simple = new DerObjectIdentifier("1.3.9999.6.7.14");

	/* 1.3.9999.6.7.15 OQS_OID_RSA3072_SPHINCSSHAKE128FSIMPLE */
	public static readonly DerObjectIdentifier rsa_3072_sphincs_shake_128f_simple = new DerObjectIdentifier("1.3.9999.6.7.15");

	/* 1.3.9999.6.7.17 OQS_OID_P256_SPHINCSSHAKE128SSIMPLE */
	public static readonly DerObjectIdentifier p256_sphincs_shake_128s_simple = new DerObjectIdentifier("1.3.9999.6.7.17");

	/* 1.3.9999.6.7.18 OQS_OID_RSA3072_SPHINCSSHAKE128SSIMPLE */
	public static readonly DerObjectIdentifier rsa_3072_sphincs_shake_128s_simple = new DerObjectIdentifier("1.3.9999.6.7.18");

	/* 1.3.9999.6.8.11 OQS_OID_P384_SPHINCSSHAKE192FSIMPLE */
	public static readonly DerObjectIdentifier p384_sphincs_shake_192f_simple = new DerObjectIdentifier("1.3.9999.6.8.11");

	/* 1.3.9999.6.8.13 OQS_OID_P384_SPHINCSSHAKE192SSIMPLE */
	public static readonly DerObjectIdentifier p384_sphincs_shake_192s_simple = new DerObjectIdentifier("1.3.9999.6.8.13");

	/* 1.3.9999.6.9.11 OQS_OID_P521_SPHINCSSHAKE256FSIMPLE */
	public static readonly DerObjectIdentifier p521_sphincs_shake256f_simple = new DerObjectIdentifier("1.3.9999.6.9.11");

	/* 1.3.9999.6.9.13 OQS_OID_P521_SPHINCSSHAKE256SSIMPLE */
	public static readonly DerObjectIdentifier p521_sphincs_shake256s_simple = new DerObjectIdentifier("1.3.9999.6.9.13");

	/*
	 * Picnic
	 */
	public static readonly DerObjectIdentifier picnic = BCObjectIdentifiers.bc_sig.Branch("6");

	public static readonly DerObjectIdentifier picnic_key = BCObjectIdentifiers.picnic.Branch("1");

	public static readonly DerObjectIdentifier picnicl1fs = BCObjectIdentifiers.picnic_key.Branch("1");

	public static readonly DerObjectIdentifier picnicl1ur = BCObjectIdentifiers.picnic_key.Branch("2");

	public static readonly DerObjectIdentifier picnicl3fs = BCObjectIdentifiers.picnic_key.Branch("3");

	public static readonly DerObjectIdentifier picnicl3ur = BCObjectIdentifiers.picnic_key.Branch("4");

	public static readonly DerObjectIdentifier picnicl5fs = BCObjectIdentifiers.picnic_key.Branch("5");

	public static readonly DerObjectIdentifier picnicl5ur = BCObjectIdentifiers.picnic_key.Branch("6");

	public static readonly DerObjectIdentifier picnic3l1 = BCObjectIdentifiers.picnic_key.Branch("7");

	public static readonly DerObjectIdentifier picnic3l3 = BCObjectIdentifiers.picnic_key.Branch("8");

	public static readonly DerObjectIdentifier picnic3l5 = BCObjectIdentifiers.picnic_key.Branch("9");

	public static readonly DerObjectIdentifier picnicl1full = BCObjectIdentifiers.picnic_key.Branch("10");

	public static readonly DerObjectIdentifier picnicl3full = BCObjectIdentifiers.picnic_key.Branch("11");

	public static readonly DerObjectIdentifier picnicl5full = BCObjectIdentifiers.picnic_key.Branch("12");

	public static readonly DerObjectIdentifier picnic_signature = BCObjectIdentifiers.picnic.Branch("2");

	public static readonly DerObjectIdentifier picnic_with_sha512 = BCObjectIdentifiers.picnic_signature.Branch("1");

	public static readonly DerObjectIdentifier picnic_with_shake256 = BCObjectIdentifiers.picnic_signature.Branch("2");

	public static readonly DerObjectIdentifier picnic_with_sha3_512 = BCObjectIdentifiers.picnic_signature.Branch("3");

	/*
	 * Falcon
	 */
	public static readonly DerObjectIdentifier falcon = BCObjectIdentifiers.bc_sig.Branch("7");

	public static readonly DerObjectIdentifier old_falcon_512 = new DerObjectIdentifier("1.3.9999.3.6");

	// falcon.branch("1");
	public static readonly DerObjectIdentifier old_falcon_1024 = new DerObjectIdentifier("1.3.9999.3.9");

	// falcon.branch("2");
	/* 1.3.9999.3.11 OQS_OID_FALCON512 */
	public static readonly DerObjectIdentifier falcon_512 = new DerObjectIdentifier("1.3.9999.3.11");

	/* 1.3.9999.3.12 OQS_OID_P256_FALCON512 */
	public static readonly DerObjectIdentifier p256_falcon_512 = new DerObjectIdentifier("1.3.9999.3.12");

	/* 1.3.9999.3.13 OQS_OID_RSA3072_FALCON512 */
	public static readonly DerObjectIdentifier rsa_3072_falcon_512 = new DerObjectIdentifier("1.3.9999.3.13");

	/* 1.3.9999.3.14 OQS_OID_FALCON1024 */
	public static readonly DerObjectIdentifier falcon_1024 = new DerObjectIdentifier("1.3.9999.3.14");

	/* 1.3.9999.3.15 OQS_OID_P521_FALCON1024 */
	public static readonly DerObjectIdentifier p521_falcon1024 = new DerObjectIdentifier("1.3.9999.3.15");

	/* 1.3.9999.3.16 OQS_OID_FALCONPADDED512 */
	public static readonly DerObjectIdentifier falcon_padded_512 = new DerObjectIdentifier("1.3.9999.3.16");

	/* 1.3.9999.3.17 OQS_OID_P256_FALCONPADDED512 */
	public static readonly DerObjectIdentifier p256_falcon_padded512 = new DerObjectIdentifier("1.3.9999.3.17");

	/* 1.3.9999.3.18 OQS_OID_RSA3072_FALCONPADDED512 */
	public static readonly DerObjectIdentifier rsa_3072_falconpadded512 = new DerObjectIdentifier("1.3.9999.3.18");

	/* 1.3.9999.3.19 OQS_OID_FALCONPADDED1024 */
	public static readonly DerObjectIdentifier falcon_padded_1024 = new DerObjectIdentifier("1.3.9999.3.19");

	/* 1.3.9999.3.20 OQS_OID_P521_FALCONPADDED1024 */
	public static readonly DerObjectIdentifier p521_falcon_padded_1024 = new DerObjectIdentifier("1.3.9999.3.20");

	/*
	 * Dilithium
	 */
	public static readonly DerObjectIdentifier dilithium = BCObjectIdentifiers.bc_sig.Branch("8");

	// OpenSSL OIDs
	public static readonly DerObjectIdentifier dilithium2 = new DerObjectIdentifier("1.3.6.1.4.1.2.267.12.4.4");

	// dilithium.branch("1");
	public static readonly DerObjectIdentifier dilithium3 = new DerObjectIdentifier("1.3.6.1.4.1.2.267.12.6.5");

	// dilithium.branch("2");
	public static readonly DerObjectIdentifier dilithium5 = new DerObjectIdentifier("1.3.6.1.4.1.2.267.12.8.7");

	// dilithium.branch("3");
	public static readonly DerObjectIdentifier dilithium2_aes = new DerObjectIdentifier("1.3.6.1.4.1.2.267.11.4.4");

	// dilithium.branch("4");
	public static readonly DerObjectIdentifier dilithium3_aes = new DerObjectIdentifier("1.3.6.1.4.1.2.267.11.6.5");

	// dilithium.branch("5");
	public static readonly DerObjectIdentifier dilithium5_aes = new DerObjectIdentifier("1.3.6.1.4.1.2.267.11.8.7");

	// dilithium.branch("6");
	/*
	 * ML-DSA
	 */
	// /** 2.16.840.1.101.3.4.3.17 OQS_OID_MLDSA44 */
	/* 1.3.9999.7.5 OQS_OID_P256_MLDSA44 */
	public static readonly DerObjectIdentifier p256_mldsa44 = new DerObjectIdentifier("1.3.9999.7.5");

	/* 1.3.9999.7.6 OQS_OID_RSA3072_MLDSA44 */
	public static readonly DerObjectIdentifier rsa3072_mldsa44 = new DerObjectIdentifier("1.3.9999.7.6");

	/* 2.16.840.1.114027.80.8.1.1 OQS_OID_MLDSA44_pss2048 */
	public static readonly DerObjectIdentifier mldsa44_pss2048 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.1");

	/* 2.16.840.1.114027.80.8.1.2 OQS_OID_MLDSA44_rsa2048 */
	public static readonly DerObjectIdentifier mldsa44_rsa2048 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.2");

	/* 2.16.840.1.114027.80.8.1.3 OQS_OID_MLDSA44_ed25519 */
	public static readonly DerObjectIdentifier mldsa44_ed25519 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.3");

	/* 2.16.840.1.114027.80.8.1.4 OQS_OID_MLDSA44_p256 */
	public static readonly DerObjectIdentifier mldsa44_p256 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.4");

	/* 2.16.840.1.114027.80.8.1.5 OQS_OID_MLDSA44_bp256 */
	public static readonly DerObjectIdentifier mldsa44_bp256 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.5");

	// /** 2.16.840.1.101.3.4.3.18 OQS_OID_MLDSA65 */
	/* 1.3.9999.7.7 OQS_OID_P384_MLDSA65 */
	public static readonly DerObjectIdentifier p384_mldsa65 = new DerObjectIdentifier("1.3.9999.7.7");

	/* 2.16.840.1.114027.80.8.1.6 OQS_OID_MLDSA65_pss3072 */
	public static readonly DerObjectIdentifier mldsa65_pss3072 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.6");

	/* 2.16.840.1.114027.80.8.1.7 OQS_OID_MLDSA65_rsa3072 */
	public static readonly DerObjectIdentifier mldsa65_rsa3072 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.7");

	/* 2.16.840.1.114027.80.8.1.8 OQS_OID_MLDSA65_p256 */
	public static readonly DerObjectIdentifier mldsa65_p256 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.8");

	/* 2.16.840.1.114027.80.8.1.9 OQS_OID_MLDSA65_bp256 */
	public static readonly DerObjectIdentifier mldsa65_bp256 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.9");

	/* 2.16.840.1.114027.80.8.1.10 OQS_OID_MLDSA65_ed25519 */
	public static readonly DerObjectIdentifier mldsa65_ed25519 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.10");

	// /** 2.16.840.1.101.3.4.3.19 OQS_OID_MLDSA87 */
	/* 1.3.9999.7.8 OQS_OID_P521_MLDSA87 */
	public static readonly DerObjectIdentifier p521_mldsa87 = new DerObjectIdentifier("1.3.9999.7.8");

	/* 2.16.840.1.114027.80.8.1.11 OQS_OID_MLDSA87_p384 */
	public static readonly DerObjectIdentifier mldsa87_p384 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.11");

	/* 2.16.840.1.114027.80.8.1.12 OQS_OID_MLDSA87_bp384 */
	public static readonly DerObjectIdentifier mldsa87_bp384 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.12");

	/* 2.16.840.1.114027.80.8.1.13 OQS_OID_MLDSA87_ed448 */
	public static readonly DerObjectIdentifier mldsa87_ed448 = new DerObjectIdentifier("2.16.840.1.114027.80.8.1.13");

	/* 2.16.840.1.114027.80.9.1.0 id-MLDSA44-RSA2048-PSS-SHA256 */
	public static readonly DerObjectIdentifier id_MLDSA44_RSA2048_PSS_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.0");

	/* 2.16.840.1.114027.80.9.1.1 id-MLDSA44-RSA2048-PKCS15-SHA256 */
	public static readonly DerObjectIdentifier id_MLDSA44_RSA2048_PKCS15_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.1");

	/* 2.16.840.1.114027.80.9.1.2 id-MLDSA44-Ed25519-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA44_Ed25519_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.2");

	/* 2.16.840.1.114027.80.9.1.3 id-MLDSA44-ECDSA-P256-SHA256 */
	public static readonly DerObjectIdentifier id_MLDSA44_ECDSA_P256_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.3");

	/* 2.16.840.1.114027.80.9.1.4 id-MLDSA65-RSA3072-PSS-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.4");

	/* 2.16.840.1.114027.80.9.1.5 id-MLDSA65-RSA3072-PKCS15-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PKCS15_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.5");

	/* 2.16.840.1.114027.80.9.1.6 id-MLDSA65-RSA4096-PSS-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.6");

	/* 2.16.840.1.114027.80.9.1.7 id-MLDSA65-RSA4096-PKCS15-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PKCS15_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.7");

	/* 2.16.840.1.114027.80.9.1.8 id-MLDSA65-ECDSA-P256-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_P256_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.8");

	/* 2.16.840.1.114027.80.9.1.9 id-MLDSA65-ECDSA-P384-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_P384_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.9");

	/* 2.16.840.1.114027.80.9.1.10 id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_brainpoolP256r1_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.10");

	/* 2.16.840.1.114027.80.9.1.11 id-MLDSA65-Ed25519-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA65_Ed25519_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.11");

	/* 2.16.840.1.114027.80.9.1.12 id-MLDSA87-ECDSA-P384-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_P384_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.12");

	/* 2.16.840.1.114027.80.9.1.13 id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_brainpoolP384r1_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.13");

	/* 2.16.840.1.114027.80.9.1.14 id-MLDSA87-Ed448-SHAKE256 */
	public static readonly DerObjectIdentifier id_MLDSA87_Ed448_SHAKE256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.14");

	/* 2.16.840.1.114027.80.9.1.15 id-MLDSA87-RSA3072-PSS-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA87_RSA3072_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.15");

	/* 2.16.840.1.114027.80.9.1.16 id-MLDSA87-RSA4096-PSS-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA87_RSA4096_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.16");

	/* 2.16.840.1.114027.80.9.1.17 id-MLDSA87-ECDSA-P521-SHA512 */
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_P521_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.17");

	/*
	 * Rainbow
	 */
	public static readonly DerObjectIdentifier rainbow = BCObjectIdentifiers.bc_sig.Branch("9");

	public static readonly DerObjectIdentifier rainbow_III_classic = BCObjectIdentifiers.rainbow.Branch("1");

	public static readonly DerObjectIdentifier rainbow_III_circumzenithal = BCObjectIdentifiers.rainbow.Branch("2");

	public static readonly DerObjectIdentifier rainbow_III_compressed = BCObjectIdentifiers.rainbow.Branch("3");

	public static readonly DerObjectIdentifier rainbow_V_classic = BCObjectIdentifiers.rainbow.Branch("4");

	public static readonly DerObjectIdentifier rainbow_V_circumzenithal = BCObjectIdentifiers.rainbow.Branch("5");

	public static readonly DerObjectIdentifier rainbow_V_compressed = BCObjectIdentifiers.rainbow.Branch("6");

	/*
	 * key_exchange(3) algorithms
	 */
	public static readonly DerObjectIdentifier bc_exch = BCObjectIdentifiers.bc.Branch("3");

	/*
	 * NewHope
	 */
	public static readonly DerObjectIdentifier newHope = BCObjectIdentifiers.bc_exch.Branch("1");

	/*
	 * X.509 extension/certificate types
	 * <p>
	 * 1.3.6.1.4.1.22554.4
	 */
	public static readonly DerObjectIdentifier bc_ext = BCObjectIdentifiers.bc.Branch("4");

	public static readonly DerObjectIdentifier linkedCertificate = BCObjectIdentifiers.bc_ext.Branch("1");

	public static readonly DerObjectIdentifier external_value = BCObjectIdentifiers.bc_ext.Branch("2");

	/*
	 * Placeholder for the id-ad-certDiscovery access method defined by
	 * draft-ietf-lamps-certdiscovery-03 (registered as TBD2 against the SMI
	 * Security for PKIX Access Descriptor registry). Used as the
	 * AccessDescription.accessMethod inside a SubjectInfoAccess extension to
	 * advertise that the accessLocation points at a related certificate.
	 * <p>
	 * 1.3.6.1.4.1.22554.4.3 (BC private placeholder; replace with the
	 * IANA-assigned id-ad.N once the draft progresses to RFC)
	 */
	public static readonly DerObjectIdentifier id_ad_certDiscovery = BCObjectIdentifiers.bc_ext.Branch("3");

	/*
	 * Placeholder for the id-on-relatedCertificateDescriptor otherName type
	 * defined by draft-ietf-lamps-certdiscovery-03 (registered as TBD3
	 * against the SMI Security for PKIX Other Name Forms registry). Used as
	 * the OtherName.type-id wrapping the RelatedCertificateDescriptor
	 * carried inside the SIA extension's accessLocation GeneralName.
	 * <p>
	 * 1.3.6.1.4.1.22554.4.4 (BC private placeholder; replace with the
	 * IANA-assigned id-on.N once the draft progresses to RFC)
	 */
	public static readonly DerObjectIdentifier id_on_relatedCertificateDescriptor = BCObjectIdentifiers.bc_ext.Branch("4");

	/*
	 * Placeholder for the id-rcd discovery-intent arc defined by
	 * draft-ietf-lamps-certdiscovery-03. Parent of the five DiscoveryIntentId
	 * values below. 1.3.6.1.4.1.22554.4.5 (BC private placeholder).
	 *
	 * @deprecated draft-ietf-lamps-certdiscovery-04 removed the intent field from
	 * RelatedCertificateDescriptor and with it the id-rcd arc; nothing in BC uses
	 * these values and they will be removed.
	 */
	public static readonly DerObjectIdentifier id_rcd = BCObjectIdentifiers.bc_ext.Branch("5");

	/*
	 * id-rcd-agility: secondary certificate provides cryptographic agility.
	 *
	 * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
	 */
	public static readonly DerObjectIdentifier id_rcd_agility = BCObjectIdentifiers.id_rcd.Branch("1");

	/*
	 * id-rcd-redundancy: secondary certificate is a backup (different CA / validity).
	 *
	 * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
	 */
	public static readonly DerObjectIdentifier id_rcd_redundancy = BCObjectIdentifiers.id_rcd.Branch("2");

	/*
	 * id-rcd-dual: secondary certificate provides the complementary key usage (sign/encrypt split).
	 *
	 * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
	 */
	public static readonly DerObjectIdentifier id_rcd_dual = BCObjectIdentifiers.id_rcd.Branch("3");

	/*
	 * id-rcd-priv-key-stmt: secondary certificate carries a proof-of-possession statement signed for the primary.
	 *
	 * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
	 */
	public static readonly DerObjectIdentifier id_rcd_priv_key_stmt = BCObjectIdentifiers.id_rcd.Branch("4");

	/*
	 * id-rcd-self: descriptor points at the location of the current certificate itself.
	 *
	 * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
	 */
	public static readonly DerObjectIdentifier id_rcd_self = BCObjectIdentifiers.id_rcd.Branch("5");

	/*
	 * KEM(5) algorithms
	 */
	public static readonly DerObjectIdentifier bc_kem = BCObjectIdentifiers.bc.Branch("5");

	/*
	 * Classic McEliece
	 */
	public static readonly DerObjectIdentifier pqc_kem_mceliece = BCObjectIdentifiers.bc_kem.Branch("1");

	public static readonly DerObjectIdentifier mceliece348864_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("1");

	public static readonly DerObjectIdentifier mceliece348864f_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("2");

	public static readonly DerObjectIdentifier mceliece460896_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("3");

	public static readonly DerObjectIdentifier mceliece460896f_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("4");

	public static readonly DerObjectIdentifier mceliece6688128_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("5");

	public static readonly DerObjectIdentifier mceliece6688128f_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("6");

	public static readonly DerObjectIdentifier mceliece6960119_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("7");

	public static readonly DerObjectIdentifier mceliece6960119f_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("8");

	public static readonly DerObjectIdentifier mceliece8192128_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("9");

	public static readonly DerObjectIdentifier mceliece8192128f_r3 = BCObjectIdentifiers.pqc_kem_mceliece.Branch("10");

	/*
	 * Frodo
	 */
	public static readonly DerObjectIdentifier pqc_kem_frodo = BCObjectIdentifiers.bc_kem.Branch("2");

	public static readonly DerObjectIdentifier frodokem640aes = BCObjectIdentifiers.pqc_kem_frodo.Branch("1");

	public static readonly DerObjectIdentifier frodokem640shake = BCObjectIdentifiers.pqc_kem_frodo.Branch("2");

	public static readonly DerObjectIdentifier frodokem976aes = BCObjectIdentifiers.pqc_kem_frodo.Branch("3");

	public static readonly DerObjectIdentifier frodokem976shake = BCObjectIdentifiers.pqc_kem_frodo.Branch("4");

	public static readonly DerObjectIdentifier frodokem1344aes = BCObjectIdentifiers.pqc_kem_frodo.Branch("5");

	public static readonly DerObjectIdentifier frodokem1344shake = BCObjectIdentifiers.pqc_kem_frodo.Branch("6");

	/*
	 * SABER
	 */
	public static readonly DerObjectIdentifier pqc_kem_saber = BCObjectIdentifiers.bc_kem.Branch("3");

	public static readonly DerObjectIdentifier lightsaberkem128r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("1");

	public static readonly DerObjectIdentifier saberkem128r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("2");

	public static readonly DerObjectIdentifier firesaberkem128r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("3");

	public static readonly DerObjectIdentifier lightsaberkem192r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("4");

	public static readonly DerObjectIdentifier saberkem192r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("5");

	public static readonly DerObjectIdentifier firesaberkem192r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("6");

	public static readonly DerObjectIdentifier lightsaberkem256r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("7");

	public static readonly DerObjectIdentifier saberkem256r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("8");

	public static readonly DerObjectIdentifier firesaberkem256r3 = BCObjectIdentifiers.pqc_kem_saber.Branch("9");

	public static readonly DerObjectIdentifier ulightsaberkemr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("10");

	public static readonly DerObjectIdentifier usaberkemr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("11");

	public static readonly DerObjectIdentifier ufiresaberkemr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("12");

	public static readonly DerObjectIdentifier lightsaberkem90sr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("13");

	public static readonly DerObjectIdentifier saberkem90sr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("14");

	public static readonly DerObjectIdentifier firesaberkem90sr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("15");

	public static readonly DerObjectIdentifier ulightsaberkem90sr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("16");

	public static readonly DerObjectIdentifier usaberkem90sr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("17");

	public static readonly DerObjectIdentifier ufiresaberkem90sr3 = BCObjectIdentifiers.pqc_kem_saber.Branch("18");

	/*
	 * SIKE
	 */
	public static readonly DerObjectIdentifier pqc_kem_sike = BCObjectIdentifiers.bc_kem.Branch("4");

	public static readonly DerObjectIdentifier sikep434 = BCObjectIdentifiers.pqc_kem_sike.Branch("1");

	public static readonly DerObjectIdentifier sikep503 = BCObjectIdentifiers.pqc_kem_sike.Branch("2");

	public static readonly DerObjectIdentifier sikep610 = BCObjectIdentifiers.pqc_kem_sike.Branch("3");

	public static readonly DerObjectIdentifier sikep751 = BCObjectIdentifiers.pqc_kem_sike.Branch("4");

	public static readonly DerObjectIdentifier sikep434_compressed = BCObjectIdentifiers.pqc_kem_sike.Branch("5");

	public static readonly DerObjectIdentifier sikep503_compressed = BCObjectIdentifiers.pqc_kem_sike.Branch("6");

	public static readonly DerObjectIdentifier sikep610_compressed = BCObjectIdentifiers.pqc_kem_sike.Branch("7");

	public static readonly DerObjectIdentifier sikep751_compressed = BCObjectIdentifiers.pqc_kem_sike.Branch("8");

	/*
	 * NTRU
	 */
	public static readonly DerObjectIdentifier pqc_kem_ntru = BCObjectIdentifiers.bc_kem.Branch("5");

	public static readonly DerObjectIdentifier ntruhps2048509 = BCObjectIdentifiers.pqc_kem_ntru.Branch("1");

	public static readonly DerObjectIdentifier ntruhps2048677 = BCObjectIdentifiers.pqc_kem_ntru.Branch("2");

	public static readonly DerObjectIdentifier ntruhps4096821 = BCObjectIdentifiers.pqc_kem_ntru.Branch("3");

	public static readonly DerObjectIdentifier ntruhrss701 = BCObjectIdentifiers.pqc_kem_ntru.Branch("4");

	public static readonly DerObjectIdentifier ntruhps40961229 = BCObjectIdentifiers.pqc_kem_ntru.Branch("5");

	public static readonly DerObjectIdentifier ntruhrss1373 = BCObjectIdentifiers.pqc_kem_ntru.Branch("6");

	/*
	 * Kyber
	 */
	public static readonly DerObjectIdentifier pqc_kem_kyber = BCObjectIdentifiers.bc_kem.Branch("6");

	public static readonly DerObjectIdentifier kyber512 = BCObjectIdentifiers.pqc_kem_kyber.Branch("1");

	public static readonly DerObjectIdentifier kyber768 = BCObjectIdentifiers.pqc_kem_kyber.Branch("2");

	public static readonly DerObjectIdentifier kyber1024 = BCObjectIdentifiers.pqc_kem_kyber.Branch("3");

	public static readonly DerObjectIdentifier kyber512_aes = BCObjectIdentifiers.pqc_kem_kyber.Branch("4");

	public static readonly DerObjectIdentifier kyber768_aes = BCObjectIdentifiers.pqc_kem_kyber.Branch("5");

	public static readonly DerObjectIdentifier kyber1024_aes = BCObjectIdentifiers.pqc_kem_kyber.Branch("6");

	/*
	 * NTRUPrime
	 */
	public static readonly DerObjectIdentifier pqc_kem_ntruprime = BCObjectIdentifiers.bc_kem.Branch("7");

	public static readonly DerObjectIdentifier pqc_kem_ntrulprime = BCObjectIdentifiers.pqc_kem_ntruprime.Branch("1");

	public static readonly DerObjectIdentifier ntrulpr653 = BCObjectIdentifiers.pqc_kem_ntrulprime.Branch("1");

	public static readonly DerObjectIdentifier ntrulpr761 = BCObjectIdentifiers.pqc_kem_ntrulprime.Branch("2");

	public static readonly DerObjectIdentifier ntrulpr857 = BCObjectIdentifiers.pqc_kem_ntrulprime.Branch("3");

	public static readonly DerObjectIdentifier ntrulpr953 = BCObjectIdentifiers.pqc_kem_ntrulprime.Branch("4");

	public static readonly DerObjectIdentifier ntrulpr1013 = BCObjectIdentifiers.pqc_kem_ntrulprime.Branch("5");

	public static readonly DerObjectIdentifier ntrulpr1277 = BCObjectIdentifiers.pqc_kem_ntrulprime.Branch("6");

	public static readonly DerObjectIdentifier pqc_kem_sntruprime = BCObjectIdentifiers.pqc_kem_ntruprime.Branch("2");

	public static readonly DerObjectIdentifier sntrup653 = BCObjectIdentifiers.pqc_kem_sntruprime.Branch("1");

	public static readonly DerObjectIdentifier sntrup761 = BCObjectIdentifiers.pqc_kem_sntruprime.Branch("2");

	public static readonly DerObjectIdentifier sntrup857 = BCObjectIdentifiers.pqc_kem_sntruprime.Branch("3");

	public static readonly DerObjectIdentifier sntrup953 = BCObjectIdentifiers.pqc_kem_sntruprime.Branch("4");

	public static readonly DerObjectIdentifier sntrup1013 = BCObjectIdentifiers.pqc_kem_sntruprime.Branch("5");

	public static readonly DerObjectIdentifier sntrup1277 = BCObjectIdentifiers.pqc_kem_sntruprime.Branch("6");

	/*
	 * BIKE
	 **/
	public static readonly DerObjectIdentifier pqc_kem_bike = BCObjectIdentifiers.bc_kem.Branch("8");

	public static readonly DerObjectIdentifier bike128 = BCObjectIdentifiers.pqc_kem_bike.Branch("1");

	public static readonly DerObjectIdentifier bike192 = BCObjectIdentifiers.pqc_kem_bike.Branch("2");

	public static readonly DerObjectIdentifier bike256 = BCObjectIdentifiers.pqc_kem_bike.Branch("3");

	/*
	 * HQC
	 **/
	public static readonly DerObjectIdentifier pqc_kem_hqc = BCObjectIdentifiers.bc_kem.Branch("9");

	public static readonly DerObjectIdentifier hqc128 = BCObjectIdentifiers.pqc_kem_hqc.Branch("1");

	public static readonly DerObjectIdentifier hqc192 = BCObjectIdentifiers.pqc_kem_hqc.Branch("2");

	public static readonly DerObjectIdentifier hqc256 = BCObjectIdentifiers.pqc_kem_hqc.Branch("3");

	/*
	 * Mayo
	 */
	public static readonly DerObjectIdentifier mayo = BCObjectIdentifiers.bc_sig.Branch("10");

	/*
	 * 1.3.9999.8.1.3 OQS_OID_MAYO1, round 2.
	 *
	 * @deprecated round 2, which BC no longer recognises; MAYO-1 is now {@link #mayo_1_r3}.
	 */
	public static readonly DerObjectIdentifier mayo_1 = new DerObjectIdentifier("1.3.9999.8.1.3");

	/*
	 * 1.3.9999.8.1.4 OQS_OID_P256_MAYO1, round 2.
	 *
	 * @deprecated round 2; the round-3 identifier is {@link #p256_mayo1_r3}.
	 */
	public static readonly DerObjectIdentifier p256_mayo1 = new DerObjectIdentifier("1.3.9999.8.1.4");

	/*
	 * 1.3.9999.8.2.3 OQS_OID_MAYO2, round 2.
	 *
	 * @deprecated round 2, which BC no longer recognises; MAYO-2 is now {@link #mayo_2_r3}.
	 */
	public static readonly DerObjectIdentifier mayo_2 = new DerObjectIdentifier("1.3.9999.8.2.3");

	/*
	 * 1.3.9999.8.2.4 OQS_OID_P256_MAYO2, round 2.
	 *
	 * @deprecated round 2; the round-3 identifier is {@link #p256_mayo2_r3}.
	 */
	public static readonly DerObjectIdentifier p256_mayo2 = new DerObjectIdentifier("1.3.9999.8.2.4");

	/*
	 * 1.3.9999.8.3.3 OQS_OID_MAYO3, round 2.
	 *
	 * @deprecated round 2, which BC no longer recognises; MAYO-3 is now {@link #mayo_3_r3}.
	 */
	public static readonly DerObjectIdentifier mayo_3 = new DerObjectIdentifier("1.3.9999.8.3.3");

	/*
	 * 1.3.9999.8.3.4 OQS_OID_P384_MAYO3, round 2.
	 *
	 * @deprecated round 2; the round-3 identifier is {@link #p384_mayo3_r3}.
	 */
	public static readonly DerObjectIdentifier p384_mayo3 = new DerObjectIdentifier("1.3.9999.8.3.4");

	/*
	 * 1.3.9999.8.5.3 OQS_OID_MAYO5, round 2.
	 *
	 * @deprecated round 2, which BC no longer recognises; MAYO-5 is now {@link #mayo_5_r3}.
	 */
	public static readonly DerObjectIdentifier mayo_5 = new DerObjectIdentifier("1.3.9999.8.5.3");

	/*
	 * 1.3.9999.8.5.4 OQS_OID_P521_MAYO5, round 2.
	 *
	 * @deprecated round 2; the round-3 identifier is {@link #p521_mayo5_r3}.
	 */
	public static readonly DerObjectIdentifier p521_mayo5 = new DerObjectIdentifier("1.3.9999.8.5.4");

	/*
	 * @deprecated the round-2 {@link #mayo_1}, which BC no longer recognises; MAYO-1 is now {@link #mayo_1_r3}.
	 */
	public static readonly DerObjectIdentifier mayo1 = BCObjectIdentifiers.mayo_1;

	/*
	 * @deprecated the round-2 {@link #mayo_2}, which BC no longer recognises; MAYO-2 is now {@link #mayo_2_r3}.
	 */
	public static readonly DerObjectIdentifier mayo2 = BCObjectIdentifiers.mayo_2;

	/*
	 * @deprecated the round-2 {@link #mayo_3}, which BC no longer recognises; MAYO-3 is now {@link #mayo_3_r3}.
	 */
	public static readonly DerObjectIdentifier mayo3 = BCObjectIdentifiers.mayo_3;

	/*
	 * @deprecated the round-2 {@link #mayo_5}, which BC no longer recognises; MAYO-5 is now {@link #mayo_5_r3}.
	 */
	public static readonly DerObjectIdentifier mayo5 = BCObjectIdentifiers.mayo_5;

	/*
	 * Mayo, NIST round 3 - the Open Quantum Safe identifiers oqs-provider assigns to the round-3
	 * parameter sets. Round 3 changed n and m of MAYO-1, n, o and k of MAYO-2, and the whipping
	 * schedule of all four sets, so no set is compatible with round 2. The round-3 implementation is
	 * registered under these; the round-2 identifiers above are no longer recognised.
	 */
	/* 1.3.9999.8.1.5 OQS_OID_MAYO1 */
	public static readonly DerObjectIdentifier mayo_1_r3 = new DerObjectIdentifier("1.3.9999.8.1.5");

	/* 1.3.9999.8.1.6 OQS_OID_P256_MAYO1 */
	public static readonly DerObjectIdentifier p256_mayo1_r3 = new DerObjectIdentifier("1.3.9999.8.1.6");

	/* 1.3.9999.8.2.5 OQS_OID_MAYO2 */
	public static readonly DerObjectIdentifier mayo_2_r3 = new DerObjectIdentifier("1.3.9999.8.2.5");

	/* 1.3.9999.8.2.6 OQS_OID_P256_MAYO2 */
	public static readonly DerObjectIdentifier p256_mayo2_r3 = new DerObjectIdentifier("1.3.9999.8.2.6");

	/* 1.3.9999.8.3.5 OQS_OID_MAYO3 */
	public static readonly DerObjectIdentifier mayo_3_r3 = new DerObjectIdentifier("1.3.9999.8.3.5");

	/* 1.3.9999.8.3.6 OQS_OID_P384_MAYO3 */
	public static readonly DerObjectIdentifier p384_mayo3_r3 = new DerObjectIdentifier("1.3.9999.8.3.6");

	/* 1.3.9999.8.5.5 OQS_OID_MAYO5 */
	public static readonly DerObjectIdentifier mayo_5_r3 = new DerObjectIdentifier("1.3.9999.8.5.5");

	/* 1.3.9999.8.5.6 OQS_OID_P521_MAYO5 */
	public static readonly DerObjectIdentifier p521_mayo5_r3 = new DerObjectIdentifier("1.3.9999.8.5.6");

	/*
	 * cross
	 */
	//    /** 1.3.6.1.4.1.62245.2.1.1.2 OQS_OID_CROSSRSDP128BALANCED */
	//    ASN1ObjectIdentifier crossrsdp_128balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.1.2");
	//    /** 1.3.6.1.4.1.62245.2.1.2.2 OQS_OID_CROSSRSDP128FAST */
	//    ASN1ObjectIdentifier crossrsdp_128fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.2.2");
	//    /** 1.3.6.1.4.1.62245.2.1.3.2 OQS_OID_CROSSRSDP128SMALL */
	//    ASN1ObjectIdentifier crossrsdp_128small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.3.2");
	//    /** 1.3.6.1.4.1.62245.2.1.4.2 OQS_OID_CROSSRSDP192BALANCED */
	//    ASN1ObjectIdentifier crossrsdp_192balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.4.2");
	//    /** 1.3.6.1.4.1.62245.2.1.5.2 OQS_OID_CROSSRSDP192FAST */
	//    ASN1ObjectIdentifier crossrsdp_192fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.5.2");
	//    /** 1.3.6.1.4.1.62245.2.1.6.2 OQS_OID_CROSSRSDP192SMALL */
	//    ASN1ObjectIdentifier crossrsdp_192small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.6.2");
	//    /** 1.3.6.1.4.1.62245.2.1.9.2 OQS_OID_CROSSRSDP256SMALL */
	//    ASN1ObjectIdentifier crossrsdp256small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.9.2");
	//    /** 1.3.6.1.4.1.62245.2.1.10.2 OQS_OID_CROSSRSDPG128BALANCED */
	//    ASN1ObjectIdentifier crossrsdpg_128balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.10.2");
	//    /** 1.3.6.1.4.1.62245.2.1.11.2 OQS_OID_CROSSRSDPG128FAST */
	//    ASN1ObjectIdentifier crossrsdpg_128fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.11.2");
	//    /** 1.3.6.1.4.1.62245.2.1.12.2 OQS_OID_CROSSRSDPG128SMALL */
	//    ASN1ObjectIdentifier crossrsdpg_128small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.12.2");
	//    /** 1.3.6.1.4.1.62245.2.1.13.2 OQS_OID_CROSSRSDPG192BALANCED */
	//    ASN1ObjectIdentifier crossrsdpg_192balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.13.2");
	//    /** 1.3.6.1.4.1.62245.2.1.14.2 OQS_OID_CROSSRSDPG192FAST */
	//    ASN1ObjectIdentifier crossrsdpg_192fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.14.2");
	//    /** 1.3.6.1.4.1.62245.2.1.15.2 OQS_OID_CROSSRSDPG192SMALL */
	//    ASN1ObjectIdentifier crossrsdpg_192small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.15.2");
	//    /** 1.3.6.1.4.1.62245.2.1.16.2 OQS_OID_CROSSRSDPG256BALANCED */
	//    ASN1ObjectIdentifier crossrsdpg_256balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.16.2");
	//    /** 1.3.6.1.4.1.62245.2.1.17.2 OQS_OID_CROSSRSDPG256FAST */
	//    ASN1ObjectIdentifier crossrsdpg_256fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.17.2");
	//    /** 1.3.6.1.4.1.62245.2.1.18.2 OQS_OID_CROSSRSDPG256SMALL */
	//    ASN1ObjectIdentifier crossrsdpg_256small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.18.2");
	/*
	 * OV
	 */
	//    /** 1.3.9999.9.1.1 OQS_OID_OV_IS */
	//    ASN1ObjectIdentifier ov_is = new ASN1ObjectIdentifier("1.3.9999.9.1.1");
	//    /** 1.3.9999.9.1.2 OQS_OID_P256_OV_IS */
	//    ASN1ObjectIdentifier p256_ov_is = new ASN1ObjectIdentifier("1.3.9999.9.1.2");
	//    /** 1.3.9999.9.2.1 OQS_OID_OV_IP */
	//    ASN1ObjectIdentifier ov_ip = new ASN1ObjectIdentifier("1.3.9999.9.2.1");
	//    /** 1.3.9999.9.2.2 OQS_OID_P256_OV_IP */
	//    ASN1ObjectIdentifier p256_ov_ip = new ASN1ObjectIdentifier("1.3.9999.9.2.2");
	//    /** 1.3.9999.9.3.1 OQS_OID_OV_III */
	//    ASN1ObjectIdentifier ov_iii = new ASN1ObjectIdentifier("1.3.9999.9.3.1");
	//    /** 1.3.9999.9.3.2 OQS_OID_P384_OV_III */
	//    ASN1ObjectIdentifier p384_ov_iii = new ASN1ObjectIdentifier("1.3.9999.9.3.2");
	//    /** 1.3.9999.9.4.1 OQS_OID_OV_V */
	//    ASN1ObjectIdentifier ov_v = new ASN1ObjectIdentifier("1.3.9999.9.4.1");
	//    /** 1.3.9999.9.4.2 OQS_OID_P521_OV_V */
	//    ASN1ObjectIdentifier p521_ov_v = new ASN1ObjectIdentifier("1.3.9999.9.4.2");
	//    /** 1.3.9999.9.5.1 OQS_OID_OV_IS_PKC */
	//    ASN1ObjectIdentifier ov_is_pkc = new ASN1ObjectIdentifier("1.3.9999.9.5.1");
	//    /** 1.3.9999.9.5.2 OQS_OID_P256_OV_IS_PKC */
	//    ASN1ObjectIdentifier p256_ov_is_pkc = new ASN1ObjectIdentifier("1.3.9999.9.5.2");
	//    /** 1.3.9999.9.6.1 OQS_OID_OV_IP_PKC */
	//    ASN1ObjectIdentifier ov_ip_pkc = new ASN1ObjectIdentifier("1.3.9999.9.6.1");
	//    /** 1.3.9999.9.6.2 OQS_OID_P256_OV_IP_PKC */
	//    ASN1ObjectIdentifier p256_ov_ip_pkc = new ASN1ObjectIdentifier("1.3.9999.9.6.2");
	//    /** 1.3.9999.9.7.1 OQS_OID_OV_III_PKC */
	//    ASN1ObjectIdentifier ov_iii_pkc = new ASN1ObjectIdentifier("1.3.9999.9.7.1");
	//    /** 1.3.9999.9.7.2 OQS_OID_P384_OV_III_PKC */
	//    ASN1ObjectIdentifier p384_ov_iii_pkc = new ASN1ObjectIdentifier("1.3.9999.9.7.2");
	//    /** 1.3.9999.9.8.1 OQS_OID_OV_V_PKC */
	//    ASN1ObjectIdentifier ov_v_pkc = new ASN1ObjectIdentifier("1.3.9999.9.8.1");
	//    /** 1.3.9999.9.8.2 OQS_OID_P521_OV_V_PKC */
	//    ASN1ObjectIdentifier p521_ov_v_pkc = new ASN1ObjectIdentifier("1.3.9999.9.8.2");
	//    /** 1.3.9999.9.9.1 OQS_OID_OV_IS_PKC_SKC */
	//    ASN1ObjectIdentifier ov_is_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.9.1");
	//    /** 1.3.9999.9.9.2 OQS_OID_P256_OV_IS_PKC_SKC */
	//    ASN1ObjectIdentifier p256_ov_is_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.9.2");
	//    /** 1.3.9999.9.10.1 OQS_OID_OV_IP_PKC_SKC */
	//    ASN1ObjectIdentifier ov_ip_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.10.1");
	//    /** 1.3.9999.9.10.2 OQS_OID_P256_OV_IP_PKC_SKC */
	//    ASN1ObjectIdentifier p256_ov_ip_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.10.2");
	//    /** 1.3.9999.9.11.1 OQS_OID_OV_III_PKC_SKC */
	//    ASN1ObjectIdentifier ov_iii_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.11.1");
	//    /** 1.3.9999.9.11.2 OQS_OID_P384_OV_III_PKC_SKC */
	//    ASN1ObjectIdentifier p384_ov_iii_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.11.2");
	//    /** 1.3.9999.9.12.1 OQS_OID_OV_V_PKC_SKC */
	//    ASN1ObjectIdentifier ov_v_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.12.1");
	//    /** 1.3.9999.9.12.2 OQS_OID_P521_OV_V_PKC_SKC */
	//    ASN1ObjectIdentifier p521_ov_v_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.12.2");
	/*
	 * Snova. Each identifier is a parameter-set leaf with .2 appended for the NIST round-2 version
	 * of the scheme; the implementation now follows round 3, whose identifiers are below. Bouncy
	 * Castle 1.81 to 1.87 implemented round 2 under the bare leaves. No round-2 key or signature is a
	 * round-3 one, yet two round-2 sets encode their public keys at the same length as a round-3 set,
	 * so neither the bare leaves nor the round-2 identifiers are recognised: a round-2 key is refused
	 * rather than taken for a round-3 one.
	 */
	public static readonly DerObjectIdentifier snova = BCObjectIdentifiers.bc_sig.Branch("11");

	public static readonly DerObjectIdentifier snova_24_5_4_ssk = BCObjectIdentifiers.snova.Branch("1").Branch("2");

	public static readonly DerObjectIdentifier snova_24_5_4_esk = BCObjectIdentifiers.snova.Branch("2").Branch("2");

	public static readonly DerObjectIdentifier snova_24_5_4_shake_ssk = BCObjectIdentifiers.snova.Branch("3").Branch("2");

	public static readonly DerObjectIdentifier snova_24_5_4_shake_esk = BCObjectIdentifiers.snova.Branch("4").Branch("2");

	public static readonly DerObjectIdentifier snova_24_5_5_ssk = BCObjectIdentifiers.snova.Branch("5").Branch("2");

	public static readonly DerObjectIdentifier snova_24_5_5_esk = BCObjectIdentifiers.snova.Branch("6").Branch("2");

	public static readonly DerObjectIdentifier snova_24_5_5_shake_ssk = BCObjectIdentifiers.snova.Branch("7").Branch("2");

	public static readonly DerObjectIdentifier snova_24_5_5_shake_esk = BCObjectIdentifiers.snova.Branch("8").Branch("2");

	public static readonly DerObjectIdentifier snova_25_8_3_ssk = BCObjectIdentifiers.snova.Branch("9").Branch("2");

	public static readonly DerObjectIdentifier snova_25_8_3_esk = BCObjectIdentifiers.snova.Branch("10").Branch("2");

	public static readonly DerObjectIdentifier snova_25_8_3_shake_ssk = BCObjectIdentifiers.snova.Branch("11").Branch("2");

	public static readonly DerObjectIdentifier snova_25_8_3_shake_esk = BCObjectIdentifiers.snova.Branch("12").Branch("2");

	public static readonly DerObjectIdentifier snova_29_6_5_ssk = BCObjectIdentifiers.snova.Branch("13").Branch("2");

	public static readonly DerObjectIdentifier snova_29_6_5_esk = BCObjectIdentifiers.snova.Branch("14").Branch("2");

	public static readonly DerObjectIdentifier snova_29_6_5_shake_ssk = BCObjectIdentifiers.snova.Branch("15").Branch("2");

	public static readonly DerObjectIdentifier snova_29_6_5_shake_esk = BCObjectIdentifiers.snova.Branch("16").Branch("2");

	public static readonly DerObjectIdentifier snova_37_8_4_ssk = BCObjectIdentifiers.snova.Branch("17").Branch("2");

	public static readonly DerObjectIdentifier snova_37_8_4_esk = BCObjectIdentifiers.snova.Branch("18").Branch("2");

	public static readonly DerObjectIdentifier snova_37_8_4_shake_ssk = BCObjectIdentifiers.snova.Branch("19").Branch("2");

	public static readonly DerObjectIdentifier snova_37_8_4_shake_esk = BCObjectIdentifiers.snova.Branch("20").Branch("2");

	public static readonly DerObjectIdentifier snova_37_17_2_ssk = BCObjectIdentifiers.snova.Branch("21").Branch("2");

	public static readonly DerObjectIdentifier snova_37_17_2_esk = BCObjectIdentifiers.snova.Branch("22").Branch("2");

	public static readonly DerObjectIdentifier snova_37_17_2_shake_ssk = BCObjectIdentifiers.snova.Branch("23").Branch("2");

	public static readonly DerObjectIdentifier snova_37_17_2_shake_esk = BCObjectIdentifiers.snova.Branch("24").Branch("2");

	public static readonly DerObjectIdentifier snova_49_11_3_ssk = BCObjectIdentifiers.snova.Branch("25").Branch("2");

	public static readonly DerObjectIdentifier snova_49_11_3_esk = BCObjectIdentifiers.snova.Branch("26").Branch("2");

	public static readonly DerObjectIdentifier snova_49_11_3_shake_ssk = BCObjectIdentifiers.snova.Branch("27").Branch("2");

	public static readonly DerObjectIdentifier snova_49_11_3_shake_esk = BCObjectIdentifiers.snova.Branch("28").Branch("2");

	public static readonly DerObjectIdentifier snova_56_25_2_ssk = BCObjectIdentifiers.snova.Branch("29").Branch("2");

	public static readonly DerObjectIdentifier snova_56_25_2_esk = BCObjectIdentifiers.snova.Branch("30").Branch("2");

	public static readonly DerObjectIdentifier snova_56_25_2_shake_ssk = BCObjectIdentifiers.snova.Branch("31").Branch("2");

	public static readonly DerObjectIdentifier snova_56_25_2_shake_esk = BCObjectIdentifiers.snova.Branch("32").Branch("2");

	public static readonly DerObjectIdentifier snova_60_10_4_ssk = BCObjectIdentifiers.snova.Branch("33").Branch("2");

	public static readonly DerObjectIdentifier snova_60_10_4_esk = BCObjectIdentifiers.snova.Branch("34").Branch("2");

	public static readonly DerObjectIdentifier snova_60_10_4_shake_ssk = BCObjectIdentifiers.snova.Branch("35").Branch("2");

	public static readonly DerObjectIdentifier snova_60_10_4_shake_esk = BCObjectIdentifiers.snova.Branch("36").Branch("2");

	public static readonly DerObjectIdentifier snova_66_15_3_ssk = BCObjectIdentifiers.snova.Branch("37").Branch("2");

	public static readonly DerObjectIdentifier snova_66_15_3_esk = BCObjectIdentifiers.snova.Branch("38").Branch("2");

	public static readonly DerObjectIdentifier snova_66_15_3_shake_ssk = BCObjectIdentifiers.snova.Branch("39").Branch("2");

	public static readonly DerObjectIdentifier snova_66_15_3_shake_esk = BCObjectIdentifiers.snova.Branch("40").Branch("2");

	public static readonly DerObjectIdentifier snova_75_33_2_ssk = BCObjectIdentifiers.snova.Branch("41").Branch("2");

	public static readonly DerObjectIdentifier snova_75_33_2_esk = BCObjectIdentifiers.snova.Branch("42").Branch("2");

	public static readonly DerObjectIdentifier snova_75_33_2_shake_ssk = BCObjectIdentifiers.snova.Branch("43").Branch("2");

	public static readonly DerObjectIdentifier snova_75_33_2_shake_esk = BCObjectIdentifiers.snova.Branch("44").Branch("2");

	/*
	 * Snova, NIST round 3 (SNOVA v3.0). Round 3 replaced every round-2 parameter set with nine sets
	 * (v, o, q, l, r, m1, m2), dropped the expanded secret key and hashes the public key into the
	 * signature. The nine sets with the default SHAKE128 public XOF take the Open Quantum Safe
	 * identifiers; the nine sets with the AES128CTR public XOF take the BC leaves 45 to 53 with .3
	 * appended, which oqs-provider also gives them. These are the identifiers in use.
	 */
	/* 1.3.9999.10.1.3 OQS_OID_SNOVA1K */
	public static readonly DerObjectIdentifier snova_I_K = new DerObjectIdentifier("1.3.9999.10.1.3");

	/* 1.3.9999.10.2.3 OQS_OID_SNOVA1B */
	public static readonly DerObjectIdentifier snova_I_B = new DerObjectIdentifier("1.3.9999.10.2.3");

	/* 1.3.9999.10.3.3 OQS_OID_SNOVA1S */
	public static readonly DerObjectIdentifier snova_I_S = new DerObjectIdentifier("1.3.9999.10.3.3");

	/* 1.3.9999.10.4.3 OQS_OID_SNOVA3K */
	public static readonly DerObjectIdentifier snova_III_K = new DerObjectIdentifier("1.3.9999.10.4.3");

	/* 1.3.9999.10.5.3 OQS_OID_SNOVA3B */
	public static readonly DerObjectIdentifier snova_III_B = new DerObjectIdentifier("1.3.9999.10.5.3");

	/* 1.3.9999.10.6.3 OQS_OID_SNOVA3S */
	public static readonly DerObjectIdentifier snova_III_S = new DerObjectIdentifier("1.3.9999.10.6.3");

	/* 1.3.9999.10.7.3 OQS_OID_SNOVA5K */
	public static readonly DerObjectIdentifier snova_V_K = new DerObjectIdentifier("1.3.9999.10.7.3");

	/* 1.3.9999.10.8.3 OQS_OID_SNOVA5B */
	public static readonly DerObjectIdentifier snova_V_B = new DerObjectIdentifier("1.3.9999.10.8.3");

	/* 1.3.9999.10.9.3 OQS_OID_SNOVA5S */
	public static readonly DerObjectIdentifier snova_V_S = new DerObjectIdentifier("1.3.9999.10.9.3");

	public static readonly DerObjectIdentifier snova_I_K_aes = BCObjectIdentifiers.snova.Branch("45").Branch("3");

	public static readonly DerObjectIdentifier snova_I_B_aes = BCObjectIdentifiers.snova.Branch("46").Branch("3");

	public static readonly DerObjectIdentifier snova_I_S_aes = BCObjectIdentifiers.snova.Branch("47").Branch("3");

	public static readonly DerObjectIdentifier snova_III_K_aes = BCObjectIdentifiers.snova.Branch("48").Branch("3");

	public static readonly DerObjectIdentifier snova_III_B_aes = BCObjectIdentifiers.snova.Branch("49").Branch("3");

	public static readonly DerObjectIdentifier snova_III_S_aes = BCObjectIdentifiers.snova.Branch("50").Branch("3");

	public static readonly DerObjectIdentifier snova_V_K_aes = BCObjectIdentifiers.snova.Branch("51").Branch("3");

	public static readonly DerObjectIdentifier snova_V_B_aes = BCObjectIdentifiers.snova.Branch("52").Branch("3");

	public static readonly DerObjectIdentifier snova_V_S_aes = BCObjectIdentifiers.snova.Branch("53").Branch("3");

	/*
	 * FAEST &mdash; symmetric-primitive signature scheme based on AES and the
	 * VOLE-in-the-Head proof system. See
	 * <a href="https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures">
	 * NIST PQC additional signatures Round 3</a> and the FAEST team's specification
	 * (<a href="https://faest.info/faest-spec-v2.0.pdf">FAEST v2.0</a>).
	 * <p>
	 * Twelve parameter sets per the v2.0 spec: six base FAEST variants ({128,192,256}-bit
	 * security in "small signature" (s) and "fast signing" (f) trade-offs) and six
	 * FAEST-EM (Even-Mansour) variants over the same security/trade-off matrix.
	 * <p>
	 * No OQS-tracked OIDs are defined here because the upstream
	 * <a href="https://github.com/open-quantum-safe/liboqs">liboqs</a> /
	 * <a href="https://github.com/open-quantum-safe/oqs-provider">oqs-provider</a> did
	 * not have FAEST integrated as of the bcjava 1.85 cycle. If OQS publishes
	 * 1.3.9999.* identifiers for FAEST, add them as additional commented constants
	 * alongside the BC-arc identifiers below (cf. the {@link #mayo_1} / {@link #mayo1}
	 * dual-arc precedent in the Mayo block).
	 * <p>
	 * Each identifier is a parameter-set leaf with .2 appended for FAEST v2.0, the NIST round-2
	 * version, which the implementation follows; the round-3 identifiers below append .3 to the same
	 * leaves. Bouncy Castle 1.85 to 1.87 used the bare leaves, which are still read but no longer written.
	 */
	public static readonly DerObjectIdentifier faest = BCObjectIdentifiers.bc_sig.Branch("12");

	public static readonly DerObjectIdentifier faest_128s = BCObjectIdentifiers.faest.Branch("1").Branch("2");

	public static readonly DerObjectIdentifier faest_128f = BCObjectIdentifiers.faest.Branch("2").Branch("2");

	public static readonly DerObjectIdentifier faest_192s = BCObjectIdentifiers.faest.Branch("3").Branch("2");

	public static readonly DerObjectIdentifier faest_192f = BCObjectIdentifiers.faest.Branch("4").Branch("2");

	public static readonly DerObjectIdentifier faest_256s = BCObjectIdentifiers.faest.Branch("5").Branch("2");

	public static readonly DerObjectIdentifier faest_256f = BCObjectIdentifiers.faest.Branch("6").Branch("2");

	public static readonly DerObjectIdentifier faest_em_128s = BCObjectIdentifiers.faest.Branch("7").Branch("2");

	public static readonly DerObjectIdentifier faest_em_128f = BCObjectIdentifiers.faest.Branch("8").Branch("2");

	public static readonly DerObjectIdentifier faest_em_192s = BCObjectIdentifiers.faest.Branch("9").Branch("2");

	public static readonly DerObjectIdentifier faest_em_192f = BCObjectIdentifiers.faest.Branch("10").Branch("2");

	public static readonly DerObjectIdentifier faest_em_256s = BCObjectIdentifiers.faest.Branch("11").Branch("2");

	public static readonly DerObjectIdentifier faest_em_256f = BCObjectIdentifiers.faest.Branch("12").Branch("2");

	/*
	 * FAEST, NIST round 3 (FAEST v3). The parameter sets keep their names, but v3 neither makes nor
	 * accepts a v2 signature although the two versions encode their keys alike. Each identifier is
	 * the parameter-set leaf with .3 appended. The round-2 identifiers above remain the ones in use
	 * until the round-3 implementation replaces the round-2 one.
	 */
	public static readonly DerObjectIdentifier faest_128s_r3 = BCObjectIdentifiers.faest.Branch("1").Branch("3");

	public static readonly DerObjectIdentifier faest_128f_r3 = BCObjectIdentifiers.faest.Branch("2").Branch("3");

	public static readonly DerObjectIdentifier faest_192s_r3 = BCObjectIdentifiers.faest.Branch("3").Branch("3");

	public static readonly DerObjectIdentifier faest_192f_r3 = BCObjectIdentifiers.faest.Branch("4").Branch("3");

	public static readonly DerObjectIdentifier faest_256s_r3 = BCObjectIdentifiers.faest.Branch("5").Branch("3");

	public static readonly DerObjectIdentifier faest_256f_r3 = BCObjectIdentifiers.faest.Branch("6").Branch("3");

	public static readonly DerObjectIdentifier faest_em_128s_r3 = BCObjectIdentifiers.faest.Branch("7").Branch("3");

	public static readonly DerObjectIdentifier faest_em_128f_r3 = BCObjectIdentifiers.faest.Branch("8").Branch("3");

	public static readonly DerObjectIdentifier faest_em_192s_r3 = BCObjectIdentifiers.faest.Branch("9").Branch("3");

	public static readonly DerObjectIdentifier faest_em_192f_r3 = BCObjectIdentifiers.faest.Branch("10").Branch("3");

	public static readonly DerObjectIdentifier faest_em_256s_r3 = BCObjectIdentifiers.faest.Branch("11").Branch("3");

	public static readonly DerObjectIdentifier faest_em_256f_r3 = BCObjectIdentifiers.faest.Branch("12").Branch("3");

	/*
	 * MQOM v2.1 ("MQ on my Mind"). BC-allocated arc pending NIST OID assignment.
	 * 36 child OIDs follow the canonical naming
	 * {@code mqom2_<category>_<base-field>_<trade-off>_<variant>}
	 * with category in {cat1, cat3, cat5}, base-field in {gf2, gf16, gf256},
	 * trade-off in {fast, short}, variant in {r3, r5} (the 3-round and 5-round protocol
	 * variants, not NIST rounds).
	 * <p>
	 * Each identifier is a parameter-set leaf with .2 appended for version 2.1, the NIST round-2
	 * version; version 3.0 takes the Open Quantum Safe identifiers below. Bouncy Castle 1.85 to 1.87
	 * used the bare leaves, which are still read but no longer written.
	 */
	public static readonly DerObjectIdentifier mqom = BCObjectIdentifiers.bc_sig.Branch("13");

	public static readonly DerObjectIdentifier mqom2_cat1_gf2_fast_r3 = BCObjectIdentifiers.mqom.Branch("1").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf2_fast_r5 = BCObjectIdentifiers.mqom.Branch("2").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf2_short_r3 = BCObjectIdentifiers.mqom.Branch("3").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf2_short_r5 = BCObjectIdentifiers.mqom.Branch("4").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf16_fast_r3 = BCObjectIdentifiers.mqom.Branch("5").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf16_fast_r5 = BCObjectIdentifiers.mqom.Branch("6").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf16_short_r3 = BCObjectIdentifiers.mqom.Branch("7").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf16_short_r5 = BCObjectIdentifiers.mqom.Branch("8").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf256_fast_r3 = BCObjectIdentifiers.mqom.Branch("9").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf256_fast_r5 = BCObjectIdentifiers.mqom.Branch("10").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf256_short_r3 = BCObjectIdentifiers.mqom.Branch("11").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat1_gf256_short_r5 = BCObjectIdentifiers.mqom.Branch("12").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf2_fast_r3 = BCObjectIdentifiers.mqom.Branch("13").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf2_fast_r5 = BCObjectIdentifiers.mqom.Branch("14").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf2_short_r3 = BCObjectIdentifiers.mqom.Branch("15").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf2_short_r5 = BCObjectIdentifiers.mqom.Branch("16").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf16_fast_r3 = BCObjectIdentifiers.mqom.Branch("17").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf16_fast_r5 = BCObjectIdentifiers.mqom.Branch("18").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf16_short_r3 = BCObjectIdentifiers.mqom.Branch("19").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf16_short_r5 = BCObjectIdentifiers.mqom.Branch("20").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf256_fast_r3 = BCObjectIdentifiers.mqom.Branch("21").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf256_fast_r5 = BCObjectIdentifiers.mqom.Branch("22").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf256_short_r3 = BCObjectIdentifiers.mqom.Branch("23").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat3_gf256_short_r5 = BCObjectIdentifiers.mqom.Branch("24").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf2_fast_r3 = BCObjectIdentifiers.mqom.Branch("25").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf2_fast_r5 = BCObjectIdentifiers.mqom.Branch("26").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf2_short_r3 = BCObjectIdentifiers.mqom.Branch("27").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf2_short_r5 = BCObjectIdentifiers.mqom.Branch("28").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf16_fast_r3 = BCObjectIdentifiers.mqom.Branch("29").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf16_fast_r5 = BCObjectIdentifiers.mqom.Branch("30").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf16_short_r3 = BCObjectIdentifiers.mqom.Branch("31").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf16_short_r5 = BCObjectIdentifiers.mqom.Branch("32").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf256_fast_r3 = BCObjectIdentifiers.mqom.Branch("33").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf256_fast_r5 = BCObjectIdentifiers.mqom.Branch("34").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf256_short_r3 = BCObjectIdentifiers.mqom.Branch("35").Branch("2");

	public static readonly DerObjectIdentifier mqom2_cat5_gf256_short_r5 = BCObjectIdentifiers.mqom.Branch("36").Branch("2");

	/*
	 * MQOM, NIST round 3 (MQOM v3.0) - the Open Quantum Safe identifiers. Version 3.0 removed all 36
	 * version 2.1 sets and defines 18 new ones: fast and short over GF(16) and shorter over GF(2), each
	 * with the correlated-tree (ct) and one-tree (ot) optimisation, for categories 1, 3 and 5. The
	 * version 2.1 identifiers above remain the ones in use until the version 3.0 implementation
	 * replaces the version 2.1 one.
	 */
	/* 1.3.9999.11.1.9 OQS_OID_MQOM3CAT1GF16FASTCT */
	public static readonly DerObjectIdentifier mqom3_cat1_gf16_fast_ct = new DerObjectIdentifier("1.3.9999.11.1.9");

	/* 1.3.9999.11.1.11 OQS_OID_MQOM3CAT1GF16FASTOT */
	public static readonly DerObjectIdentifier mqom3_cat1_gf16_fast_ot = new DerObjectIdentifier("1.3.9999.11.1.11");

	/* 1.3.9999.11.1.13 OQS_OID_MQOM3CAT1GF16SHORTCT */
	public static readonly DerObjectIdentifier mqom3_cat1_gf16_short_ct = new DerObjectIdentifier("1.3.9999.11.1.13");

	/* 1.3.9999.11.1.15 OQS_OID_MQOM3CAT1GF16SHORTOT */
	public static readonly DerObjectIdentifier mqom3_cat1_gf16_short_ot = new DerObjectIdentifier("1.3.9999.11.1.15");

	/* 1.3.9999.11.1.17 OQS_OID_MQOM3CAT1GF2SHORTERCT */
	public static readonly DerObjectIdentifier mqom3_cat1_gf2_shorter_ct = new DerObjectIdentifier("1.3.9999.11.1.17");

	/* 1.3.9999.11.1.19 OQS_OID_MQOM3CAT1GF2SHORTEROT */
	public static readonly DerObjectIdentifier mqom3_cat1_gf2_shorter_ot = new DerObjectIdentifier("1.3.9999.11.1.19");

	/* 1.3.9999.11.3.9 OQS_OID_MQOM3CAT3GF16FASTCT */
	public static readonly DerObjectIdentifier mqom3_cat3_gf16_fast_ct = new DerObjectIdentifier("1.3.9999.11.3.9");

	/* 1.3.9999.11.3.11 OQS_OID_MQOM3CAT3GF16FASTOT */
	public static readonly DerObjectIdentifier mqom3_cat3_gf16_fast_ot = new DerObjectIdentifier("1.3.9999.11.3.11");

	/* 1.3.9999.11.3.13 OQS_OID_MQOM3CAT3GF16SHORTCT */
	public static readonly DerObjectIdentifier mqom3_cat3_gf16_short_ct = new DerObjectIdentifier("1.3.9999.11.3.13");

	/* 1.3.9999.11.3.15 OQS_OID_MQOM3CAT3GF16SHORTOT */
	public static readonly DerObjectIdentifier mqom3_cat3_gf16_short_ot = new DerObjectIdentifier("1.3.9999.11.3.15");

	/* 1.3.9999.11.3.17 OQS_OID_MQOM3CAT3GF2SHORTERCT */
	public static readonly DerObjectIdentifier mqom3_cat3_gf2_shorter_ct = new DerObjectIdentifier("1.3.9999.11.3.17");

	/* 1.3.9999.11.3.19 OQS_OID_MQOM3CAT3GF2SHORTEROT */
	public static readonly DerObjectIdentifier mqom3_cat3_gf2_shorter_ot = new DerObjectIdentifier("1.3.9999.11.3.19");

	/* 1.3.9999.11.5.9 OQS_OID_MQOM3CAT5GF16FASTCT */
	public static readonly DerObjectIdentifier mqom3_cat5_gf16_fast_ct = new DerObjectIdentifier("1.3.9999.11.5.9");

	/* 1.3.9999.11.5.11 OQS_OID_MQOM3CAT5GF16FASTOT */
	public static readonly DerObjectIdentifier mqom3_cat5_gf16_fast_ot = new DerObjectIdentifier("1.3.9999.11.5.11");

	/* 1.3.9999.11.5.13 OQS_OID_MQOM3CAT5GF16SHORTCT */
	public static readonly DerObjectIdentifier mqom3_cat5_gf16_short_ct = new DerObjectIdentifier("1.3.9999.11.5.13");

	/* 1.3.9999.11.5.15 OQS_OID_MQOM3CAT5GF16SHORTOT */
	public static readonly DerObjectIdentifier mqom3_cat5_gf16_short_ot = new DerObjectIdentifier("1.3.9999.11.5.15");

	/* 1.3.9999.11.5.17 OQS_OID_MQOM3CAT5GF2SHORTERCT */
	public static readonly DerObjectIdentifier mqom3_cat5_gf2_shorter_ct = new DerObjectIdentifier("1.3.9999.11.5.17");

	/* 1.3.9999.11.5.19 OQS_OID_MQOM3CAT5GF2SHORTEROT */
	public static readonly DerObjectIdentifier mqom3_cat5_gf2_shorter_ot = new DerObjectIdentifier("1.3.9999.11.5.19");

	/*
	 * UOV (Unbalanced Oil and Vinegar). BC-allocated arc pending NIST OID
	 * assignment from the additional-signatures round of NIST's PQC
	 * standardisation. Twelve child OIDs follow the canonical naming
	 * {@code uov_<security-level>_<encoding-variant>} where
	 * security-level is in {Is, Ip, III, V} and encoding-variant is in
	 * {classic, pkc, pkc_skc}. See pqov reference implementation
	 * (https://github.com/pqov/pqov) for the algorithm definitions.
	 * <p>
	 * Each identifier is a parameter-set leaf with .2 appended for the NIST round-2 version, which
	 * the implementation follows; the round-3 identifiers below append .3 to the same leaves. Bouncy
	 * Castle 1.85 to 1.87 used the bare leaves, which are still read but no longer written.
	 */
	public static readonly DerObjectIdentifier uov = BCObjectIdentifiers.bc_sig.Branch("14");

	public static readonly DerObjectIdentifier uov_Is_classic = BCObjectIdentifiers.uov.Branch("1").Branch("2");

	public static readonly DerObjectIdentifier uov_Is_pkc = BCObjectIdentifiers.uov.Branch("2").Branch("2");

	public static readonly DerObjectIdentifier uov_Is_pkc_skc = BCObjectIdentifiers.uov.Branch("3").Branch("2");

	public static readonly DerObjectIdentifier uov_Ip_classic = BCObjectIdentifiers.uov.Branch("4").Branch("2");

	public static readonly DerObjectIdentifier uov_Ip_pkc = BCObjectIdentifiers.uov.Branch("5").Branch("2");

	public static readonly DerObjectIdentifier uov_Ip_pkc_skc = BCObjectIdentifiers.uov.Branch("6").Branch("2");

	public static readonly DerObjectIdentifier uov_III_classic = BCObjectIdentifiers.uov.Branch("7").Branch("2");

	public static readonly DerObjectIdentifier uov_III_pkc = BCObjectIdentifiers.uov.Branch("8").Branch("2");

	public static readonly DerObjectIdentifier uov_III_pkc_skc = BCObjectIdentifiers.uov.Branch("9").Branch("2");

	public static readonly DerObjectIdentifier uov_V_classic = BCObjectIdentifiers.uov.Branch("10").Branch("2");

	public static readonly DerObjectIdentifier uov_V_pkc = BCObjectIdentifiers.uov.Branch("11").Branch("2");

	public static readonly DerObjectIdentifier uov_V_pkc_skc = BCObjectIdentifiers.uov.Branch("12").Branch("2");

	/*
	 * UOV, NIST round 3. Round 3 changed (n, m) of uov-Ip, uov-III and uov-V. Its changelog leaves
	 * uov-Is as it was, but uov-Is takes round-3 identifiers too, so that every round-3 set ends in .3.
	 * Each round-3 identifier is the parameter-set leaf with .3 appended. The round-2 identifiers above
	 * remain the ones in use until the round-3 implementation replaces the round-2 one.
	 */
	public static readonly DerObjectIdentifier uov_Is_classic_r3 = BCObjectIdentifiers.uov.Branch("1").Branch("3");

	public static readonly DerObjectIdentifier uov_Is_pkc_r3 = BCObjectIdentifiers.uov.Branch("2").Branch("3");

	public static readonly DerObjectIdentifier uov_Is_pkc_skc_r3 = BCObjectIdentifiers.uov.Branch("3").Branch("3");

	public static readonly DerObjectIdentifier uov_Ip_classic_r3 = BCObjectIdentifiers.uov.Branch("4").Branch("3");

	public static readonly DerObjectIdentifier uov_Ip_pkc_r3 = BCObjectIdentifiers.uov.Branch("5").Branch("3");

	public static readonly DerObjectIdentifier uov_Ip_pkc_skc_r3 = BCObjectIdentifiers.uov.Branch("6").Branch("3");

	public static readonly DerObjectIdentifier uov_III_classic_r3 = BCObjectIdentifiers.uov.Branch("7").Branch("3");

	public static readonly DerObjectIdentifier uov_III_pkc_r3 = BCObjectIdentifiers.uov.Branch("8").Branch("3");

	public static readonly DerObjectIdentifier uov_III_pkc_skc_r3 = BCObjectIdentifiers.uov.Branch("9").Branch("3");

	public static readonly DerObjectIdentifier uov_V_classic_r3 = BCObjectIdentifiers.uov.Branch("10").Branch("3");

	public static readonly DerObjectIdentifier uov_V_pkc_r3 = BCObjectIdentifiers.uov.Branch("11").Branch("3");

	public static readonly DerObjectIdentifier uov_V_pkc_skc_r3 = BCObjectIdentifiers.uov.Branch("12").Branch("3");

	/*
	 * SQIsign (Short Quaternion and Isogeny Signature). BC-allocated arc
	 * pending NIST OID assignment from the additional-signatures round of
	 * NIST's PQC standardisation. Three child OIDs follow the canonical
	 * NIST-API parameter-set naming {@code sqisign_lvl<n>} with
	 * n in {1, 3, 5}.
	 * <p>
	 * Each identifier is a parameter-set leaf with .2 appended for SQIsign v2, the NIST round-2
	 * version; the round-3 identifiers below, which the implementation uses, append .3 to the same
	 * leaves. Bouncy Castle 1.85 to 1.87 implemented v2 under the bare leaves. v3 neither makes nor
	 * accepts a v2 signature, so neither the bare leaves nor the round-2 identifiers are recognised:
	 * a v2 key is refused rather than read as a v3 one.
	 */
	public static readonly DerObjectIdentifier sqisign = BCObjectIdentifiers.bc_sig.Branch("19");

	public static readonly DerObjectIdentifier sqisign_lvl1 = BCObjectIdentifiers.sqisign.Branch("1").Branch("2");

	public static readonly DerObjectIdentifier sqisign_lvl3 = BCObjectIdentifiers.sqisign.Branch("2").Branch("2");

	public static readonly DerObjectIdentifier sqisign_lvl5 = BCObjectIdentifiers.sqisign.Branch("3").Branch("2");

	/*
	 * SQIsign, NIST round 3 (SQIsign v3). The parameter sets keep their names, but v3 defines them
	 * over new primes and neither makes nor accepts a v2 signature. Each identifier is the
	 * parameter-set leaf with .3 appended.
	 */
	public static readonly DerObjectIdentifier sqisign_lvl1_r3 = BCObjectIdentifiers.sqisign.Branch("1").Branch("3");

	public static readonly DerObjectIdentifier sqisign_lvl3_r3 = BCObjectIdentifiers.sqisign.Branch("2").Branch("3");

	public static readonly DerObjectIdentifier sqisign_lvl5_r3 = BCObjectIdentifiers.sqisign.Branch("3").Branch("3");

	/*
	 * HAETAE &mdash; lattice-based signature scheme submitted to the
	 * KpqC (Korean Post-Quantum Cryptography) standardisation effort. See
	 * <a href="https://kpqc.or.kr">KpqC</a> and the HAETAE team's
	 * specification document.
	 * <p>
	 * Three parameter sets are provided: HAETAE-2 (NIST level 2), HAETAE-3
	 * (NIST level 3) and HAETAE-5 (NIST level 5).
	 */
	public static readonly DerObjectIdentifier haetae = BCObjectIdentifiers.bc_sig.Branch("18");

	public static readonly DerObjectIdentifier haetae2 = BCObjectIdentifiers.haetae.Branch("1");

	public static readonly DerObjectIdentifier haetae3 = BCObjectIdentifiers.haetae.Branch("2");

	public static readonly DerObjectIdentifier haetae5 = BCObjectIdentifiers.haetae.Branch("3");

	/*
	 * NTRU+
	 * */
	public static readonly DerObjectIdentifier pqc_kem_ntruplus = BCObjectIdentifiers.bc_kem.Branch("10");

	public static readonly DerObjectIdentifier ntruplus768 = BCObjectIdentifiers.pqc_kem_ntruplus.Branch("1");

	public static readonly DerObjectIdentifier ntruplus864 = BCObjectIdentifiers.pqc_kem_ntruplus.Branch("2");

	public static readonly DerObjectIdentifier ntruplus1152 = BCObjectIdentifiers.pqc_kem_ntruplus.Branch("3");

	/*
	 * Hawk PQC signature scheme — parent arc and the three parameter-set OIDs
	 * (hawk-256, hawk-512, hawk-1024).
	 */
	public static readonly DerObjectIdentifier hawk = BCObjectIdentifiers.bc_sig.Branch("15");

	public static readonly DerObjectIdentifier hawk256 = BCObjectIdentifiers.hawk.Branch("1");

	public static readonly DerObjectIdentifier hawk512 = BCObjectIdentifiers.hawk.Branch("2");

	public static readonly DerObjectIdentifier hawk1024 = BCObjectIdentifiers.hawk.Branch("3");

	/*
	 * SDitH (Syndrome-Decoding-in-the-Head). BC-allocated arc pending NIST OID
	 * assignment. Version 1.1 of the specification, the round-1 submission, defines 12 variants
	 * formed from the cross of {hypercube, threshold} × {cat1, cat3, cat5} × {gf256, p251};
	 * all 12 are wired in. Leaves are assigned in canonical order:
	 * hypercube cat1/3/5 gf256 = .1/.2/.3, hypercube cat1/3/5 p251 = .4/.5/.6,
	 * threshold cat1/3/5 gf256 = .7/.8/.9, threshold cat1/3/5 p251 = .10/.11/.12,
	 * and each identifier is its leaf with .1 appended for the round-1 version. Bouncy Castle 1.85
	 * to 1.87 used the bare leaves, which are still read but no longer written.
	 * Versions 2.0 (round 2) and 3.0 (round 3) replaced this MPC-in-the-Head scheme with a
	 * VOLE-in-the-Head one over GF(2).
	 */
	public static readonly DerObjectIdentifier sdith = BCObjectIdentifiers.bc_sig.Branch("16");

	public static readonly DerObjectIdentifier sdith_hypercube_cat1_gf256 = BCObjectIdentifiers.sdith.Branch("1").Branch("1");

	public static readonly DerObjectIdentifier sdith_hypercube_cat3_gf256 = BCObjectIdentifiers.sdith.Branch("2").Branch("1");

	public static readonly DerObjectIdentifier sdith_hypercube_cat5_gf256 = BCObjectIdentifiers.sdith.Branch("3").Branch("1");

	public static readonly DerObjectIdentifier sdith_hypercube_cat1_p251 = BCObjectIdentifiers.sdith.Branch("4").Branch("1");

	public static readonly DerObjectIdentifier sdith_hypercube_cat3_p251 = BCObjectIdentifiers.sdith.Branch("5").Branch("1");

	public static readonly DerObjectIdentifier sdith_hypercube_cat5_p251 = BCObjectIdentifiers.sdith.Branch("6").Branch("1");

	public static readonly DerObjectIdentifier sdith_threshold_cat1_gf256 = BCObjectIdentifiers.sdith.Branch("7").Branch("1");

	public static readonly DerObjectIdentifier sdith_threshold_cat3_gf256 = BCObjectIdentifiers.sdith.Branch("8").Branch("1");

	public static readonly DerObjectIdentifier sdith_threshold_cat5_gf256 = BCObjectIdentifiers.sdith.Branch("9").Branch("1");

	public static readonly DerObjectIdentifier sdith_threshold_cat1_p251 = BCObjectIdentifiers.sdith.Branch("10").Branch("1");

	public static readonly DerObjectIdentifier sdith_threshold_cat3_p251 = BCObjectIdentifiers.sdith.Branch("11").Branch("1");

	public static readonly DerObjectIdentifier sdith_threshold_cat5_p251 = BCObjectIdentifiers.sdith.Branch("12").Branch("1");

	/*
	 * SDitH, NIST round 3 (SD-in-the-Head-3, version 3.0). None of its twelve proposed parameter sets
	 * has a counterpart above, so they take the BC leaves 13 to 24 with .3 appended: the six main sets
	 * with hash-based grinding, then the six alternative sets with cipher-based grinding. The
	 * version 1.1 identifiers above remain the ones in use until the version 3.0 implementation
	 * replaces the version 1.1 one.
	 */
	public static readonly DerObjectIdentifier sdith3_L1_gf2_short = BCObjectIdentifiers.sdith.Branch("13").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L1_gf2_fast = BCObjectIdentifiers.sdith.Branch("14").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L3_gf2_short = BCObjectIdentifiers.sdith.Branch("15").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L3_gf2_fast = BCObjectIdentifiers.sdith.Branch("16").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L5_gf2_short = BCObjectIdentifiers.sdith.Branch("17").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L5_gf2_fast = BCObjectIdentifiers.sdith.Branch("18").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L1_gf2_short_cipherpow = BCObjectIdentifiers.sdith.Branch("19").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L1_gf2_fast_cipherpow = BCObjectIdentifiers.sdith.Branch("20").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L3_gf2_short_cipherpow = BCObjectIdentifiers.sdith.Branch("21").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L3_gf2_fast_cipherpow = BCObjectIdentifiers.sdith.Branch("22").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L5_gf2_short_cipherpow = BCObjectIdentifiers.sdith.Branch("23").Branch("3");

	public static readonly DerObjectIdentifier sdith3_L5_gf2_fast_cipherpow = BCObjectIdentifiers.sdith.Branch("24").Branch("3");

	/*
	 * QR-UOV &mdash; multivariate signature scheme based on quotient-ring UOV.
	 * Round 2 submission to the NIST PQC additional signatures process.
	 * <p>
	 * Twelve parameter sets covering NIST security categories 1/3/5 with various
	 * (q, L, v, m) combinations.
	 * <p>
	 * Each identifier is a parameter-set leaf with .2 appended for the NIST round-2 version, which
	 * the implementation follows; the round-3 identifiers below append .3 to the same leaves. Bouncy
	 * Castle 1.85 to 1.87 used the bare leaves, which are still read but no longer written.
	 */
	public static readonly DerObjectIdentifier qruov = BCObjectIdentifiers.bc_sig.Branch("17");

	public static readonly DerObjectIdentifier qruov1q127L3v156m54 = BCObjectIdentifiers.qruov.Branch("1").Branch("2");

	public static readonly DerObjectIdentifier qruov1q31L3v165m60 = BCObjectIdentifiers.qruov.Branch("2").Branch("2");

	public static readonly DerObjectIdentifier qruov1q31L10v600m70 = BCObjectIdentifiers.qruov.Branch("3").Branch("2");

	public static readonly DerObjectIdentifier qruov1q7L10v740m100 = BCObjectIdentifiers.qruov.Branch("4").Branch("2");

	public static readonly DerObjectIdentifier qruov3q127L3v228m78 = BCObjectIdentifiers.qruov.Branch("5").Branch("2");

	public static readonly DerObjectIdentifier qruov3q31L3v246m87 = BCObjectIdentifiers.qruov.Branch("6").Branch("2");

	public static readonly DerObjectIdentifier qruov3q31L10v890m100 = BCObjectIdentifiers.qruov.Branch("7").Branch("2");

	public static readonly DerObjectIdentifier qruov3q7L10v1100m140 = BCObjectIdentifiers.qruov.Branch("8").Branch("2");

	public static readonly DerObjectIdentifier qruov5q127L3v306m105 = BCObjectIdentifiers.qruov.Branch("9").Branch("2");

	public static readonly DerObjectIdentifier qruov5q31L3v324m114 = BCObjectIdentifiers.qruov.Branch("10").Branch("2");

	public static readonly DerObjectIdentifier qruov5q31L10v1120m120 = BCObjectIdentifiers.qruov.Branch("11").Branch("2");

	public static readonly DerObjectIdentifier qruov5q7L10v1490m190 = BCObjectIdentifiers.qruov.Branch("12").Branch("2");

	/*
	 * QR-UOV, NIST round 3. Round 3 changed signing and verification (a rank threshold on the oil
	 * system, and the signature is the lexicographically smaller of s and -s), so no set is compatible
	 * with round 2. It keeps all twelve round-2 (q, L, v, m) sets, whose identifiers are their
	 * leaves with .3 appended, and adds three q = 127, L = 10 sets, which take the BC leaves 13 to 15
	 * with .3 appended. As in round 2, the identifiers name the sets with the SHAKE-based PRG. The
	 * round-2 identifiers above remain the ones in use until the round-3 implementation replaces the
	 * round-2 one.
	 */
	public static readonly DerObjectIdentifier qruov1q127L3v156m54_r3 = BCObjectIdentifiers.qruov.Branch("1").Branch("3");

	public static readonly DerObjectIdentifier qruov1q31L3v165m60_r3 = BCObjectIdentifiers.qruov.Branch("2").Branch("3");

	public static readonly DerObjectIdentifier qruov1q31L10v600m70_r3 = BCObjectIdentifiers.qruov.Branch("3").Branch("3");

	public static readonly DerObjectIdentifier qruov1q7L10v740m100_r3 = BCObjectIdentifiers.qruov.Branch("4").Branch("3");

	public static readonly DerObjectIdentifier qruov3q127L3v228m78_r3 = BCObjectIdentifiers.qruov.Branch("5").Branch("3");

	public static readonly DerObjectIdentifier qruov3q31L3v246m87_r3 = BCObjectIdentifiers.qruov.Branch("6").Branch("3");

	public static readonly DerObjectIdentifier qruov3q31L10v890m100_r3 = BCObjectIdentifiers.qruov.Branch("7").Branch("3");

	public static readonly DerObjectIdentifier qruov3q7L10v1100m140_r3 = BCObjectIdentifiers.qruov.Branch("8").Branch("3");

	public static readonly DerObjectIdentifier qruov5q127L3v306m105_r3 = BCObjectIdentifiers.qruov.Branch("9").Branch("3");

	public static readonly DerObjectIdentifier qruov5q31L3v324m114_r3 = BCObjectIdentifiers.qruov.Branch("10").Branch("3");

	public static readonly DerObjectIdentifier qruov5q31L10v1120m120_r3 = BCObjectIdentifiers.qruov.Branch("11").Branch("3");

	public static readonly DerObjectIdentifier qruov5q7L10v1490m190_r3 = BCObjectIdentifiers.qruov.Branch("12").Branch("3");

	public static readonly DerObjectIdentifier qruov1q127L10v540m60 = BCObjectIdentifiers.qruov.Branch("13").Branch("3");

	public static readonly DerObjectIdentifier qruov3q127L10v820m90 = BCObjectIdentifiers.qruov.Branch("14").Branch("3");

	public static readonly DerObjectIdentifier qruov5q127L10v1040m110 = BCObjectIdentifiers.qruov.Branch("15").Branch("3");

	/*
	 * AIMer post-quantum digital signature scheme (KpqC Round 2 submission).
	 * Parent arc and the six parameter-set OIDs
	 * (aimer-128f/s, aimer-192f/s, aimer-256f/s).
	 * <p>
	 * bc-sig.16/17/18/19 are taken by SDitH/QR-UOV/Haetae/SQIsign; AIMer takes bc-sig.20.
	 */
	public static readonly DerObjectIdentifier aimer = BCObjectIdentifiers.bc_sig.Branch("20");

	public static readonly DerObjectIdentifier aimer_128f = BCObjectIdentifiers.aimer.Branch("1");

	public static readonly DerObjectIdentifier aimer_128s = BCObjectIdentifiers.aimer.Branch("2");

	public static readonly DerObjectIdentifier aimer_192f = BCObjectIdentifiers.aimer.Branch("3");

	public static readonly DerObjectIdentifier aimer_192s = BCObjectIdentifiers.aimer.Branch("4");

	public static readonly DerObjectIdentifier aimer_256f = BCObjectIdentifiers.aimer.Branch("5");

	public static readonly DerObjectIdentifier aimer_256s = BCObjectIdentifiers.aimer.Branch("6");

	/*
	 * SMAUG-T
	 * */
	public static readonly DerObjectIdentifier pqc_kem_smaugt = BCObjectIdentifiers.bc_kem.Branch("11");

	public static readonly DerObjectIdentifier smaugt_mode1 = BCObjectIdentifiers.pqc_kem_smaugt.Branch("1");

	public static readonly DerObjectIdentifier smaugt_mode3 = BCObjectIdentifiers.pqc_kem_smaugt.Branch("2");

	public static readonly DerObjectIdentifier smaugt_mode5 = BCObjectIdentifiers.pqc_kem_smaugt.Branch("3");

	public static readonly DerObjectIdentifier smaugt_modet = BCObjectIdentifiers.pqc_kem_smaugt.Branch("4");

	/*
	 * Composite FrodoKEM test OIDs for draft-song-lamps-pq-composite-frodokem and
	 * draft-song-lamps-cms-composite-frodokem, for interoperability testing until IANA assigns the drafts'
	 * TBD1 to TBD8 under id-alg (1.3.6.1.5.5.7.6). Branch N stands for TBDN.
	 * <p>
	 * The names follow the -02 revisions of the drafts, which add SHAKE to the names of TBD1 to TBD4; the -01
	 * name is given beside each of those. The names may change again as the drafts are revised, but these
	 * OIDs will not.
	 */
	public static readonly DerObjectIdentifier pqc_kem_composite_frodokem = BCObjectIdentifiers.bc_kem.Branch("12");

	/* TBD1 id-FrodoKEM976-SHAKE-RSA3072-SHA3-256 (-01: id-FrodoKEM976-RSA3072-SHA3-256) */
	public static readonly DerObjectIdentifier id_FrodoKEM976_SHAKE_RSA3072_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("1");

	/* TBD2 id-FrodoKEM976-SHAKE-X25519-SHA3-256 (-01: id-FrodoKEM976-X25519-SHA3-256) */
	public static readonly DerObjectIdentifier id_FrodoKEM976_SHAKE_X25519_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("2");

	/* TBD3 id-FrodoKEM1344-SHAKE-RSA4096-SHA3-256 (-01: id-FrodoKEM1344-RSA4096-SHA3-256) */
	public static readonly DerObjectIdentifier id_FrodoKEM1344_SHAKE_RSA4096_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("3");

	/* TBD4 id-FrodoKEM1344-SHAKE-X448-SHA3-256 (-01: id-FrodoKEM1344-X448-SHA3-256) */
	public static readonly DerObjectIdentifier id_FrodoKEM1344_SHAKE_X448_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("4");

	/* TBD5 id-FrodoKEM976-AES-RSA3072-SHA3-256 */
	public static readonly DerObjectIdentifier id_FrodoKEM976_AES_RSA3072_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("5");

	/* TBD6 id-FrodoKEM976-AES-X25519-SHA3-256 */
	public static readonly DerObjectIdentifier id_FrodoKEM976_AES_X25519_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("6");

	/* TBD7 id-FrodoKEM1344-AES-RSA4096-SHA3-256 */
	public static readonly DerObjectIdentifier id_FrodoKEM1344_AES_RSA4096_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("7");

	/* TBD8 id-FrodoKEM1344-AES-X448-SHA3-256 */
	public static readonly DerObjectIdentifier id_FrodoKEM1344_AES_X448_SHA3_256 = BCObjectIdentifiers.pqc_kem_composite_frodokem.Branch("8");

	/*
	 * attributes(6) - CMS/S-MIME attribute types
	 * <p>
	 * 1.3.6.1.4.1.22554.6
	 */
	public static readonly DerObjectIdentifier bc_attr = BCObjectIdentifiers.bc.Branch("6");

	/*
	 * c509(7) - stand-in object identifiers for C509 integer codes with no registered OID
	 * (draft-ietf-cose-cbor-encoded-cert-21 Section 8). There is one sub-arc per C509 registry:
	 * RDN Attributes(1), Extensions(2), Certificate Policies(3), Extended Key Usages(4) and
	 * CR Attributes(5). Under a registry's sub-arc a code N &gt;= 0 is { 0 N } and a code N &lt; 0 is
	 * { 1 (-(N + 1)) }. They exist only so a natively signed (type 2) C509 structure can be viewed
	 * through the OID-based ASN.1 types and must never appear in an X.509 encoding.
	 * <p>
	 * 1.3.6.1.4.1.22554.7
	 */
	public static readonly DerObjectIdentifier bc_c509 = BCObjectIdentifiers.bc.Branch("7");

	/*
	 * X-Wing, the X25519 and ML-KEM-768 hybrid KEM of draft-connolly-cfrg-xwing-kem-11. The value is the
	 * draft's id-XWing (Section 5.8), assigned in its authors' private enterprise arc rather than in the
	 * Bouncy Castle arc: { 1 3 6 1 4 1 62253 25722 }. The subjectPublicKey is the raw 1216-byte
	 * encapsulation key and the privateKey OCTET STRING the raw 32-byte seed, both with parameters absent.
	 */
	public static readonly DerObjectIdentifier xwing = (new DerObjectIdentifier("1.3.6.1.4.1.62253.25722")).Intern();
}
