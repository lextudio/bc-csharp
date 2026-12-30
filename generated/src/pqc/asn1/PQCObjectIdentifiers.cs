namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using BCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.BCObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * PQC:
 * <p>
 * { iso(1) identifier-organization(3) dod(6) internet(1) private(4) 1 8301 3 1 3 5 3 ... }
 */
public partial interface PqcObjectIdentifiers {
	/* 1.3.6.1.4.1.8301.3.1.3.5.3.2 */
	public static readonly DerObjectIdentifier rainbow = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.5.3.2");

	/* 1.3.6.1.4.1.8301.3.1.3.5.3.2.1 */
	public static readonly DerObjectIdentifier rainbowWithSha1 = PqcObjectIdentifiers.rainbow.Branch("1");

	/* 1.3.6.1.4.1.8301.3.1.3.5.3.2.2 */
	public static readonly DerObjectIdentifier rainbowWithSha224 = PqcObjectIdentifiers.rainbow.Branch("2");

	/* 1.3.6.1.4.1.8301.3.1.3.5.3.2.3 */
	public static readonly DerObjectIdentifier rainbowWithSha256 = PqcObjectIdentifiers.rainbow.Branch("3");

	/* 1.3.6.1.4.1.8301.3.1.3.5.3.2.4 */
	public static readonly DerObjectIdentifier rainbowWithSha384 = PqcObjectIdentifiers.rainbow.Branch("4");

	/* 1.3.6.1.4.1.8301.3.1.3.5.3.2.5 */
	public static readonly DerObjectIdentifier rainbowWithSha512 = PqcObjectIdentifiers.rainbow.Branch("5");

	/* 1.3.6.1.4.1.8301.3.1.3.3 */
	public static readonly DerObjectIdentifier gmss = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.3");

	/* 1.3.6.1.4.1.8301.3.1.3.3.1 */
	public static readonly DerObjectIdentifier gmssWithSha1 = PqcObjectIdentifiers.gmss.Branch("1");

	/* 1.3.6.1.4.1.8301.3.1.3.3.2 */
	public static readonly DerObjectIdentifier gmssWithSha224 = PqcObjectIdentifiers.gmss.Branch("2");

	/* 1.3.6.1.4.1.8301.3.1.3.3.3 */
	public static readonly DerObjectIdentifier gmssWithSha256 = PqcObjectIdentifiers.gmss.Branch("3");

	/* 1.3.6.1.4.1.8301.3.1.3.3.4 */
	public static readonly DerObjectIdentifier gmssWithSha384 = PqcObjectIdentifiers.gmss.Branch("4");

	/* 1.3.6.1.4.1.8301.3.1.3.3.5 */
	public static readonly DerObjectIdentifier gmssWithSha512 = PqcObjectIdentifiers.gmss.Branch("5");

	/* 1.3.6.1.4.1.8301.3.1.3.4.1 */
	public static readonly DerObjectIdentifier mcEliece = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.1");

	/* 1.3.6.1.4.1.8301.3.1.3.4.2 */
	public static readonly DerObjectIdentifier mcElieceCca2 = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2");

	public static readonly DerObjectIdentifier mcElieceFujisaki = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2.1");

	public static readonly DerObjectIdentifier mcEliecePointcheval = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2.2");

	public static readonly DerObjectIdentifier mcElieceKobara_Imai = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2.3");

	public static readonly DerObjectIdentifier sphincs256 = BCObjectIdentifiers.sphincs256;

	public static readonly DerObjectIdentifier sphincs256_with_BLAKE512 = BCObjectIdentifiers.sphincs256_with_BLAKE512;

	public static readonly DerObjectIdentifier sphincs256_with_SHA512 = BCObjectIdentifiers.sphincs256_with_SHA512;

	public static readonly DerObjectIdentifier sphincs256_with_SHA3_512 = BCObjectIdentifiers.sphincs256_with_SHA3_512;

	public static readonly DerObjectIdentifier newHope = BCObjectIdentifiers.newHope;

	/*
	 * XMSS
	 */
	public static readonly DerObjectIdentifier xmss = BCObjectIdentifiers.xmss;

	public static readonly DerObjectIdentifier xmss_SHA256ph = BCObjectIdentifiers.xmss_SHA256ph;

	public static readonly DerObjectIdentifier xmss_SHA512ph = BCObjectIdentifiers.xmss_SHA512ph;

	public static readonly DerObjectIdentifier xmss_SHAKE128ph = BCObjectIdentifiers.xmss_SHAKE128ph;

	public static readonly DerObjectIdentifier xmss_SHAKE256ph = BCObjectIdentifiers.xmss_SHAKE256ph;

	public static readonly DerObjectIdentifier xmss_SHA256 = BCObjectIdentifiers.xmss_SHA256;

	public static readonly DerObjectIdentifier xmss_SHA512 = BCObjectIdentifiers.xmss_SHA512;

	public static readonly DerObjectIdentifier xmss_SHAKE128 = BCObjectIdentifiers.xmss_SHAKE128;

	public static readonly DerObjectIdentifier xmss_SHAKE256 = BCObjectIdentifiers.xmss_SHAKE256;

	/*
	 * XMSS^MT
	 */
	public static readonly DerObjectIdentifier xmss_mt = BCObjectIdentifiers.xmss_mt;

	public static readonly DerObjectIdentifier xmss_mt_SHA256ph = BCObjectIdentifiers.xmss_mt_SHA256ph;

	public static readonly DerObjectIdentifier xmss_mt_SHA512ph = BCObjectIdentifiers.xmss_mt_SHA512ph;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE128ph = BCObjectIdentifiers.xmss_mt_SHAKE128ph;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE256ph = BCObjectIdentifiers.xmss_mt_SHAKE256ph;

	public static readonly DerObjectIdentifier xmss_mt_SHA256 = BCObjectIdentifiers.xmss_mt_SHA256;

	public static readonly DerObjectIdentifier xmss_mt_SHA512 = BCObjectIdentifiers.xmss_mt_SHA512;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE128 = BCObjectIdentifiers.xmss_mt_SHAKE128;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE256 = BCObjectIdentifiers.xmss_mt_SHAKE256;

	// old OIDs.
	/*
	 * @deprecated use xmss_SHA256ph
	 */
	public static readonly DerObjectIdentifier xmss_with_SHA256 = PqcObjectIdentifiers.xmss_SHA256ph;

	/*
	 * @deprecated use xmss_SHA512ph
	 */
	public static readonly DerObjectIdentifier xmss_with_SHA512 = PqcObjectIdentifiers.xmss_SHA512ph;

	/*
	 * @deprecated use xmss_SHAKE128ph
	 */
	public static readonly DerObjectIdentifier xmss_with_SHAKE128 = PqcObjectIdentifiers.xmss_SHAKE128ph;

	/*
	 * @deprecated use xmss_SHAKE256ph
	 */
	public static readonly DerObjectIdentifier xmss_with_SHAKE256 = PqcObjectIdentifiers.xmss_SHAKE256ph;

	/*
	 * @deprecated use xmss_mt_SHA256ph
	 */
	public static readonly DerObjectIdentifier xmss_mt_with_SHA256 = PqcObjectIdentifiers.xmss_mt_SHA256ph;

	/*
	 * @deprecated use xmss_mt_SHA512ph
	 */
	public static readonly DerObjectIdentifier xmss_mt_with_SHA512 = PqcObjectIdentifiers.xmss_mt_SHA512ph;

	/*
	 * @deprecated use xmss_mt_SHAKE128ph
	 */
	public static readonly DerObjectIdentifier xmss_mt_with_SHAKE128 = PqcObjectIdentifiers.xmss_mt_SHAKE128ph;

	/*
	 * @deprecated use xmss_mt_SHAKE256ph
	 */
	public static readonly DerObjectIdentifier xmss_mt_with_SHAKE256 = PqcObjectIdentifiers.xmss_mt_SHAKE256ph;

	/*
	 * qTESLA
	 */
	public static readonly DerObjectIdentifier qTESLA = BCObjectIdentifiers.qTESLA;

	public static readonly DerObjectIdentifier qTESLA_p_I = BCObjectIdentifiers.qTESLA_p_I;

	public static readonly DerObjectIdentifier qTESLA_p_III = BCObjectIdentifiers.qTESLA_p_III;

	/*
	 * Explicit composite algorithms
	 */
	public static readonly DerObjectIdentifier id_Dilithium3_RSA_PKCS15_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.1");

	public static readonly DerObjectIdentifier id_Dilithium3_ECDSA_P256_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.2");

	public static readonly DerObjectIdentifier id_Dilithium3_ECDSA_brainpoolP256r1_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.3");

	public static readonly DerObjectIdentifier id_Dilithium3_Ed25519 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.4");

	public static readonly DerObjectIdentifier id_Dilithium5_ECDSA_P384_SHA384 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.5");

	public static readonly DerObjectIdentifier id_Dilithium5_ECDSA_brainpoolP384r1_SHA384 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.6");

	public static readonly DerObjectIdentifier id_Dilithium5_Ed448 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.7");

	public static readonly DerObjectIdentifier id_Falcon512_ECDSA_P256_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.8");

	public static readonly DerObjectIdentifier id_Falcon512_ECDSA_brainpoolP256r1_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.9");

	public static readonly DerObjectIdentifier id_Falcon512_Ed25519 = new DerObjectIdentifier("2.16.840.1.114027.80.5.1.10");
}
