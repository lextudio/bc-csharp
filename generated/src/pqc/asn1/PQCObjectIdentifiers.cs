namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>PQC:</summary>
/// <remarks>{ iso(1) identifier-organization(3) dod(6) internet(1) private(4) 1 8301 3 1 3 5 3 ... }</remarks>
public partial interface IPqcObjectIdentifiers {
	/// <summary>1.3.6.1.4.1.8301.3.1.3.5.3.2</summary>
	public static readonly DerObjectIdentifier rainbow = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.5.3.2");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.5.3.2.1</summary>
	public static readonly DerObjectIdentifier rainbowWithSha1 = IPqcObjectIdentifiers.rainbow.Branch("1");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.5.3.2.2</summary>
	public static readonly DerObjectIdentifier rainbowWithSha224 = IPqcObjectIdentifiers.rainbow.Branch("2");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.5.3.2.3</summary>
	public static readonly DerObjectIdentifier rainbowWithSha256 = IPqcObjectIdentifiers.rainbow.Branch("3");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.5.3.2.4</summary>
	public static readonly DerObjectIdentifier rainbowWithSha384 = IPqcObjectIdentifiers.rainbow.Branch("4");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.5.3.2.5</summary>
	public static readonly DerObjectIdentifier rainbowWithSha512 = IPqcObjectIdentifiers.rainbow.Branch("5");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.3</summary>
	public static readonly DerObjectIdentifier gmss = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.3");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.3.1</summary>
	public static readonly DerObjectIdentifier gmssWithSha1 = IPqcObjectIdentifiers.gmss.Branch("1");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.3.2</summary>
	public static readonly DerObjectIdentifier gmssWithSha224 = IPqcObjectIdentifiers.gmss.Branch("2");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.3.3</summary>
	public static readonly DerObjectIdentifier gmssWithSha256 = IPqcObjectIdentifiers.gmss.Branch("3");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.3.4</summary>
	public static readonly DerObjectIdentifier gmssWithSha384 = IPqcObjectIdentifiers.gmss.Branch("4");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.3.5</summary>
	public static readonly DerObjectIdentifier gmssWithSha512 = IPqcObjectIdentifiers.gmss.Branch("5");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.4.1</summary>
	public static readonly DerObjectIdentifier mcEliece = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.1");

	/// <summary>1.3.6.1.4.1.8301.3.1.3.4.2</summary>
	public static readonly DerObjectIdentifier mcElieceCca2 = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2");

	public static readonly DerObjectIdentifier mcElieceFujisaki = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2.1");

	public static readonly DerObjectIdentifier mcEliecePointcheval = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2.2");

	public static readonly DerObjectIdentifier mcElieceKobara_Imai = new DerObjectIdentifier("1.3.6.1.4.1.8301.3.1.3.4.2.3");

	public static readonly DerObjectIdentifier sphincs256 = IBCObjectIdentifiers.sphincs256;

	public static readonly DerObjectIdentifier sphincs256_with_BLAKE512 = IBCObjectIdentifiers.sphincs256_with_BLAKE512;

	public static readonly DerObjectIdentifier sphincs256_with_SHA512 = IBCObjectIdentifiers.sphincs256_with_SHA512;

	public static readonly DerObjectIdentifier sphincs256_with_SHA3_512 = IBCObjectIdentifiers.sphincs256_with_SHA3_512;

	public static readonly DerObjectIdentifier newHope = IBCObjectIdentifiers.newHope;

	/// <summary>XMSS</summary>
	public static readonly DerObjectIdentifier xmss = IBCObjectIdentifiers.xmss;

	public static readonly DerObjectIdentifier xmss_SHA256ph = IBCObjectIdentifiers.xmss_SHA256ph;

	public static readonly DerObjectIdentifier xmss_SHA512ph = IBCObjectIdentifiers.xmss_SHA512ph;

	public static readonly DerObjectIdentifier xmss_SHAKE128ph = IBCObjectIdentifiers.xmss_SHAKE128ph;

	public static readonly DerObjectIdentifier xmss_SHAKE256ph = IBCObjectIdentifiers.xmss_SHAKE256ph;

	public static readonly DerObjectIdentifier xmss_SHA256 = IBCObjectIdentifiers.xmss_SHA256;

	public static readonly DerObjectIdentifier xmss_SHA512 = IBCObjectIdentifiers.xmss_SHA512;

	public static readonly DerObjectIdentifier xmss_SHAKE128 = IBCObjectIdentifiers.xmss_SHAKE128;

	public static readonly DerObjectIdentifier xmss_SHAKE256 = IBCObjectIdentifiers.xmss_SHAKE256;

	/// <summary>XMSS^MT</summary>
	public static readonly DerObjectIdentifier xmss_mt = IBCObjectIdentifiers.xmss_mt;

	public static readonly DerObjectIdentifier xmss_mt_SHA256ph = IBCObjectIdentifiers.xmss_mt_SHA256ph;

	public static readonly DerObjectIdentifier xmss_mt_SHA512ph = IBCObjectIdentifiers.xmss_mt_SHA512ph;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE128ph = IBCObjectIdentifiers.xmss_mt_SHAKE128ph;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE256ph = IBCObjectIdentifiers.xmss_mt_SHAKE256ph;

	public static readonly DerObjectIdentifier xmss_mt_SHA256 = IBCObjectIdentifiers.xmss_mt_SHA256;

	public static readonly DerObjectIdentifier xmss_mt_SHA512 = IBCObjectIdentifiers.xmss_mt_SHA512;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE128 = IBCObjectIdentifiers.xmss_mt_SHAKE128;

	public static readonly DerObjectIdentifier xmss_mt_SHAKE256 = IBCObjectIdentifiers.xmss_mt_SHAKE256;

	// old OIDs.
	/// <remarks>Deprecated. use xmss_SHA256ph</remarks>
	public static readonly DerObjectIdentifier xmss_with_SHA256 = IPqcObjectIdentifiers.xmss_SHA256ph;

	/// <remarks>Deprecated. use xmss_SHA512ph</remarks>
	public static readonly DerObjectIdentifier xmss_with_SHA512 = IPqcObjectIdentifiers.xmss_SHA512ph;

	/// <remarks>Deprecated. use xmss_SHAKE128ph</remarks>
	public static readonly DerObjectIdentifier xmss_with_SHAKE128 = IPqcObjectIdentifiers.xmss_SHAKE128ph;

	/// <remarks>Deprecated. use xmss_SHAKE256ph</remarks>
	public static readonly DerObjectIdentifier xmss_with_SHAKE256 = IPqcObjectIdentifiers.xmss_SHAKE256ph;

	/// <remarks>Deprecated. use xmss_mt_SHA256ph</remarks>
	public static readonly DerObjectIdentifier xmss_mt_with_SHA256 = IPqcObjectIdentifiers.xmss_mt_SHA256ph;

	/// <remarks>Deprecated. use xmss_mt_SHA512ph</remarks>
	public static readonly DerObjectIdentifier xmss_mt_with_SHA512 = IPqcObjectIdentifiers.xmss_mt_SHA512ph;

	/// <remarks>Deprecated. use xmss_mt_SHAKE128ph</remarks>
	public static readonly DerObjectIdentifier xmss_mt_with_SHAKE128 = IPqcObjectIdentifiers.xmss_mt_SHAKE128ph;

	/// <remarks>Deprecated. use xmss_mt_SHAKE256ph</remarks>
	public static readonly DerObjectIdentifier xmss_mt_with_SHAKE256 = IPqcObjectIdentifiers.xmss_mt_SHAKE256ph;

	/// <summary>qTESLA</summary>
	public static readonly DerObjectIdentifier qTESLA = IBCObjectIdentifiers.qTESLA;

	public static readonly DerObjectIdentifier qTESLA_p_I = IBCObjectIdentifiers.qTESLA_p_I;

	public static readonly DerObjectIdentifier qTESLA_p_III = IBCObjectIdentifiers.qTESLA_p_III;

	/// <summary>Explicit composite algorithms</summary>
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
