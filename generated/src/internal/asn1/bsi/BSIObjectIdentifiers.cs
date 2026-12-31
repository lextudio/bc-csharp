namespace Org.BouncyCastle.Internal.Asn1.Bsi;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// See https://www.bsi.bund.de/cae/servlet/contentblob/471398/publicationFile/30615/BSI-TR-03111_pdf.pdf
/// </summary>
public partial interface IBsiObjectIdentifiers {
	public static readonly DerObjectIdentifier bsi_de = new DerObjectIdentifier("0.4.0.127.0.7");

	/* 0.4.0.127.0.7.1.1 */
	public static readonly DerObjectIdentifier id_ecc = IBsiObjectIdentifiers.bsi_de.Branch("1.1");

	/* 0.4.0.127.0.7.1.1.4.1 */
	public static readonly DerObjectIdentifier ecdsa_plain_signatures = IBsiObjectIdentifiers.id_ecc.Branch("4.1");

	/* 0.4.0.127.0.7.1.1.4.1.1 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA1 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("1");

	/* 0.4.0.127.0.7.1.1.4.1.2 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA224 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("2");

	/* 0.4.0.127.0.7.1.1.4.1.3 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA256 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("3");

	/* 0.4.0.127.0.7.1.1.4.1.4 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA384 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("4");

	/* 0.4.0.127.0.7.1.1.4.1.5 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA512 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("5");

	/* 0.4.0.127.0.7.1.1.4.1.6 */
	public static readonly DerObjectIdentifier ecdsa_plain_RIPEMD160 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("6");

	/* 0.4.0.127.0.7.1.1.4.1.8 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA3_224 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("8");

	/* 0.4.0.127.0.7.1.1.4.1.9 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA3_256 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("9");

	/* 0.4.0.127.0.7.1.1.4.1.10 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA3_384 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("10");

	/* 0.4.0.127.0.7.1.1.4.1.11 */
	public static readonly DerObjectIdentifier ecdsa_plain_SHA3_512 = IBsiObjectIdentifiers.ecdsa_plain_signatures.Branch("11");

	/// <summary>0.4.0.127.0.7.1</summary>
	public static readonly DerObjectIdentifier algorithm = IBsiObjectIdentifiers.bsi_de.Branch("1");

	public static readonly DerObjectIdentifier ecka_eg = IBsiObjectIdentifiers.id_ecc.Branch("5.1");

	/// <summary>
	/// ElGamal Elliptic Curve Key Agreement and Key Derivation according to X963 OID: 0.4.0.127.0.7.1.1.5.1.1
	/// </summary>
	public static readonly DerObjectIdentifier ecka_eg_X963kdf = IBsiObjectIdentifiers.ecka_eg.Branch("1");

	/// <summary>
	/// ElGamal Elliptic Curve Key Agreement and Key Derivation according to X963
	/// with hash function SHA-1
	/// OID: 0.4.0.127.0.7.1.1.5.1.1.1
	/// </summary>
	public static readonly DerObjectIdentifier ecka_eg_X963kdf_SHA1 = IBsiObjectIdentifiers.ecka_eg_X963kdf.Branch("1");

	/// <summary>
	/// ElGamal Elliptic Curve Key Agreement and Key Derivation according to X963
	/// with hash function SHA224
	/// OID: 0.4.0.127.0.7.1.1.5.1.1.2
	/// </summary>
	public static readonly DerObjectIdentifier ecka_eg_X963kdf_SHA224 = IBsiObjectIdentifiers.ecka_eg_X963kdf.Branch("2");

	/// <summary>
	/// ElGamal Elliptic Curve Key Agreement and Key Derivation according to X963
	/// with hash function SHA256
	/// OID: 0.4.0.127.0.7.1.1.5.1.1.3
	/// </summary>
	public static readonly DerObjectIdentifier ecka_eg_X963kdf_SHA256 = IBsiObjectIdentifiers.ecka_eg_X963kdf.Branch("3");

	/// <summary>
	/// ElGamal Elliptic Curve Key Agreement and Key Derivation according to X963
	/// with hash function SHA384
	/// OID: 0.4.0.127.0.7.1.1.5.1.1.4
	/// </summary>
	public static readonly DerObjectIdentifier ecka_eg_X963kdf_SHA384 = IBsiObjectIdentifiers.ecka_eg_X963kdf.Branch("4");

	/// <summary>
	/// ElGamal Elliptic Curve Key Agreement and Key Derivation according to X963
	/// with hash function SHA512
	/// OID: 0.4.0.127.0.7.1.1.5.1.1.5
	/// </summary>
	public static readonly DerObjectIdentifier ecka_eg_X963kdf_SHA512 = IBsiObjectIdentifiers.ecka_eg_X963kdf.Branch("5");

	/// <summary>
	/// ElGamal Elliptic Curve Key Agreement and Key Derivation according to X963
	/// with hash function RIPEMD160
	/// OID: 0.4.0.127.0.7.1.1.5.1.1.6
	/// </summary>
	public static readonly DerObjectIdentifier ecka_eg_X963kdf_RIPEMD160 = IBsiObjectIdentifiers.ecka_eg_X963kdf.Branch("6");

	/// <summary>Key Derivation Function for Session Keys</summary>
	public static readonly DerObjectIdentifier ecka_eg_SessionKDF = IBsiObjectIdentifiers.ecka_eg.Branch("2");

	public static readonly DerObjectIdentifier ecka_eg_SessionKDF_3DES = IBsiObjectIdentifiers.ecka_eg_SessionKDF.Branch("1");

	public static readonly DerObjectIdentifier ecka_eg_SessionKDF_AES128 = IBsiObjectIdentifiers.ecka_eg_SessionKDF.Branch("2");

	public static readonly DerObjectIdentifier ecka_eg_SessionKDF_AES192 = IBsiObjectIdentifiers.ecka_eg_SessionKDF.Branch("3");

	public static readonly DerObjectIdentifier ecka_eg_SessionKDF_AES256 = IBsiObjectIdentifiers.ecka_eg_SessionKDF.Branch("4");
}
