namespace Org.BouncyCastle.Internal.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * German Federal Office for Information Security
 * (Bundesamt f&uuml;r Sicherheit in der Informationstechnik)
 * <a href="https://www.bsi.bund.de/">https://www.bsi.bund.de/</a>
 * <p>
 * <a href="https://www.bsi.bund.de/EN/Publications/TechnicalGuidelines/TR03110/BSITR03110.html">BSI TR-03110</a>
 * Technical Guideline Advanced Security Mechanisms for Machine Readable Travel Documents
 * <p>
 * <a href="https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03110/TR-03110_v2.1_P3pdf.pdf">
 * Technical Guideline TR-03110-3</a>
 * Advanced Security Mechanisms for Machine Readable Travel Documents;
 * Part 3: Common Specifications.
 */
public partial interface IEacObjectIdentifiers {
	/*
	 * <pre>
	 * bsi-de OBJECT IDENTIFIER ::= {
	 *     itu-t(0) identified-organization(4) etsi(0)
	 *     reserved(127) etsi-identified-organization(0) 7
	 * }
	 * </pre>
	 * OID: 0.4.0.127.0.7
	 */
	public static readonly DerObjectIdentifier bsi_de = new DerObjectIdentifier("0.4.0.127.0.7");

	/*
	 * <pre>
	 * id-PK OBJECT IDENTIFIER ::= {
	 *     bsi-de protocols(2) smartcard(2) 1
	 * }
	 * </pre>
	 * OID: 0.4.0.127.0.7.2.2.1
	 */
	public static readonly DerObjectIdentifier id_PK = IEacObjectIdentifiers.bsi_de.Branch("2.2.1");

	/* OID: 0.4.0.127.0.7.2.2.1.1 */
	public static readonly DerObjectIdentifier id_PK_DH = IEacObjectIdentifiers.id_PK.Branch("1");

	/* OID: 0.4.0.127.0.7.2.2.1.2 */
	public static readonly DerObjectIdentifier id_PK_ECDH = IEacObjectIdentifiers.id_PK.Branch("2");

	/*
	 * <pre>
	 * id-CA OBJECT IDENTIFIER ::= {
	 *     bsi-de protocols(2) smartcard(2) 3
	 * }
	 * </pre>
	 * OID: 0.4.0.127.0.7.2.2.3
	 */
	public static readonly DerObjectIdentifier id_CA = IEacObjectIdentifiers.bsi_de.Branch("2.2.3");

	/* OID: 0.4.0.127.0.7.2.2.3.1 */
	public static readonly DerObjectIdentifier id_CA_DH = IEacObjectIdentifiers.id_CA.Branch("1");

	/* OID: 0.4.0.127.0.7.2.2.3.1.1 */
	public static readonly DerObjectIdentifier id_CA_DH_3DES_CBC_CBC = IEacObjectIdentifiers.id_CA_DH.Branch("1");

	/* OID: 0.4.0.127.0.7.2.2.3.2 */
	public static readonly DerObjectIdentifier id_CA_ECDH = IEacObjectIdentifiers.id_CA.Branch("2");

	/* OID: 0.4.0.127.0.7.2.2.3.2.1 */
	public static readonly DerObjectIdentifier id_CA_ECDH_3DES_CBC_CBC = IEacObjectIdentifiers.id_CA_ECDH.Branch("1");

	/*
	 * <pre>
	 * id-TA OBJECT IDENTIFIER ::= {
	 *     bsi-de protocols(2) smartcard(2) 2
	 * }
	 * </pre>
	 * OID: 0.4.0.127.0.7.2.2.2
	 */
	public static readonly DerObjectIdentifier id_TA = IEacObjectIdentifiers.bsi_de.Branch("2.2.2");

	/* OID: 0.4.0.127.0.7.2.2.2.1 */
	public static readonly DerObjectIdentifier id_TA_RSA = IEacObjectIdentifiers.id_TA.Branch("1");

	/* OID: 0.4.0.127.0.7.2.2.2.1.1 */
	public static readonly DerObjectIdentifier id_TA_RSA_v1_5_SHA_1 = IEacObjectIdentifiers.id_TA_RSA.Branch("1");

	/* OID: 0.4.0.127.0.7.2.2.2.1.2 */
	public static readonly DerObjectIdentifier id_TA_RSA_v1_5_SHA_256 = IEacObjectIdentifiers.id_TA_RSA.Branch("2");

	/* OID: 0.4.0.127.0.7.2.2.2.1.3 */
	public static readonly DerObjectIdentifier id_TA_RSA_PSS_SHA_1 = IEacObjectIdentifiers.id_TA_RSA.Branch("3");

	/* OID: 0.4.0.127.0.7.2.2.2.1.4 */
	public static readonly DerObjectIdentifier id_TA_RSA_PSS_SHA_256 = IEacObjectIdentifiers.id_TA_RSA.Branch("4");

	/* OID: 0.4.0.127.0.7.2.2.2.1.5 */
	public static readonly DerObjectIdentifier id_TA_RSA_v1_5_SHA_512 = IEacObjectIdentifiers.id_TA_RSA.Branch("5");

	/* OID: 0.4.0.127.0.7.2.2.2.1.6 */
	public static readonly DerObjectIdentifier id_TA_RSA_PSS_SHA_512 = IEacObjectIdentifiers.id_TA_RSA.Branch("6");

	/* OID: 0.4.0.127.0.7.2.2.2.2 */
	public static readonly DerObjectIdentifier id_TA_ECDSA = IEacObjectIdentifiers.id_TA.Branch("2");

	/* OID: 0.4.0.127.0.7.2.2.2.2.1 */
	public static readonly DerObjectIdentifier id_TA_ECDSA_SHA_1 = IEacObjectIdentifiers.id_TA_ECDSA.Branch("1");

	/* OID: 0.4.0.127.0.7.2.2.2.2.2 */
	public static readonly DerObjectIdentifier id_TA_ECDSA_SHA_224 = IEacObjectIdentifiers.id_TA_ECDSA.Branch("2");

	/* OID: 0.4.0.127.0.7.2.2.2.2.3 */
	public static readonly DerObjectIdentifier id_TA_ECDSA_SHA_256 = IEacObjectIdentifiers.id_TA_ECDSA.Branch("3");

	/* OID: 0.4.0.127.0.7.2.2.2.2.4 */
	public static readonly DerObjectIdentifier id_TA_ECDSA_SHA_384 = IEacObjectIdentifiers.id_TA_ECDSA.Branch("4");

	/* OID: 0.4.0.127.0.7.2.2.2.2.5 */
	public static readonly DerObjectIdentifier id_TA_ECDSA_SHA_512 = IEacObjectIdentifiers.id_TA_ECDSA.Branch("5");

	/*
	 * <pre>
	 * id-EAC-ePassport OBJECT IDENTIFIER ::= {
	 *     bsi-de applications(3) mrtd(1) roles(2) 1
	 * }
	 * </pre>
	 * OID: 0.4.0.127.0.7.3.1.2.1
	 */
	public static readonly DerObjectIdentifier id_EAC_ePassport = IEacObjectIdentifiers.bsi_de.Branch("3.1.2.1");
}
