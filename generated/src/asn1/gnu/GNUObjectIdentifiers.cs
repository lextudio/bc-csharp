namespace Org.BouncyCastle.Asn1.Gnu;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * GNU project OID collection<p>
 * { iso(1) identifier-organization(3) dod(6) internet(1) private(4) } == IETF defined things
 */
public partial interface GnuObjectIdentifiers {
	/*
	 * 1.3.6.1.4.1.11591.1 -- used by GNU Radius
	 */
	public static readonly DerObjectIdentifier Gnu = new DerObjectIdentifier("1.3.6.1.4.1.11591.1");

	// GNU Radius
	/*
	 * 1.3.6.1.4.1.11591.2 -- used by GNU PG
	 */
	public static readonly DerObjectIdentifier GnuPG = new DerObjectIdentifier("1.3.6.1.4.1.11591.2");

	// GnuPG (Ägypten)
	/*
	 * 1.3.6.1.4.1.11591.2.1 -- notation
	 */
	public static readonly DerObjectIdentifier Notation = new DerObjectIdentifier("1.3.6.1.4.1.11591.2.1");

	// notation
	/*
	 * 1.3.6.1.4.1.11591.2.1.1 -- pkaAddress
	 */
	public static readonly DerObjectIdentifier PkaAddress = new DerObjectIdentifier("1.3.6.1.4.1.11591.2.1.1");

	// pkaAddress
	/*
	 * 1.3.6.1.4.1.11591.3 -- GNU Radar
	 */
	public static readonly DerObjectIdentifier GnuRadar = new DerObjectIdentifier("1.3.6.1.4.1.11591.3");

	// GNU Radar
	/*
	 * 1.3.6.1.4.1.11591.12 -- digestAlgorithm
	 */
	public static readonly DerObjectIdentifier DigestAlgorithm = new DerObjectIdentifier("1.3.6.1.4.1.11591.12");

	// digestAlgorithm
	/*
	 * 1.3.6.1.4.1.11591.12.2 -- TIGER/192
	 */
	public static readonly DerObjectIdentifier Tiger192 = new DerObjectIdentifier("1.3.6.1.4.1.11591.12.2");

	// TIGER/192
	/*
	 * 1.3.6.1.4.1.11591.13 -- encryptionAlgorithm
	 */
	public static readonly DerObjectIdentifier EncryptionAlgorithm = new DerObjectIdentifier("1.3.6.1.4.1.11591.13");

	// encryptionAlgorithm
	/*
	 * 1.3.6.1.4.1.11591.13.2 -- Serpent
	 */
	public static readonly DerObjectIdentifier Serpent = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2");

	// Serpent
	/*
	 * 1.3.6.1.4.1.11591.13.2.1 -- Serpent-128-ECB
	 */
	public static readonly DerObjectIdentifier Serpent128Ecb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.1");

	// Serpent-128-ECB
	/*
	 * 1.3.6.1.4.1.11591.13.2.2 -- Serpent-128-CBC
	 */
	public static readonly DerObjectIdentifier Serpent128Cbc = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.2");

	// Serpent-128-CBC
	/*
	 * 1.3.6.1.4.1.11591.13.2.3 -- Serpent-128-OFB
	 */
	public static readonly DerObjectIdentifier Serpent128Ofb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.3");

	// Serpent-128-OFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.4 -- Serpent-128-CFB
	 */
	public static readonly DerObjectIdentifier Serpent128Cfb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.4");

	// Serpent-128-CFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.21 -- Serpent-192-ECB
	 */
	public static readonly DerObjectIdentifier Serpent192Ecb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.21");

	// Serpent-192-ECB
	/*
	 * 1.3.6.1.4.1.11591.13.2.22 -- Serpent-192-CBC
	 */
	public static readonly DerObjectIdentifier Serpent192Cbc = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.22");

	// Serpent-192-CBC
	/*
	 * 1.3.6.1.4.1.11591.13.2.23 -- Serpent-192-OFB
	 */
	public static readonly DerObjectIdentifier Serpent192Ofb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.23");

	// Serpent-192-OFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.24 -- Serpent-192-CFB
	 */
	public static readonly DerObjectIdentifier Serpent192Cfb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.24");

	// Serpent-192-CFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.41 -- Serpent-256-ECB
	 */
	public static readonly DerObjectIdentifier Serpent256Ecb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.41");

	// Serpent-256-ECB
	/*
	 * 1.3.6.1.4.1.11591.13.2.42 -- Serpent-256-CBC
	 */
	public static readonly DerObjectIdentifier Serpent256Cbc = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.42");

	// Serpent-256-CBC
	/*
	 * 1.3.6.1.4.1.11591.13.2.43 -- Serpent-256-OFB
	 */
	public static readonly DerObjectIdentifier Serpent256Ofb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.43");

	// Serpent-256-OFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.44 -- Serpent-256-CFB
	 */
	public static readonly DerObjectIdentifier Serpent256Cfb = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.44");

	// Serpent-256-CFB
	/*
	 * 1.3.6.1.4.1.11591.14 -- CRC algorithms
	 */
	public static readonly DerObjectIdentifier Crc = new DerObjectIdentifier("1.3.6.1.4.1.11591.14");

	// CRC algorithms
	/*
	 * 1.3.6.1.4.1.11591.14,1 -- CRC32
	 */
	public static readonly DerObjectIdentifier Crc32 = new DerObjectIdentifier("1.3.6.1.4.1.11591.14.1");

	// CRC 32
	/*
	 * 1.3.6.1.4.1.11591.15 - ellipticCurve
	 */
	public static readonly DerObjectIdentifier EllipticCurve = new DerObjectIdentifier("1.3.6.1.4.1.11591.15");

	/*
	 * Ed25519Legacy for use with EdDSALegacy.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#ec-curves">
	 * RFC9580 - ECC Curves for OpenPGP</a>
	 */
	public static readonly DerObjectIdentifier Ed25519 = GnuObjectIdentifiers.EllipticCurve.Branch("1");
}
