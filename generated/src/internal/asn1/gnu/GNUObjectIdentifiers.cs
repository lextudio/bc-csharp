namespace Org.BouncyCastle.Internal.Asn1.Gnu;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * GNU project OID collection<p>
 * { iso(1) identifier-organization(3) dod(6) internet(1) private(4) } == IETF defined things
 */
public partial interface IGnuObjectIdentifiers {
	/*
	 * 1.3.6.1.4.1.11591.1 -- used by GNU Radius
	 */
	public static readonly DerObjectIdentifier GNU = new DerObjectIdentifier("1.3.6.1.4.1.11591.1");

	// GNU Radius
	/*
	 * 1.3.6.1.4.1.11591.2 -- used by GNU PG
	 */
	public static readonly DerObjectIdentifier GnuPG = new DerObjectIdentifier("1.3.6.1.4.1.11591.2");

	// GnuPG (Ägypten)
	/*
	 * 1.3.6.1.4.1.11591.2.1 -- notation
	 */
	public static readonly DerObjectIdentifier notation = new DerObjectIdentifier("1.3.6.1.4.1.11591.2.1");

	// notation
	/*
	 * 1.3.6.1.4.1.11591.2.1.1 -- pkaAddress
	 */
	public static readonly DerObjectIdentifier pkaAddress = new DerObjectIdentifier("1.3.6.1.4.1.11591.2.1.1");

	// pkaAddress
	/*
	 * 1.3.6.1.4.1.11591.3 -- GNU Radar
	 */
	public static readonly DerObjectIdentifier GnuRadar = new DerObjectIdentifier("1.3.6.1.4.1.11591.3");

	// GNU Radar
	/*
	 * 1.3.6.1.4.1.11591.12 -- digestAlgorithm
	 */
	public static readonly DerObjectIdentifier digestAlgorithm = new DerObjectIdentifier("1.3.6.1.4.1.11591.12");

	// digestAlgorithm
	/*
	 * 1.3.6.1.4.1.11591.12.2 -- TIGER/192
	 */
	public static readonly DerObjectIdentifier Tiger_192 = new DerObjectIdentifier("1.3.6.1.4.1.11591.12.2");

	// TIGER/192
	/*
	 * 1.3.6.1.4.1.11591.13 -- encryptionAlgorithm
	 */
	public static readonly DerObjectIdentifier encryptionAlgorithm = new DerObjectIdentifier("1.3.6.1.4.1.11591.13");

	// encryptionAlgorithm
	/*
	 * 1.3.6.1.4.1.11591.13.2 -- Serpent
	 */
	public static readonly DerObjectIdentifier Serpent = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2");

	// Serpent
	/*
	 * 1.3.6.1.4.1.11591.13.2.1 -- Serpent-128-ECB
	 */
	public static readonly DerObjectIdentifier Serpent_128_ECB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.1");

	// Serpent-128-ECB
	/*
	 * 1.3.6.1.4.1.11591.13.2.2 -- Serpent-128-CBC
	 */
	public static readonly DerObjectIdentifier Serpent_128_CBC = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.2");

	// Serpent-128-CBC
	/*
	 * 1.3.6.1.4.1.11591.13.2.3 -- Serpent-128-OFB
	 */
	public static readonly DerObjectIdentifier Serpent_128_OFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.3");

	// Serpent-128-OFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.4 -- Serpent-128-CFB
	 */
	public static readonly DerObjectIdentifier Serpent_128_CFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.4");

	// Serpent-128-CFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.21 -- Serpent-192-ECB
	 */
	public static readonly DerObjectIdentifier Serpent_192_ECB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.21");

	// Serpent-192-ECB
	/*
	 * 1.3.6.1.4.1.11591.13.2.22 -- Serpent-192-CCB
	 */
	public static readonly DerObjectIdentifier Serpent_192_CBC = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.22");

	// Serpent-192-CBC
	/*
	 * 1.3.6.1.4.1.11591.13.2.23 -- Serpent-192-OFB
	 */
	public static readonly DerObjectIdentifier Serpent_192_OFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.23");

	// Serpent-192-OFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.24 -- Serpent-192-CFB
	 */
	public static readonly DerObjectIdentifier Serpent_192_CFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.24");

	// Serpent-192-CFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.41 -- Serpent-256-ECB
	 */
	public static readonly DerObjectIdentifier Serpent_256_ECB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.41");

	// Serpent-256-ECB
	/*
	 * 1.3.6.1.4.1.11591.13.2.42 -- Serpent-256-CBC
	 */
	public static readonly DerObjectIdentifier Serpent_256_CBC = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.42");

	// Serpent-256-CBC
	/*
	 * 1.3.6.1.4.1.11591.13.2.43 -- Serpent-256-OFB
	 */
	public static readonly DerObjectIdentifier Serpent_256_OFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.43");

	// Serpent-256-OFB
	/*
	 * 1.3.6.1.4.1.11591.13.2.44 -- Serpent-256-CFB
	 */
	public static readonly DerObjectIdentifier Serpent_256_CFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.44");

	// Serpent-256-CFB
	/*
	 * 1.3.6.1.4.1.11591.14 -- CRC algorithms
	 */
	public static readonly DerObjectIdentifier CRC = new DerObjectIdentifier("1.3.6.1.4.1.11591.14");

	// CRC algorithms
	/*
	 * 1.3.6.1.4.1.11591.14,1 -- CRC32
	 */
	public static readonly DerObjectIdentifier CRC32 = new DerObjectIdentifier("1.3.6.1.4.1.11591.14.1");

	// CRC 32
	/*
	 * 1.3.6.1.4.1.11591.15 - ellipticCurve
	 */
	public static readonly DerObjectIdentifier ellipticCurve = new DerObjectIdentifier("1.3.6.1.4.1.11591.15");

	public static readonly DerObjectIdentifier Ed25519 = IGnuObjectIdentifiers.ellipticCurve.Branch("1");
}
