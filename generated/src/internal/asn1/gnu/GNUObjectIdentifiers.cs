namespace Org.BouncyCastle.Internal.Asn1.Gnu;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>GNU project OID collection</summary>
/// <remarks>{ iso(1) identifier-organization(3) dod(6) internet(1) private(4) } == IETF defined things</remarks>
public partial interface IGnuObjectIdentifiers {
	/// <summary>1.3.6.1.4.1.11591.1 -- used by GNU Radius</summary>
	public static readonly DerObjectIdentifier Gnu = new DerObjectIdentifier("1.3.6.1.4.1.11591.1");

	// GNU Radius
	/// <summary>1.3.6.1.4.1.11591.2 -- used by GNU PG</summary>
	public static readonly DerObjectIdentifier GnuPG = new DerObjectIdentifier("1.3.6.1.4.1.11591.2");

	// GnuPG (Ägypten)
	/// <summary>1.3.6.1.4.1.11591.2.1 -- notation</summary>
	public static readonly DerObjectIdentifier notation = new DerObjectIdentifier("1.3.6.1.4.1.11591.2.1");

	// notation
	/// <summary>1.3.6.1.4.1.11591.2.1.1 -- pkaAddress</summary>
	public static readonly DerObjectIdentifier pkaAddress = new DerObjectIdentifier("1.3.6.1.4.1.11591.2.1.1");

	// pkaAddress
	/// <summary>1.3.6.1.4.1.11591.3 -- GNU Radar</summary>
	public static readonly DerObjectIdentifier GnuRadar = new DerObjectIdentifier("1.3.6.1.4.1.11591.3");

	// GNU Radar
	/// <summary>1.3.6.1.4.1.11591.12 -- digestAlgorithm</summary>
	public static readonly DerObjectIdentifier digestAlgorithm = new DerObjectIdentifier("1.3.6.1.4.1.11591.12");

	// digestAlgorithm
	/// <summary>1.3.6.1.4.1.11591.12.2 -- TIGER/192</summary>
	public static readonly DerObjectIdentifier Tiger_192 = new DerObjectIdentifier("1.3.6.1.4.1.11591.12.2");

	// TIGER/192
	/// <summary>1.3.6.1.4.1.11591.13 -- encryptionAlgorithm</summary>
	public static readonly DerObjectIdentifier encryptionAlgorithm = new DerObjectIdentifier("1.3.6.1.4.1.11591.13");

	// encryptionAlgorithm
	/// <summary>1.3.6.1.4.1.11591.13.2 -- Serpent</summary>
	public static readonly DerObjectIdentifier Serpent = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2");

	// Serpent
	/// <summary>1.3.6.1.4.1.11591.13.2.1 -- Serpent-128-ECB</summary>
	public static readonly DerObjectIdentifier Serpent_128_ECB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.1");

	// Serpent-128-ECB
	/// <summary>1.3.6.1.4.1.11591.13.2.2 -- Serpent-128-CBC</summary>
	public static readonly DerObjectIdentifier Serpent_128_CBC = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.2");

	// Serpent-128-CBC
	/// <summary>1.3.6.1.4.1.11591.13.2.3 -- Serpent-128-OFB</summary>
	public static readonly DerObjectIdentifier Serpent_128_OFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.3");

	// Serpent-128-OFB
	/// <summary>1.3.6.1.4.1.11591.13.2.4 -- Serpent-128-CFB</summary>
	public static readonly DerObjectIdentifier Serpent_128_CFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.4");

	// Serpent-128-CFB
	/// <summary>1.3.6.1.4.1.11591.13.2.21 -- Serpent-192-ECB</summary>
	public static readonly DerObjectIdentifier Serpent_192_ECB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.21");

	// Serpent-192-ECB
	/// <summary>1.3.6.1.4.1.11591.13.2.22 -- Serpent-192-CCB</summary>
	public static readonly DerObjectIdentifier Serpent_192_CBC = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.22");

	// Serpent-192-CBC
	/// <summary>1.3.6.1.4.1.11591.13.2.23 -- Serpent-192-OFB</summary>
	public static readonly DerObjectIdentifier Serpent_192_OFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.23");

	// Serpent-192-OFB
	/// <summary>1.3.6.1.4.1.11591.13.2.24 -- Serpent-192-CFB</summary>
	public static readonly DerObjectIdentifier Serpent_192_CFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.24");

	// Serpent-192-CFB
	/// <summary>1.3.6.1.4.1.11591.13.2.41 -- Serpent-256-ECB</summary>
	public static readonly DerObjectIdentifier Serpent_256_ECB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.41");

	// Serpent-256-ECB
	/// <summary>1.3.6.1.4.1.11591.13.2.42 -- Serpent-256-CBC</summary>
	public static readonly DerObjectIdentifier Serpent_256_CBC = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.42");

	// Serpent-256-CBC
	/// <summary>1.3.6.1.4.1.11591.13.2.43 -- Serpent-256-OFB</summary>
	public static readonly DerObjectIdentifier Serpent_256_OFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.43");

	// Serpent-256-OFB
	/// <summary>1.3.6.1.4.1.11591.13.2.44 -- Serpent-256-CFB</summary>
	public static readonly DerObjectIdentifier Serpent_256_CFB = new DerObjectIdentifier("1.3.6.1.4.1.11591.13.2.44");

	// Serpent-256-CFB
	/// <summary>1.3.6.1.4.1.11591.14 -- CRC algorithms</summary>
	public static readonly DerObjectIdentifier Crc = new DerObjectIdentifier("1.3.6.1.4.1.11591.14");

	// CRC algorithms
	/// <summary>1.3.6.1.4.1.11591.14,1 -- CRC32</summary>
	public static readonly DerObjectIdentifier Crc32 = new DerObjectIdentifier("1.3.6.1.4.1.11591.14.1");

	// CRC 32
	/// <summary>1.3.6.1.4.1.11591.15 - ellipticCurve</summary>
	public static readonly DerObjectIdentifier ellipticCurve = new DerObjectIdentifier("1.3.6.1.4.1.11591.15");

	public static readonly DerObjectIdentifier Ed25519 = IGnuObjectIdentifiers.ellipticCurve.Branch("1");
}
