namespace Org.BouncyCastle.Internal.Asn1.Iso;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>OIDS from  ISO/IEC 10118-3:2004 and ISO/IEC 18033-2:2006/Amd 2:2026</summary>
public partial interface IIsoiecObjectIdentifiers {
	public static readonly DerObjectIdentifier iso_encryption_algorithms = new DerObjectIdentifier("1.0.10118");

	public static readonly DerObjectIdentifier hash_algorithms = IIsoiecObjectIdentifiers.iso_encryption_algorithms.Branch("3.0");

	public static readonly DerObjectIdentifier ripemd160 = IIsoiecObjectIdentifiers.hash_algorithms.Branch("49");

	public static readonly DerObjectIdentifier ripemd128 = IIsoiecObjectIdentifiers.hash_algorithms.Branch("50");

	public static readonly DerObjectIdentifier whirlpool = IIsoiecObjectIdentifiers.hash_algorithms.Branch("55");

	/// <summary>
	/// -- ISO/IEC 18033-2 arc
	///
	///         is18033-2 OID ::= { iso(1) standard(0) is18033(18033) part2(2) }
	/// </summary>
	public static readonly DerObjectIdentifier is18033_2 = new DerObjectIdentifier("1.0.18033.2");

	public static readonly DerObjectIdentifier id_ac_generic_hybrid = IIsoiecObjectIdentifiers.is18033_2.Branch("1.2");

	/// <summary>
	/// id-kem OID ::= { is18033-2 key-encapsulation-mechanism(2) }
	///
	///   The other KEMs registered under the id-kem arc by ISO/IEC 18033-2 Annex A
	/// </summary>
	public static readonly DerObjectIdentifier id_kem = IIsoiecObjectIdentifiers.is18033_2.Branch("2");

	public static readonly DerObjectIdentifier id_kem_ecies = IIsoiecObjectIdentifiers.id_kem.Branch("1");

	public static readonly DerObjectIdentifier id_kem_psec = IIsoiecObjectIdentifiers.id_kem.Branch("2");

	public static readonly DerObjectIdentifier id_kem_ace = IIsoiecObjectIdentifiers.id_kem.Branch("3");

	public static readonly DerObjectIdentifier id_kem_rsa = IIsoiecObjectIdentifiers.id_kem.Branch("4");

	public static readonly DerObjectIdentifier id_kem_face = IIsoiecObjectIdentifiers.id_kem.Branch("5");

	/// <summary>
	/// -- Classic McEliece (ISO/IEC 18033-2:2006/Amd 2:2026, Clause 13)
	///   id-kem-cm OID ::= { id-kem cm(6) }
	/// </summary>
	public static readonly DerObjectIdentifier id_kem_cm = IIsoiecObjectIdentifiers.id_kem.Branch("6");

	public static readonly DerObjectIdentifier mceliece460896 = IIsoiecObjectIdentifiers.id_kem_cm.Branch("1");

	public static readonly DerObjectIdentifier mceliece460896f = IIsoiecObjectIdentifiers.id_kem_cm.Branch("2");

	public static readonly DerObjectIdentifier mceliece460896pc = IIsoiecObjectIdentifiers.id_kem_cm.Branch("3");

	public static readonly DerObjectIdentifier mceliece460896pcf = IIsoiecObjectIdentifiers.id_kem_cm.Branch("4");

	public static readonly DerObjectIdentifier mceliece6688128 = IIsoiecObjectIdentifiers.id_kem_cm.Branch("5");

	public static readonly DerObjectIdentifier mceliece6688128f = IIsoiecObjectIdentifiers.id_kem_cm.Branch("6");

	public static readonly DerObjectIdentifier mceliece6688128pc = IIsoiecObjectIdentifiers.id_kem_cm.Branch("7");

	public static readonly DerObjectIdentifier mceliece6688128pcf = IIsoiecObjectIdentifiers.id_kem_cm.Branch("8");

	public static readonly DerObjectIdentifier mceliece6960119 = IIsoiecObjectIdentifiers.id_kem_cm.Branch("9");

	public static readonly DerObjectIdentifier mceliece6960119f = IIsoiecObjectIdentifiers.id_kem_cm.Branch("10");

	public static readonly DerObjectIdentifier mceliece6960119pc = IIsoiecObjectIdentifiers.id_kem_cm.Branch("11");

	public static readonly DerObjectIdentifier mceliece6960119pcf = IIsoiecObjectIdentifiers.id_kem_cm.Branch("12");

	public static readonly DerObjectIdentifier mceliece8192128 = IIsoiecObjectIdentifiers.id_kem_cm.Branch("13");

	public static readonly DerObjectIdentifier mceliece8192128f = IIsoiecObjectIdentifiers.id_kem_cm.Branch("14");

	public static readonly DerObjectIdentifier mceliece8192128pc = IIsoiecObjectIdentifiers.id_kem_cm.Branch("15");

	public static readonly DerObjectIdentifier mceliece8192128pcf = IIsoiecObjectIdentifiers.id_kem_cm.Branch("16");

	/// <summary>
	/// -- FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14)
	///   id-kem-frodokem OID ::= { id-kem frodokem(7) }
	/// </summary>
	public static readonly DerObjectIdentifier id_kem_frodokem = IIsoiecObjectIdentifiers.id_kem.Branch("7");

	public static readonly DerObjectIdentifier frodokem976_shake = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("1");

	public static readonly DerObjectIdentifier frodokem1344_shake = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("2");

	public static readonly DerObjectIdentifier efrodokem976_shake = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("3");

	public static readonly DerObjectIdentifier efrodokem1344_shake = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("4");

	public static readonly DerObjectIdentifier frodokem976_aes = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("5");

	public static readonly DerObjectIdentifier frodokem1344_aes = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("6");

	public static readonly DerObjectIdentifier efrodokem976_aes = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("7");

	public static readonly DerObjectIdentifier efrodokem1344_aes = IIsoiecObjectIdentifiers.id_kem_frodokem.Branch("8");
}
